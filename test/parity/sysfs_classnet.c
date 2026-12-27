// /sys/class/net and /sys/devices/virtual/net (net/core/net-sysfs.c): one symlink per interface of
// the network namespace that mounted sysfs, to a device directory with the attributes netd,
// XfrmController and friends read. The set is live and per namespace: a sysfs mounted in a fresh
// netns shows only lo, and links created or deleted afterwards appear and disappear.
#define _GNU_SOURCE
#include <net/if.h>
#include <sys/socket.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

#define MAXN 64
typedef struct {
  char n[MAXN][IFNAMSIZ];
  int c;
} names;

static int has(const names *s, const char *n) {
  for (int i = 0; i < s->c; i++)
    if (!strcmp(s->n[i], n)) return 1;
  return 0;
}

static void ls_net(const char *dir, names *out) {
  out->c = 0;
  DIR *d = opendir(dir);
  CHECK(d != NULL, "opendir %s", dir);
  if (!d) return;
  struct dirent *e;
  while ((e = readdir(d))) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    if (out->c < MAXN) snprintf(out->n[out->c++], IFNAMSIZ, "%s", e->d_name);
  }
  closedir(d);
}

static void ls_ioctl(names *out) {
  out->c = 0;
  struct if_nameindex *ni = if_nameindex(), *p;
  CHECK(ni != NULL, "if_nameindex");
  if (!ni) return;
  for (p = ni; p->if_index; p++)
    if (out->c < MAXN) snprintf(out->n[out->c++], IFNAMSIZ, "%s", p->if_name);
  if_freenameindex(ni);
}

// Same set, whatever the order.
static void same_set(const names *a, const names *b, const char *what) {
  CHECK(a->c == b->c, "%s: %d entries vs %d", what, a->c, b->c);
  for (int i = 0; i < a->c; i++) CHECK(has(b, a->n[i]), "%s: %s only in sysfs", what, a->n[i]);
  for (int i = 0; i < b->c; i++) CHECK(has(a, b->n[i]), "%s: %s missing in sysfs", what, b->n[i]);
}

// Reads path into buf; returns the length or -errno.
static int slurp(const char *path, char *buf, int cap) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return -errno;
  int n = read(fd, buf, cap - 1);
  int e = errno;
  close(fd);
  if (n < 0) return -e;
  buf[n] = 0;
  return n;
}

static void expect(const char *dir, const char *name, const char *want) {
  char p[256], b[256];
  snprintf(p, sizeof p, "%s/%s", dir, name);
  int n = slurp(p, b, sizeof b);
  CHECK(n >= 0 && !strcmp(b, want), "%s: got %s%s, want %s", p, n < 0 ? "errno " : "", n < 0 ? strerror(-n) : b, want);
}

static void check_dev(const char *root, const char *name) {
  char dir[256], p[256], want[256], b[256];
  snprintf(p, sizeof p, "%s/class/net/%s", root, name);
  struct stat st;
  CHECK_OK(lstat(p, &st));
  CHECK(S_ISLNK(st.st_mode), "%s is not a symlink", p);
  int n = readlink(p, b, sizeof b - 1);
  CHECK(n > 0, "readlink %s", p);
  if (n > 0) {
    b[n] = 0;
    snprintf(want, sizeof want, "../../devices/virtual/net/%s", name);
    CHECK(!strcmp(b, want), "%s -> %s, want %s", p, b, want);
  }
  CHECK_OK(stat(p, &st));
  CHECK(S_ISDIR(st.st_mode), "%s does not resolve to a directory", p);
  snprintf(dir, sizeof dir, "%s/devices/virtual/net/%s", root, name);
  CHECK_OK(stat(dir, &st));
  CHECK(S_ISDIR(st.st_mode), "%s is not a directory", dir);

  // The ioctls are the reference.
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct ifreq r;
  memset(&r, 0, sizeof r);
  snprintf(r.ifr_name, IFNAMSIZ, "%s", name);
  CHECK_OK(ioctl(s, SIOCGIFINDEX, &r));
  int idx = r.ifr_ifindex;
  CHECK_OK(ioctl(s, SIOCGIFHWADDR, &r));
  unsigned char hw[14];
  memcpy(hw, r.ifr_hwaddr.sa_data, 14);
  int type = r.ifr_hwaddr.sa_family;
  CHECK_OK(ioctl(s, SIOCGIFMTU, &r));
  int mtu = r.ifr_mtu;
  CHECK_OK(ioctl(s, SIOCGIFFLAGS, &r));
  unsigned flags = (unsigned short)r.ifr_flags;
  close(s);

  snprintf(want, sizeof want, "%d\n", idx);
  expect(dir, "ifindex", want);
  snprintf(want, sizeof want, "%d\n", type);
  expect(dir, "type", want);
  snprintf(want, sizeof want, "%d\n", mtu);
  expect(dir, "mtu", want);
  // sysfs shows dev->flags: no IFF_RUNNING (0x40), IFF_LOWER_UP and the like.
  snprintf(p, sizeof p, "%s/flags", dir);
  n = slurp(p, b, sizeof b);
  CHECK(n > 3 && !strncmp(b, "0x", 2), "flags: %s", b);
  unsigned fl = strtoul(b, NULL, 16);
  CHECK((fl & 0xffff & ~0x40u) == (flags & ~0x40u), "flags %#x vs ioctl %#x", fl, flags);

  // addr_len is 6 or 0 here; the address and broadcast are that many bytes.
  snprintf(p, sizeof p, "%s/addr_len", dir);
  n = slurp(p, b, sizeof b);
  int alen = n > 0 ? atoi(b) : -1;
  CHECK(alen == 6 || alen == 0, "addr_len %d", alen);
  char mac[64] = "";
  for (int i = 0; i < alen && i < 6; i++) sprintf(mac + strlen(mac), "%s%02x", i ? ":" : "", hw[i]);
  strcat(mac, "\n");
  expect(dir, "address", mac);
  if (!(flags & IFF_BROADCAST) && (flags & IFF_LOOPBACK)) expect(dir, "broadcast", mac);

  // iflink is the peer of a veth, else the device itself.
  snprintf(p, sizeof p, "%s/iflink", dir);
  n = slurp(p, b, sizeof b);
  CHECK(n > 0 && atoi(b) >= 1, "iflink %s", b);
  if (flags & IFF_LOOPBACK) {
    expect(dir, "iflink", "1\n");
    expect(dir, "operstate", (flags & IFF_UP) ? "unknown\n" : "down\n");
  } else {
    snprintf(p, sizeof p, "%s/operstate", dir);
    n = slurp(p, b, sizeof b);
    CHECK(n > 0, "operstate");
    if (!(flags & IFF_UP))
      CHECK(!strcmp(b, "down\n"), "operstate of a down device: %s", b);
    else
      CHECK(!strcmp(b, "up\n") || !strcmp(b, "unknown\n"), "operstate of an up device: %s", b);
  }
  // carrier: EINVAL while the device is down.
  snprintf(p, sizeof p, "%s/carrier", dir);
  n = slurp(p, b, sizeof b);
  if (flags & IFF_UP)
    CHECK(n > 0 && !strcmp(b, (flags & IFF_RUNNING) ? "1\n" : "0\n"), "carrier %d %s (flags %#x)", n, b, flags);
  else
    CHECK(n == -EINVAL, "carrier of a down device: %d", n);
  snprintf(p, sizeof p, "%s/tx_queue_len", dir);
  n = slurp(p, b, sizeof b);
  CHECK(n > 0 && atoi(b) >= 0 && b[n - 1] == '\n', "tx_queue_len %s", b);
  snprintf(want, sizeof want, "INTERFACE=%s\nIFINDEX=%d\n", name, idx);
  expect(dir, "uevent", want);
}

static void check_all(const char *root) {
  char p[256];
  names sys, vir, io;
  snprintf(p, sizeof p, "%s/class/net", root);
  ls_net(p, &sys);
  snprintf(p, sizeof p, "%s/devices/virtual/net", root);
  ls_net(p, &vir);
  ls_ioctl(&io);
  same_set(&sys, &io, "class/net vs if_nameindex");
  same_set(&vir, &io, "devices/virtual/net vs if_nameindex");
  for (int i = 0; i < sys.c; i++) check_dev(root, sys.n[i]);
}

// A dummy link by netlink: 1 creates, 0 deletes. Returns 0 or -errno.
static int link_op(int create, const char *name) {
  int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (s < 0) return -errno;
  struct {
    struct nlmsghdr h;
    struct ifinfomsg i;
    char a[128];
  } m;
  memset(&m, 0, sizeof m);
  m.h.nlmsg_type = create ? RTM_NEWLINK : RTM_DELLINK;
  m.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (create ? NLM_F_CREATE | NLM_F_EXCL : 0);
  m.i.ifi_family = AF_UNSPEC;
  char *p = m.a;
  struct rtattr *r = (struct rtattr *)p;
  r->rta_type = IFLA_IFNAME;
  r->rta_len = RTA_LENGTH(strlen(name) + 1);
  strcpy(RTA_DATA(r), name);
  p += RTA_ALIGN(r->rta_len);
  if (create) {
    struct rtattr *li = (struct rtattr *)p;
    li->rta_type = IFLA_LINKINFO;
    struct rtattr *k = (struct rtattr *)RTA_DATA(li);
    k->rta_type = IFLA_INFO_KIND;
    k->rta_len = RTA_LENGTH(6);
    strcpy(RTA_DATA(k), "dummy");
    li->rta_len = RTA_LENGTH(RTA_ALIGN(k->rta_len));
    p += RTA_ALIGN(li->rta_len);
  }
  m.h.nlmsg_len = NLMSG_LENGTH(sizeof m.i) + (p - m.a);
  int rc = 0;
  if (send(s, &m, m.h.nlmsg_len, 0) < 0) {
    rc = -errno;
  } else {
    char buf[512];
    int n = recv(s, buf, sizeof buf, 0);
    struct nlmsghdr *h = (struct nlmsghdr *)buf;
    rc = (n >= (int)sizeof *h && h->nlmsg_type == NLMSG_ERROR) ? ((struct nlmsgerr *)NLMSG_DATA(h))->error : -EIO;
  }
  close(s);
  return rc;
}

static void fresh_netns(void) {
  CHECK_OK(unshare(CLONE_NEWNS | CLONE_NEWNET));
  CHECK_OK(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL));
  CHECK_OK(mkdir("/tmp/s2", 0755));
  CHECK_OK(mount("sysfs", "/tmp/s2", "sysfs", 0, NULL));
  names sys;
  ls_net("/tmp/s2/class/net", &sys);
  CHECK(sys.c == 1 && has(&sys, "lo"), "fresh netns lists %d entries, first %s", sys.c, sys.c ? sys.n[0] : "");
  expect("/tmp/s2/devices/virtual/net/lo", "ifindex", "1\n");
  check_all("/tmp/s2");

  // The set is live.
  int rc = link_op(1, "dm0");
  if (rc < 0) {
    printf("note: creating a dummy link failed (%s); live part skipped\n", strerror(-rc));
    return;
  }
  names after, io;
  ls_net("/tmp/s2/class/net", &after);
  ls_ioctl(&io);
  same_set(&after, &io, "after RTM_NEWLINK");
  CHECK(has(&after, "dm0") && after.c == 2, "dm0 listed (%d entries)", after.c);
  check_all("/tmp/s2");
  CHECK_OK(access("/tmp/s2/class/net/dm0/ifindex", R_OK));
  CHECK_OK(link_op(0, "dm0"));
  ls_net("/tmp/s2/class/net", &after);
  CHECK(after.c == 1 && !has(&after, "dm0"), "dm0 gone (%d entries)", after.c);
  CHECK_ERRNO(access("/tmp/s2/class/net/dm0", F_OK), ENOENT);
}

int main(void) {
  check_all("/sys");
  names sys;
  ls_net("/sys/class/net", &sys);
  CHECK(has(&sys, "lo"), "lo listed");
  expect("/sys/class/net/lo", "ifindex", "1\n");

  pid_t pid = fork();
  if (pid == 0) {
    fresh_netns();
    fflush(stdout);
    _exit(parity_failed);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "fresh-netns child status %#x", st);
  PARITY_DONE();
}
