#define _GNU_SOURCE
// The per-interface /proc/sys/net knobs Android's netd writes when it provisions an Ethernet
// interface (InterfaceController::setProcSysNet, setIPv6AddrGenMode): ipv6/conf/<if>/accept_ra_defrtr,
// accept_ra_min_lft, stable_secret, and ipv{4,6}/neigh/<if>/*. Values are stored and read back as
// written; the defaults are Linux's. Uses lo of the container's netns. A netns other than the host's
// has no neigh/default directory, and the table-wide gc_* files exist only there.
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

#include "parity.h"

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

// Writes s to path; returns 0 or -errno.
static int put(const char *path, const char *s) {
  int fd = open(path, O_WRONLY);
  if (fd < 0) return -errno;
  int n = write(fd, s, strlen(s));
  int e = errno;
  close(fd);
  return n < 0 ? -e : 0;
}

static void expect(const char *path, const char *want) {
  char b[128];
  int n = slurp(path, b, sizeof b);
  CHECK(n >= 0 && !strcmp(b, want), "%s: got %s%s, want %s", path, n < 0 ? "errno " : "", n < 0 ? strerror(-n) : b, want);
}

static void set_and_expect(const char *path, const char *w, const char *want) {
  int rc = put(path, w);
  CHECK(rc == 0, "write %s to %s: %s", w, path, strerror(-rc));
  expect(path, want);
}

static int exists(const char *p) { return access(p, F_OK) == 0; }

static void ra_conf(void) {
  expect("/proc/sys/net/ipv6/conf/lo/accept_ra_defrtr", "1\n");
  expect("/proc/sys/net/ipv6/conf/all/accept_ra_defrtr", "1\n");
  expect("/proc/sys/net/ipv6/conf/default/accept_ra_defrtr", "1\n");
  set_and_expect("/proc/sys/net/ipv6/conf/lo/accept_ra_defrtr", "0", "0\n");
  set_and_expect("/proc/sys/net/ipv6/conf/lo/accept_ra_defrtr", "1", "1\n");
  expect("/proc/sys/net/ipv6/conf/all/accept_ra_defrtr", "1\n");

  // accept_ra_min_lft is newer than 6.6 natively; where the file exists it behaves like a plain int.
  if (exists("/proc/sys/net/ipv6/conf/lo/accept_ra_min_lft") ||
      exists("/proc/sys/net/ipv6/conf/default/accept_ra_min_lft")) {
    expect("/proc/sys/net/ipv6/conf/lo/accept_ra_min_lft", "0\n");
    set_and_expect("/proc/sys/net/ipv6/conf/lo/accept_ra_min_lft", "7", "7\n");
  }
}

// stable_secret: EIO to read until set, EIO to write what is not an IPv6 address, then reads back
// the address (in full form) and switches the device to addr_gen_mode 2 (stable privacy).
static void stable_secret(const char *dir) {
  char p[128], b[128], m[128];
  snprintf(p, sizeof p, "%s/stable_secret", dir);
  snprintf(m, sizeof m, "%s/addr_gen_mode", dir);
  int n = slurp(p, b, sizeof b);
  CHECK(n == -EIO, "%s unset: read %d %s", p, n, n > 0 ? b : "");
  CHECK(put(p, "not an address") == -EIO, "%s: garbage should be EIO", p);
  CHECK(slurp(p, b, sizeof b) == -EIO, "%s still unset after bad write", p);
  CHECK(put(p, "2001:db8:1:2:3:4:5:6") == 0, "%s: write", p);
  n = slurp(p, b, sizeof b);
  struct in6_addr got, want;
  CHECK(n > 0, "%s: read after set: %d", p, n);
  if (n > 0) {
    if (b[n - 1] == '\n') b[n - 1] = 0;
    inet_pton(AF_INET6, "2001:db8:1:2:3:4:5:6", &want);
    CHECK(inet_pton(AF_INET6, b, &got) == 1 && !memcmp(&got, &want, 16), "%s read back %s", p, b);
  }
  expect(m, "2\n");
}

static void neigh_files(const char *proto, int v6) {
  const char *dir = "lo";
  char d[128], p[160];
  snprintf(d, sizeof d, "/proc/sys/net/%s/neigh/%s", proto, dir);
  DIR *o = opendir(d);
  CHECK(o != NULL, "opendir %s", d);
  if (o) closedir(o);

  static const char *const names[] = {"mcast_solicit",   "ucast_solicit",        "app_solicit",
                                      "mcast_resolicit", "retrans_time",         "retrans_time_ms",
                                      "base_reachable_time", "base_reachable_time_ms", "delay_first_probe_time",
                                      "gc_stale_time",   "unres_qlen",           "unres_qlen_bytes",
                                      "proxy_qlen",      "anycast_delay",        "proxy_delay",
                                      "locktime",        "interval_probe_time_ms"};
  for (unsigned i = 0; i < sizeof names / sizeof *names; i++) {
    snprintf(p, sizeof p, "%s/%s", d, names[i]);
    CHECK(exists(p), "%s missing", p);
  }
  static const char *const gc[] = {"gc_interval", "gc_thresh1", "gc_thresh2", "gc_thresh3"};
  for (unsigned i = 0; i < sizeof gc / sizeof *gc; i++) {
    snprintf(p, sizeof p, "%s/%s", d, gc[i]);
    CHECK(!exists(p), "%s exists", p);
  }

  // Defaults are Linux's.
  static const struct {
    const char *n, *v;
  } defs[] = {{"mcast_solicit", "3\n"},        {"ucast_solicit", "3\n"},        {"app_solicit", "0\n"},
              {"mcast_resolicit", "0\n"},      {"retrans_time_ms", "1000\n"},
              {"base_reachable_time_ms", "30000\n"}, {"delay_first_probe_time", "5\n"}, {"gc_stale_time", "60\n"},
              {"proxy_qlen", "64\n"}};
  for (unsigned i = 0; i < sizeof defs / sizeof *defs; i++) {
    snprintf(p, sizeof p, "%s/%s", d, defs[i].n);
    expect(p, defs[i].v);
  }
  // retrans_time is in USER_HZ (1/100 s) for ARP and in ms for NDISC.
  snprintf(p, sizeof p, "%s/retrans_time", d);
  expect(p, v6 ? "1000\n" : "100\n");

  // Values read back as written; the _ms and the other spelling of a time share one value.
  snprintf(p, sizeof p, "%s/ucast_solicit", d);
  set_and_expect(p, "7", "7\n");
  snprintf(p, sizeof p, "%s/mcast_resolicit", d);
  set_and_expect(p, "2", "2\n");
  snprintf(p, sizeof p, "%s/retrans_time_ms", d);
  set_and_expect(p, "2500", "2500\n");
  snprintf(p, sizeof p, "%s/retrans_time", d);
  expect(p, v6 ? "2500\n" : "250\n");
  set_and_expect(p, "300", "300\n");
  snprintf(p, sizeof p, "%s/retrans_time_ms", d);
  expect(p, v6 ? "300\n" : "3000\n");
}

int main(void) {
  ra_conf();
  stable_secret("/proc/sys/net/ipv6/conf/lo");
  CHECK(slurp("/proc/sys/net/ipv6/conf/all/stable_secret", (char[64]){0}, 64) == -EIO, "all/stable_secret unset");
  neigh_files("ipv4", 0);
  neigh_files("ipv6", 1);
  CHECK(!exists("/proc/sys/net/ipv4/neigh/default"), "ipv4 neigh/default");
  CHECK(!exists("/proc/sys/net/ipv6/neigh/default"), "ipv6 neigh/default");
  CHECK(!exists("/proc/sys/net/ipv4/neigh/nosuch0"), "ipv4 neigh/nosuch0");
  CHECK(!exists("/proc/sys/net/ipv6/neigh/nosuch0"), "ipv6 neigh/nosuch0");
  CHECK(!exists("/proc/sys/net/ipv6/neigh/all"), "ipv6 neigh/all");
  PARITY_DONE();
}
