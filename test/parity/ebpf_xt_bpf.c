#define _GNU_SOURCE
// iptables "-m bpf" revision 1 (net/netfilter/xt_bpf.c) through the raw
// IPT_SO_SET_REPLACE API: a rule whose SOCKET_FILTER program (by pinned path
// or by fd) returns non-zero for a packet matches it, and its DROP target
// drops it; a rule whose program returns 0 does not match. The program sees
// the packet from the IP header on (the payload starts at offset 28 here).
// A program of another type or a bad path is rejected.
// parity-runsc-flags: --ebpf --net-raw
#include <arpa/inet.h>
#include <linux/netfilter_ipv4/ip_tables.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include "ebpf.h"

#define XT_BPF_MODE_FD_PINNED 1
#define XT_BPF_MODE_FD_ELF 2
#define BPF_INFO_SIZE 528  // sizeof(struct xt_bpf_info_v1)

static int load_byte_filter(int off, int c) {
  struct insn p[] = {
      INSN(I_MOV_REG, 6, 1, 0, 0),
      INSN(0x30, 0, 0, 0, off),
      INSN(0x55, 0, 0, 2, c),
      INSN(I_MOV_IMM, 0, 0, 0, 1),
      INSN(I_EXIT, 0, 0, 0, 0),
      INSN(I_MOV_IMM, 0, 0, 0, 0),
      INSN(I_EXIT, 0, 0, 0, 0),
  };
  return load_t(PT_SOCKET_FILTER, 0, p, NINSN(p));
}

static int readable(int fd, int ms) {
  struct pollfd p = {.fd = fd, .events = POLLIN};
  return poll(&p, 1, ms) > 0;
}

// Replaces the filter table: OUTPUT holds one rule "-m bpf <mode> -j DROP"
// (none if mode < 0), every chain ends in ACCEPT. Returns the setsockopt
// result.
static int set_table(int s, int mode, int fd, const char* path) {
  struct ipt_getinfo info;
  memset(&info, 0, sizeof(info));
  strcpy(info.name, "filter");
  socklen_t il = sizeof(info);
  if (getsockopt(s, IPPROTO_IP, IPT_SO_GET_INFO, &info, &il) < 0) return -2;

  const int ent = sizeof(struct ipt_entry);                            // 112
  const int tgt = 40;                                                  // xt_standard_target
  const int mt = 32 + BPF_INFO_SIZE;                                   // xt_entry_match + info
  const int rule = mode >= 0 ? ent + mt + tgt : 0;
  const int pol = ent + tgt;
  const int err = ent + 64;  // xt_error_target
  int total = 3 * pol + rule + err;
  size_t hdr = sizeof(struct ipt_replace);
  char* buf = calloc(1, hdr + total);
  struct ipt_replace* r = (struct ipt_replace*)buf;
  strcpy(r->name, "filter");
  r->valid_hooks = (1 << NF_INET_LOCAL_IN) | (1 << NF_INET_FORWARD) | (1 << NF_INET_LOCAL_OUT);
  r->num_entries = 4 + (mode >= 0);
  r->size = total;
  r->hook_entry[NF_INET_LOCAL_IN] = 0;
  r->underflow[NF_INET_LOCAL_IN] = 0;
  r->hook_entry[NF_INET_FORWARD] = pol;
  r->underflow[NF_INET_FORWARD] = pol;
  r->hook_entry[NF_INET_LOCAL_OUT] = 2 * pol;
  r->underflow[NF_INET_LOCAL_OUT] = 2 * pol + rule;
  r->num_counters = info.num_entries;
  r->counters = calloc(info.num_entries + 1, sizeof(struct xt_counters));

  char* p = buf + hdr;
  int off = 0;
  // Entries in order: IN policy, FORWARD policy, [rule], OUT policy, ERROR.
  struct ipt_entry* e;
  for (int i = 0; i < 3; i++) {
    if (i == 2 && mode >= 0) {
      e = (struct ipt_entry*)(p + off);
      e->target_offset = ent + mt;
      e->next_offset = rule;
      struct xt_entry_match* m = (struct xt_entry_match*)(p + off + ent);
      m->u.match_size = mt;
      strcpy(m->u.user.name, "bpf");
      m->u.user.revision = 1;
      char* d = (char*)m->data;
      uint16_t md = mode;
      memcpy(d, &md, 2);
      memcpy(d + 4, &fd, 4);
      if (path) strncpy(d + 8, path, 511);
      struct xt_standard_target* t = (struct xt_standard_target*)(p + off + ent + mt);
      t->target.u.target_size = tgt;
      t->verdict = -NF_DROP - 1;
      off += rule;
    }
    e = (struct ipt_entry*)(p + off);
    e->target_offset = ent;
    e->next_offset = pol;
    struct xt_standard_target* t = (struct xt_standard_target*)(p + off + ent);
    t->target.u.target_size = tgt;
    t->verdict = -NF_ACCEPT - 1;
    off += pol;
  }
  e = (struct ipt_entry*)(p + off);
  e->target_offset = ent;
  e->next_offset = err;
  struct xt_error_target* et = (struct xt_error_target*)(p + off + ent);
  et->target.u.user.target_size = 64;
  strcpy(et->target.u.user.name, "ERROR");
  strcpy(et->errorname, "ERROR");
  int rc = setsockopt(s, IPPROTO_IP, IPT_SO_SET_REPLACE, buf, hdr + total);
  int saved = errno;
  free(r->counters);
  free(buf);
  errno = saved;
  return rc;
}

int main(void) {
  int rawsock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
  if (rawsock < 0) SKIP("no raw socket: %s", strerror(errno));
  if (set_table(rawsock, -1, 0, NULL) < 0) {
    if (errno == ENOENT || errno == ENOPROTOOPT) SKIP("no iptables filter table: %s", strerror(errno));
    CHECK(0, "install empty table");
  }
  int rx = socket(AF_INET, SOCK_DGRAM, 0);
  int tx = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  CHECK_OK(bind(rx, (struct sockaddr*)&a, sizeof(a)));
  socklen_t al = sizeof(a);
  CHECK_OK(getsockname(rx, (struct sockaddr*)&a, &al));
  char buf[64];

  CHECK_OK(mount_bpffs("/tmp/b1"));
  int dead = load_byte_filter(28, 'd');   // matches payloads starting with 'd'
  int never = load_byte_filter(28, 'Q');  // matches none of the packets sent
  CHECK(dead >= 0 && never >= 0, "load programs");
  CHECK_OK(obj_pin(dead, "/tmp/b1/dead"));
  CHECK_OK(obj_pin(never, "/tmp/b1/never"));

  // By pinned path: "dead..." matches and is dropped, "live..." is delivered.
  CHECK_OK(set_table(rawsock, XT_BPF_MODE_FD_PINNED, 0, "/tmp/b1/dead"));
  sendto(tx, "dead1", 5, 0, (struct sockaddr*)&a, sizeof(a));
  sendto(tx, "live1", 5, 0, (struct sockaddr*)&a, sizeof(a));
  CHECK(readable(rx, 2000), "live packet arrives");
  ssize_t n = recv(rx, buf, sizeof(buf), 0);
  CHECK(n == 5 && !memcmp(buf, "live1", 5), "first delivered is live1, n=%zd", n);
  CHECK(!readable(rx, 200), "matched packet was dropped");

  // A program that does not match.
  CHECK_OK(set_table(rawsock, XT_BPF_MODE_FD_PINNED, 0, "/tmp/b1/never"));
  sendto(tx, "dead2", 5, 0, (struct sockaddr*)&a, sizeof(a));
  CHECK(readable(rx, 2000), "unmatched packet arrives");
  n = recv(rx, buf, sizeof(buf), 0);
  CHECK(n == 5 && !memcmp(buf, "dead2", 5), "delivered dead2, n=%zd", n);

  // By fd.
  CHECK_OK(set_table(rawsock, XT_BPF_MODE_FD_ELF, dead, NULL));
  sendto(tx, "dead3", 5, 0, (struct sockaddr*)&a, sizeof(a));
  sendto(tx, "live3", 5, 0, (struct sockaddr*)&a, sizeof(a));
  CHECK(readable(rx, 2000), "live packet arrives (fd mode)");
  n = recv(rx, buf, sizeof(buf), 0);
  CHECK(n == 5 && !memcmp(buf, "live3", 5), "fd mode delivered live3, n=%zd", n);
  CHECK(!readable(rx, 200), "matched packet was dropped (fd mode)");

  // Rejected programs and paths.
  int dev = prog_load_dev("dev");
  CHECK_ERRNO(set_table(rawsock, XT_BPF_MODE_FD_ELF, dev, NULL), EINVAL);
  CHECK_ERRNO(set_table(rawsock, XT_BPF_MODE_FD_ELF, 9999, NULL), EBADF);
  CHECK_ERRNO(set_table(rawsock, XT_BPF_MODE_FD_PINNED, 0, "/tmp/b1/missing"), ENOENT);
  CHECK_ERRNO(set_table(rawsock, 7, 0, NULL), EINVAL);

  // Remove the rule: everything flows again.
  CHECK_OK(set_table(rawsock, -1, 0, NULL));
  sendto(tx, "dead4", 5, 0, (struct sockaddr*)&a, sizeof(a));
  CHECK(readable(rx, 2000), "delivered with no rule");
  PARITY_DONE();
}
