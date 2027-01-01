#define _GNU_SOURCE
// Experiment helper (net-published-port-dnat): lists the cgroup BPF programs
// attached anywhere under a cgroup2 mount, and optionally detaches them.
// Usage: cgbpf <cgroup2 dir> list|skb|all   (skb: detach INGRESS/EGRESS only)
#include <ftw.h>
#include <string.h>

#include "ebpf.h"

static int mode;  // 0 list, 1 skb, 2 all

static int prog_fd_by_id(uint32_t id) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, id);
  return bpf(13 /* BPF_PROG_GET_FD_BY_ID */, &a, ASZ);
}

static int visit(const char* path, const struct stat* sb, int flag, struct FTW* f) {
  (void)sb;
  (void)f;
  if (flag != FTW_D) return 0;
  int cg = open(path, O_RDONLY | O_DIRECTORY);
  if (cg < 0) return 0;
  for (uint32_t at = 0; at < 60; at++) {
    uint32_t ids[64], cnt = 64, flags = 0;
    if (prog_query(cg, at, ids, &cnt, &flags) < 0 || cnt == 0) continue;
    for (uint32_t i = 0; i < cnt && i < 64; i++) {
      int fd = prog_fd_by_id(ids[i]);
      unsigned char info[256];
      memset(info, 0, sizeof(info));
      char name[17] = {0};
      uint32_t type = 0;
      if (fd >= 0 && prog_info(fd, info) == 0) {
        type = g32(info, 0);
        memcpy(name, info + 64, 16);
      }
      int det = (mode == 2) || (mode == 1 && (at == AT_INGRESS || at == AT_EGRESS));
      long r = det && fd >= 0 ? prog_detach(cg, fd, at) : 0;
      printf("%s attach_type=%u flags=%u id=%u type=%u name=%s%s\n", path, at, flags, ids[i], type, name,
             det ? (r == 0 ? " DETACHED" : " detach-failed") : "");
      if (fd >= 0) close(fd);
    }
  }
  close(cg);
  return 0;
}

int main(int argc, char** argv) {
  if (argc < 3) return 2;
  mode = !strcmp(argv[2], "skb") ? 1 : !strcmp(argv[2], "all") ? 2 : 0;
  nftw(argv[1], visit, 32, FTW_PHYS);
  return 0;
}
