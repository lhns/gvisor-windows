#define _GNU_SOURCE
// Experiment helper (net-published-port-dnat): attaches allow-all counting
// CGROUP_SKB programs (egress and ingress) on the cgroup2 root, as netd does
// with its own programs, then prints the counters every few seconds.
#include "ebpf_skb.h"

int main(int argc, char** argv) {
  int secs = argc > 1 ? atoi(argv[1]) : 600;
  if (cg_mount() < 0) perror("mount cgroup2 (may already be mounted)");
  int cg = open(CG_ROOT, O_RDONLY | O_DIRECTORY);
  uint32_t uids[] = {0, 101, 65534};
  int em = cnt_map(uids, 3), im = cnt_map(uids, 3);
  int ep = cnt_prog(em), ip = cnt_prog(im);
  printf("cg %d maps %d %d progs %d %d\n", cg, em, im, ep, ip);
  if (cg < 0 || ep < 0 || ip < 0) return 1;
  if (prog_attach(cg, ep, AT_EGRESS, 0) < 0 || prog_attach(cg, ip, AT_INGRESS, 0) < 0) {
    perror("attach");
    return 1;
  }
  printf("attached\n");
  fflush(stdout);
  for (int t = 0; t < secs; t += 5) {
    sleep(5);
    for (int i = 0; i < 3; i++) {
      struct cnt e = cnt_get(em, uids[i]), in = cnt_get(im, uids[i]);
      printf("t=%d uid %u egress %llu pkts ingress %llu pkts\n", t, uids[i], (unsigned long long)e.pkts, (unsigned long long)in.pkts);
    }
    fflush(stdout);
  }
  return 0;
}
