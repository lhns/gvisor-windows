// netd's RTM_NEWRULE/RTM_DELRULE sequence (RouteController.cpp) and the rule semantics around
// it (net/core/fib_rules.c fib_nl_newrule/fib_nl_delrule/rule_find, fib_default_rule_pref):
// flush everything but priority 0, install Android's 11 rules per family, dump them back in
// order (equal priorities keep insertion order), EEXIST with NLM_F_EXCL, ENOENT, deletion by a
// subset of attributes (first match), the default priority, invalid rules, and EPERM without
// CAP_NET_ADMIN (dumps stay allowed).
#include "rtnl.h"
#include <sys/wait.h>

static int fd, eth0, tbl;

#define LEGACY_NETWORK 98
#define LEGACY_SYSTEM 99
#define LOCAL_NETWORK 97

static int android_rules(int fam, rrule *v) {
  int n = 0;
  rrule r;
#define ADD(r) v[n++] = (r)
  r = rule_tbl(fam, 10000, LEGACY_SYSTEM); rule_mark(&r, 0xc0000, 0xd0000); ADD(r);
  r = rule_tbl(fam, 11000, tbl); rule_iif(&r, "lo"); rule_oif(&r, "eth0"); rule_uid(&r, 0, 0); ADD(r);
  r = rule_tbl(fam, 16000, LOCAL_NETWORK); rule_mark(&r, 0x10063, 0x1ffff); rule_iif(&r, "lo"); ADD(r);
  r = rule_tbl(fam, 16000, tbl); rule_mark(&r, 0x10064, 0x1ffff); rule_iif(&r, "lo"); ADD(r);
  r = rule_tbl(fam, 17000, tbl); rule_iif(&r, "lo"); rule_oif(&r, "eth0"); ADD(r);
  r = rule_tbl(fam, 18000, LEGACY_SYSTEM); rule_mark(&r, 0, 0x10000); ADD(r);
  r = rule_tbl(fam, 19000, LEGACY_NETWORK); rule_mark(&r, 0, 0x10000); ADD(r);
  r = rule_tbl(fam, 20000, LOCAL_NETWORK); rule_mark(&r, 0, 0x10000); ADD(r);
  r = rule_tbl(fam, 23000, tbl); rule_mark(&r, 0x64, 0x1ffff); rule_iif(&r, "lo"); ADD(r);
  r = rule_tbl(fam, 31000, tbl); rule_mark(&r, 0, 0xffff); rule_iif(&r, "lo"); ADD(r);
  r = rule_new(fam, FR_ACT_UNREACHABLE); rule_prio(&r, 32000); ADD(r);
  return n;
}

// Same rule? Everything a dump reports except the header flags.
static int same(const rrule *a, const rrule *b) {
  return a->family == b->family && a->action == b->action && a->prio == b->prio &&
         (a->action != FR_ACT_TO_TBL || a->table == b->table) && a->mark == b->mark && a->mask == b->mask &&
         !strcmp(a->iif, b->iif) && !strcmp(a->oif, b->oif) &&
         ((a->seen & B(FRA_UID_RANGE)) == (b->seen & B(FRA_UID_RANGE))) && a->uid0 == b->uid0 && a->uid1 == b->uid1;
}

static void flush_but_0(int fam) {  // what netd does: dump, delete every rule with priority != 0 by echoing it
  int n = rule_flush_echo(fd, fam);
  CHECK(n >= 0, "flush by echo (family %d): %s", fam, nl_errname(n));
  rrule v[64];
  int left = rule_dump(fd, fam, v, 64);
  CHECK(left == 1 && v[0].prio == 0, "family %d: %d rules left after the echo flush, want only priority 0", fam, left);
  // Linux has rule 32766 (main) in both families and 32767 (default) in IPv4 to delete.
  CHECK(n == (fam == AF_INET ? 2 : 1), "family %d: echo flush deleted %d rules", fam, n);
}

static void check_set(int fam, const rrule *want, int nw, int with_local) {
  rrule v[64];
  int n = rule_dump(fd, fam, v, 64);
  CHECK(n == nw + (with_local ? 1 : 0), "family %d: %d rules, want %d", fam, n, nw + (with_local ? 1 : 0));
  int o = 0;
  if (with_local && n > 0) { CHECK(v[0].prio == 0 && v[0].table == RT_TABLE_LOCAL, "rule 0 first"); o = 1; }
  for (int i = 0; i < nw && i + o < n; i++) {
    if (!same(&v[i + o], &want[i])) {
      printf("rule %d differs:\n got:", i);
      rule_print(&v[i + o]);
      printf(" want:");
      rule_print(&want[i]);
      CHECK(0, "family %d rule %d", fam, i);
    }
  }
}

static void unprivileged(void) {
  pid_t p = fork();
  if (p == 0) {
    setresgid(65534, 65534, 65534);
    setresuid(65534, 65534, 65534);
    int s = rt_open();
    rrule v[64];
    CHECK(rule_dump(s, AF_INET, v, 64) > 0, "unprivileged dump");
    rrule r = rule_tbl(AF_INET, 5000, 1234);
    CHECK(rule_op(s, RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, &r) == -EPERM, "unprivileged NEWRULE");
    rrule d = rule_new(AF_INET, 0);
    rule_prio(&d, 32766);
    CHECK(rule_op(s, RTM_DELRULE, 0, &d) == -EPERM, "unprivileged DELRULE");
    fflush(stdout);
    _exit(parity_failed);
  }
  int st;
  waitpid(p, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "unprivileged child failed (status %#x)", st);
}

int main(void) {
  fd = rt_open();
  eth0 = eth0_index();
  tbl = 1000 + eth0;
  rrule want[2][16];
  int nw[2];
  const int fams[2] = {AF_INET, AF_INET6};
  for (int f = 0; f < 2; f++) {
    flush_but_0(fams[f]);
    rrule left[8];
    int n = rule_dump(fd, fams[f], left, 8);
    CHECK(n == 1 && left[0].prio == 0, "after flush: %d rules", n);
    nw[f] = android_rules(fams[f], want[f]);
    for (int i = 0; i < nw[f]; i++) {
      int e = RULE_ADD(fd, &want[f][i]);
      CHECK(e == 0, "family %d: NEWRULE prio %u: %s", fams[f], want[f][i].prio, nl_errname(e));
    }
    check_set(fams[f], want[f], nw[f], 1);
  }

  // The first dump of the full set, as Android's own dump shows it.
  rrule v[64];
  int n = rule_dump(fd, AF_INET, v, 64);
  for (int i = 0; i < n; i++) rule_print(&v[i]);

  // NLM_F_EXCL: the same rule again is EEXIST; without EXCL a duplicate is added.
  CHECK(RULE_ADD(fd, &want[0][0]) == -EEXIST, "duplicate with EXCL");
  CHECK(RULE_ADD(fd, &want[0][4]) == -EEXIST, "duplicate with EXCL (iif/oif)");
  CHECK(rule_op(fd, RTM_NEWRULE, NLM_F_CREATE, &want[0][0]) == 0, "duplicate without EXCL");
  CHECK(rule_dump(fd, AF_INET, v, 64) == nw[0] + 2, "duplicate was added");
  rule_del_prio(fd, AF_INET, 10000);
  CHECK(rule_dump(fd, AF_INET, v, 64) == nw[0] + 1, "one duplicate deleted");
  CHECK(RULE_ADD(fd, &want[1][0]) == -EEXIST, "ipv6 duplicate with EXCL");

  // ENOENT.
  rrule d = rule_new(AF_INET, 0);
  rule_prio(&d, 12345);
  CHECK(RULE_DEL(fd, &d) == -ENOENT, "DELRULE of a missing priority");
  d = rule_tbl(AF_INET, 10000, 1234);
  CHECK(RULE_DEL(fd, &d) == -ENOENT, "DELRULE with a wrong table");

  // A subset of attributes: priority only deletes the first of the two 16000 rules.
  d = rule_new(AF_INET, 0);
  rule_prio(&d, 16000);
  CHECK(RULE_DEL(fd, &d) == 0, "DELRULE prio 16000");
  n = rule_dump(fd, AF_INET, v, 64);
  int c16 = 0;
  for (int i = 0; i < n; i++)
    if (v[i].prio == 16000) { c16++; CHECK(v[i].table == (uint32_t)tbl && v[i].mark == 0x10064, "the second 16000 rule is left"); }
  CHECK(c16 == 1, "one 16000 rule left (%d)", c16);
  // Re-adding the first one goes behind the remaining rule of the same priority.
  CHECK(RULE_ADD(fd, &want[0][2]) == 0, "re-add 16000");
  n = rule_dump(fd, AF_INET, v, 64);
  int pos = 0;
  for (int i = 0; i < n; i++)
    if (v[i].prio == 16000) { pos++; CHECK(pos != 1 || v[i].mark == 0x10064, "old rule first"); CHECK(pos != 2 || v[i].mark == 0x10063, "new rule second"); }
  // By table only (action to_tbl): the first rule using table `tbl`, which is the 11000 one.
  d = rule_new(AF_INET, FR_ACT_TO_TBL);
  rule_table(&d, tbl);
  CHECK(RULE_DEL(fd, &d) == 0, "DELRULE by table");
  n = rule_dump(fd, AF_INET, v, 64);
  for (int i = 0; i < n; i++) CHECK(v[i].prio != 11000, "rule 11000 should be gone");
  // By mark.
  d = rule_new(AF_INET, 0);
  rule_mark(&d, 0x64, 0x1ffff);
  CHECK(RULE_DEL(fd, &d) == 0, "DELRULE by mark");
  n = rule_dump(fd, AF_INET, v, 64);
  for (int i = 0; i < n; i++) CHECK(v[i].prio != 23000, "rule 23000 should be gone");

  // A rule without FRA_PRIORITY gets the second rule's priority minus one.
  rrule np = rule_new(AF_INET, FR_ACT_TO_TBL);
  rule_table(&np, 2000);
  CHECK(RULE_ADD(fd, &np) == 0, "NEWRULE without priority");
  n = rule_dump(fd, AF_INET, v, 64);
  int found = 0;
  for (int i = 0; i < n; i++)
    if (v[i].table == 2000) {
      found = 1;
      CHECK(i == 1 && v[i].prio == v[2].prio - 1, "default priority %u at index %d (next %u)", v[i].prio, i, v[2].prio);
      printf("default priority: %u\n", v[i].prio);
    }
  CHECK(found, "rule for table 2000 missing");

  // Invalid rules.
  rrule bad = rule_new(AF_INET, FR_ACT_TO_TBL);
  rule_prio(&bad, 5000);
  int e = RULE_ADD(fd, &bad);
  // Natively accepted (table 0): the lookup would simply find nothing.
  CHECK(e == 0, "to_tbl without a table: %s", nl_errname(e));
  if (e == 0) rule_del_prio(fd, AF_INET, 5000);
  bad = rule_new(AF_INET, FR_ACT_GOTO);
  rule_prio(&bad, 5000);
  rule_goto(&bad, 5000);
  e = RULE_ADD(fd, &bad);
  CHECK(e == -EINVAL, "goto self: %s", nl_errname(e));
  bad = rule_new(AF_INET, FR_ACT_GOTO);
  rule_prio(&bad, 5000);
  rule_goto(&bad, 4000);
  e = RULE_ADD(fd, &bad);
  CHECK(e == -EINVAL, "backward goto: %s", nl_errname(e));
  bad = rule_new(AF_INET, FR_ACT_GOTO);
  rule_prio(&bad, 5000);
  e = RULE_ADD(fd, &bad);
  CHECK(e == -EINVAL, "goto without target: %s", nl_errname(e));
  bad = rule_new(AF_INET, FR_ACT_UNREACHABLE);
  rule_prio(&bad, 5000);
  rule_table(&bad, 100);
  e = RULE_ADD(fd, &bad);
  CHECK(e == 0, "unreachable with a table (ignored): %s", nl_errname(e));
  if (e == 0) rule_del_prio(fd, AF_INET, 5000);
  bad = rule_new(AF_INET, 77);
  rule_prio(&bad, 5000);
  e = RULE_ADD(fd, &bad);
  // fib4_rule_configure does not validate the action: any value is stored.
  CHECK(e == 0, "unknown action 77: %s", nl_errname(e));
  if (e == 0) rule_del_prio(fd, AF_INET, 5000);
  bad = rule_tbl(AF_INET, 5000, 100);
  rule_iif(&bad, "nosuch0");
  e = RULE_ADD(fd, &bad);
  CHECK(e == 0, "iif of a missing device is accepted: %s", nl_errname(e));
  rule_del_prio(fd, AF_INET, 5000);
  bad = rule_tbl(AF_INET, 5000, 100);
  bad.tos = 0xff;
  e = RULE_ADD(fd, &bad);
  CHECK(e == -EINVAL, "tos 0xff: %s", nl_errname(e));
  // Priorities are 32 bits, 0xffffffff is allowed? A priority only the local rule may have: 0 is allowed again.
  bad = rule_tbl(AF_INET, 0, 100);
  e = RULE_ADD(fd, &bad);
  CHECK(e == 0, "second priority-0 rule: %s", nl_errname(e));

  unprivileged();
  PARITY_DONE();
}
