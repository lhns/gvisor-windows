# 0082. Policy routing in netstack: routing tables, FIB rules, fwmark and uid selectors

- Status: Accepted (owner, 2026-12-28: a connected Android network is part of the goal; follows Linux 6.6 fib_rules; zero cost with only the default rules)
- Date: 2026-12-28
- Relates to: ADR 0077 (milestone 5); the network scope question for M5 (is a connected Android network in M5?)

## Context
- Android's netd routes everything by policy routing. RouteController::Init (system/netd server/RouteController.cpp,
  android15-release) flushes all FIB rules except priority 0 (RTM_GETRULE dump + RTM_DELRULE), adds its rules
  (RTM_NEWRULE) and later, per network, routes into per-interface tables (RTM_NEWROUTE with RTA_TABLE).
  Attributes and actions it uses: FRA_PRIORITY, FRA_TABLE, FRA_FWMARK/FRA_FWMASK, FRA_IIFNAME, FRA_OIFNAME,
  FRA_UID_RANGE; FR_ACT_TO_TBL, FR_ACT_UNREACHABLE, FR_ACT_PROHIBIT; route types RTN_UNICAST, RTN_THROW,
  RTN_UNREACHABLE; RTA_TABLE, RTA_OIF, RTA_GATEWAY, RTA_DST, RTA_PRIORITY, RTA_METRICS; NLM_F_EXCL.
- Native end state in redroid 15 (android-probe 52173521000, inside/net.txt): 12 rules per family, e.g.
  `10000: from all fwmark 0xc0000/0xd0000 lookup legacy_system`, `11000: from all iif lo oif eth0 uidrange 0-0
  lookup eth0`, `16000: from all fwmark 0x10064/0x1ffff iif lo lookup eth0`, ..., `31000: from all fwmark 0x0/0xffff
  iif lo lookup eth0`, `32000: from all unreachable`; routes in tables eth0, eth0_local, local (and main).
  Sockets get their fwmark from netd's FwmarkServer (setsockopt SO_MARK on the app's fd before connect) and are
  matched by uid (sk_uid: the creating uid, changed by fchown on the socket).
- The Sentry's netstack has one routing table (stack.routeTable, longest prefix first) and its route netlink answers
  only LINK/ADDR/ROUTE; RTM_GETRULE gets EOPNOTSUPP, so netd's RouteController never initializes (all later
  RouteController operations fail). Measured on android-m5 (probe 52193469019, both legs): IpClient provisions
  eth0 and ConnectivityService reports "Active default network: 100", but netd's networkAddInterface(100, eth0)
  fails with EOPNOTSUPP (its rule messages) and every networkAddRouteParcel with ENODEV (no table for eth0), so
  none of Android's rules or per-network routes exist; the container still routes by table main. Natively all
  these calls succeed. SO_MARK is stored per socket already.
- Natively, after provisioning, table main has no default route (only the kernel's 172.17.0.0/16): the default lives
  in table eth0. Under runsc the docker-provided default stays in table main, so the container keeps connectivity
  only because Android's rules are not applied; policy routing must keep that working through Android's tables.
- M5's gate (am start of Settings) passes without any of this.

## Options
1. **Linux policy routing in netstack**, following net/core/fib_rules.c, net/ipv4/fib_rules.c, net/ipv6/fib6_rules.c
   and the table handling in net/ipv4/fib_frontend.c (Linux 6.6):
   - Tables: a map from table id to a route list (the existing list is table main, 254); table local (255) as Linux
     shows it in dumps, derived from NIC addresses (netstack keeps local delivery as today); table default (253).
     RTA_TABLE / rtm_table honoured on NEWROUTE/DELROUTE/GETROUTE; route types unicast, throw, unreachable,
     prohibit, blackhole.
   - Rules per family per netns: Linux's defaults (0 local, 32766 main, 32767 default); RTM_NEWRULE/DELRULE/
     GETRULE (dump) with the selectors above plus src/dst prefixes and tos if cheap; actions to_tbl, unreachable,
     prohibit, blackhole (goto/nop if needed); EEXIST/ENOENT/EINVAL as Linux; CAP_NET_ADMIN.
   - Lookup: route lookups get a key (mark, uid, oif, iif = lo for locally generated) from the endpoint (SO_MARK,
     the socket's uid, SO_BINDTODEVICE); rule walk in priority order, a throw route or a miss continues with the next
     rule; unreachable gives ENETUNREACH, prohibit EACCES, as Linux. Forwarded/incoming packets use iif.
   - No cost when unused: while the rule list is Linux's default set and only table main has routes, the stack
     keeps a nil policy pointer and FindRoute runs exactly today's code (one pointer test). The policy path exists
     only after a non-default rule or a non-main table route appears.
   - Socket uid: record the creating uid on netstack endpoints and update it on fchown of the socket (Linux sk_uid).
   - Size: medium-large (netlink encoding/decoding for rules and tables, the stack lookup key threaded through the
     endpoints' FindRoute callers in tcp/udp/icmp/raw/packet, tests).
2. **Netlink facade**: store rules and tables, answer dumps, keep routing on table main only. Android would show a
   network by accident with one interface (main still has docker's routes), but routing ignores Android's rules
   (per-network/per-uid routing, VPNs, unreachable rule), so it is not Linux behaviour. Rejected.
3. **Leave EOPNOTSUPP**: no Android network (apps cannot connect; Ethernet never becomes a network).

## Decision (proposed)
Option 1, only if the owner puts a connected network into M5 (or into the next milestone), built test-first:
parity cases with `ip rule`/`ip route` style netlink sequences (as netd sends them) natively and under runsc, rule
matching by fwmark/uid/oif with connect() outcomes, then the android-probe must show "Active default network: 100"
(Ethernet CONNECTED) and net.txt matching native.

## Consequences
- netstack gains per-netns rule lists and multiple tables; the default path is unchanged and costs one nil check.
- Android networks, per-app routing (fwmark/uid) and VPN routing work as on Linux; firewalling by uid stays with
  eBPF (ADR 0079).
- Checkpoint: rules and tables are saved with the stack (stateify), as the route table is.
