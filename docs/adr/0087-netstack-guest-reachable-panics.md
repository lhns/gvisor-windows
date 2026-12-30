# 0087. Netstack: guest-reachable panics become drops or refusals

- Status: Proposed
- Date: 2026-12-30
- Relates to: ADR 0082 (policy routing, which made one site reachable), ADR 0079 (eBPF defects: the precedent);
  branch android-fix-double-nat (the trigger's own fix, built before this ADR)
- Audit: [0087-audit.md](0087-audit.md) (every site, its class, the guest input, Linux, upstream)

## Context
- Owner decision (2026-12-30): a container must never bring down the engine. Every panic that guest traffic or
  guest-installed state can reach becomes a dropped packet or a refused operation, plus a counted log line, with one
  test per case.
- Trigger: `stack/nat.go:122` ("packet already had NAT") ended podman-portable's whole engine when a container's
  legacy iptables NAT and netavark's nftables NAT handled one packet. Each rule system was validated correctly on
  its own; the panic came from their composition. In podman-portable every container's netns is a stack in the same
  Sentry, so one container's rules or packets reach code that serves all of them.
- Audit (base eecba1ec3; method, exclusions and the fork-only code read are in the appendix): 399 explicit sites
  (`panic(`, `Must*`; no `log.Fatalf`) in pkg/tcpip and the Sentry glue (netfilter, netlink incl. nftables,
  netstack, ebpfhooks), plus implicit sites (slicing, recursion) found by reading the rule-evaluation and forwarding
  paths and the upstream fixes made after our merge base (b5452935c, 2026-12-07).
  - R, reachable today: 7 sites in 6 cases.
    - R1 `nat.go:122`: double NAT.
    - R2 the IPv4 and IPv6 `handleForwardingError` default arms: a forwarded packet that hits a policy-routing
      `prohibit`/`blackhole`/`unreachable` rule or route (ADR 0082) returns an error the forwarding code does not
      expect.
    - R3 `header/checksum.go:76`: iptables REDIRECT in PREROUTING on an interface with no IPv4 address (a guest's
      tun device) stores an invalid NAT address.
    - R4 (implicit): an nftables verdict-map `goto` cycle passes validation, and `goto` recurses with no depth
      bound. The first matching packet overflows the goroutine stack, a Go fatal error that `recover()` cannot
      catch.
    - R5 (implicit): REJECT tcp-reset slices past a short TCP header (bad DataOffset).
    - R6 (implicit): a tun device added to a bridge makes the bridge slice a missing Ethernet header.
  - U, unsure: 2. U1: netlink `PutAttr` over 64 KiB on dump paths. U2: xt NAT targets in non-base nftables chains
    skip the hook check.
  - I, internal invariants: 394, in ten groups. 25 of them (I-distant) hold only because a validator in another
    file or package rejects the bad state at install time (iptables hook/target and underflow checks, nftables
    chain-type/hook and verdict-code checks, the packet-socket TPACKET version). That is the same shape as the
    trigger.
  - eBPF in the netstack (cgroup skb/sock, xt_bpf) already turns interpreter panics into a counted deny
    (`ebpf.execRecover`, `ebpfhooks.DefectMetric`). Nothing to add there.
- Upstream gVisor has all 391 non-fork panic lines verbatim. It has fixed R4 and U2 (325c756d1), R5 (65029521d) and
  R6 (f7a72b9a8) after our merge base. R2 is reachable only through this fork's policy routing. R1 and R3 are unchanged
  upstream as well. nftables is a TESTONLY flag upstream and on by default here (runsc/config/flags.go:174).

## Decision
1. **Port the upstream fixes first**: 325c756d1, 65029521d and f7a72b9a8, by merging upstream or cherry-picking
   them. They are tested upstream, and they close R4's install side, U2, R5 and R6 with Linux's behaviour.
2. **Fix the rest at the decision point, as Linux does.** Each remaining R site gets Linux's behaviour where the
   guest input enters. The deeper panic then becomes unreachable and stays as an invariant.
   - R1: android-fix-double-nat (NAT once per packet per hook). In addition, `handlePacket` drops and counts instead
     of panicking, as Linux's `nf_nat_setup_info` does (WARN_ON, NF_DROP).
   - R2: forwarding maps the route errors as Linux's `ip_error`/`ip6_pkt_prohibit` do. Unreachable and prohibit
     send the ICMP(v6) error and drop; blackhole drops silently. All of them count in the existing
     `Forwarding.Unrouteable`. This is correct behaviour, not a defect. ErrNotPermitted (an eBPF egress deny)
     becomes an ordinary drop. The default arm becomes drop plus a defect counter for any error added later.
   - R3: `RedirectTarget` drops when the incoming interface has no address (`nf_nat_redirect_ipv4/6` returns
     NF_DROP). `conn.ConfigureNAT`, the one sink of every NAT feeder, refuses an address of the wrong family. That
     check runs once per new connection, not per packet.
   - R4: the run-time side: `goto` counts against the same 16-level budget as `jump`. Linux applies that budget
     to `goto` at validation, so every ruleset Linux accepts still runs. Going past the budget drops the packet and
     counts it. The install-time errno is the native one; the parity case decides.
   - U1: traced during the build. If reachable, the dump is split as Linux does on EMSGSIZE.
3. **I-distant sites also become drop or refuse plus count.** They are cold default arms, so converting them costs
   nothing, and they are where the next composition bug will land. All other I groups stay panics: state machines,
   copy lengths, bookkeeping, init, parsing that is already bounded, NDP/SLAAC/DAD (disabled by the runsc
   configuration), dumps of our own state, and restore. They report bugs in the netstack itself. A drop would
   hide them and would not protect against any guest input.
4. **Mechanism.**
   - Counters: one package-level `tcpip.StatCounter` per site, in a `tcpip.Defects` struct. Package level, because
     `handlePacket`, `Target.Action` and the header helpers have no stack pointer, and because `netstack.Metrics`
     is shared by every netns stack in the Sentry anyway. This follows the `ebpfhooks.DefectMetric` precedent.
     socket/netstack registers each counter as `/netstack/defects/<site>`, the way it registers the stack stats
     (`mustCreateMetric`). A counter is an atomic add on the drop branch only.
   - Log: one `log.BasicRateLimitedLogger` per site (one line a minute), so a noisy site cannot hide another
     site's first line. Warning level, with the site and the counter value. Arguments are formatted on the drop
     branch only.
   - Drop semantics per path:
     - The hook returns its existing drop result: iptables `RuleDrop`/`chainDrop`, nftables `NF_DROP`.
     - In forwarding, a `ForwardingError` that the caller counts.
     - Where the result is discarded today (`IPTPerformNAT`'s deferred `handlePacket`), the defect marks the
       packet, and the hook checks the mark before it accepts.
     - Install paths return the native errno.
   - No blanket `recover()` around packet processing:
     - a panic in the middle of a packet leaves conntrack and table locks held, packet refcounts unbalanced and
       headers half rewritten;
     - Go fatal errors (stack overflow, concurrent map write) cannot be recovered anyway;
     - it would hide every real bug behind a drop.
     The eBPF interpreter keeps its `recover()`, because a program run has no state outside its own run state.
5. **Tests, one per case, written first (they panic or fail before the fix):**
   - Go unit tests, black-box, through the exported stack API with channel link endpoints. They follow the
     pattern of pkg/tcpip/stack/policytest and of the fix branch's pkg/tcpip/tests/nat, in a new package
     pkg/tcpip/tests/defects. The fork has no test files in pkg/tcpip/stack, network/ipv4 or network/ipv6, and
     upstream's helpers (checker, testutil) are not in the fork. nftables cases go in pkg/tcpip/nftables's
     internal tests.
     - I-distant cases install the bad table directly through `IPTables.ReplaceTable` or the nftables API,
       bypassing the Sentry validator.
     - Each test asserts the drop, the counter, and that nothing panicked.
     - Both packages are added to test/parity/gotest.txt.
   - linux-parity C cases, compared against a native run, where one guest can trigger the case through syscalls:
     - R3: a tun device without an address and an iptables REDIRECT rule. A write to the tun device must not kill
       the engine, and the packet is dropped as natively.
     - R4: an nft batch with a vmap goto cycle fails as natively.
     - R2: a netns with forwarding and `ip rule ... prohibit`. The forwarded packet gets the same ICMP error as
       natively.
     - R5 and R6: upstream's syscall tests carry over as parity cases.
6. **Zero cost on hot paths.** The only new work on a packet path is one family check when a REDIRECT rule fires
   or a connection is first NATed, and one integer compare per nftables `goto`. Everything else changes default
   arms, error arms or install-time validation. Built after android-fix-double-nat merges, on top of it.

## Consequences
- A guest can no longer stop the Sentry through the known R cases. A bad rule or packet costs a drop, a counter and
  one log line a minute per site.
- The 369 remaining panics stay. A future change that makes one of them guest-reachable is found by its test or a
  crash, not hidden. The audit appendix is the list to re-check when policy routing, nftables or the NDP sysctls
  (accept_ra, autoconf, dad_transmits) change, or when upstream is merged.
- Behaviour visible to guests moves toward Linux: forwarded packets to prohibit/unreachable routes get ICMP errors,
  vmap goto cycles and misplaced xt NAT targets are refused, and tun devices cannot join a bridge.
- R1 and R3 are unchanged upstream. Per fork policy, we file no upstream PRs.
- Open for the owner:
  1. Convert the 25 I-distant sites (recommended above), or limit the work to R and confirmed U?
  2. Fuzzing: add fuzz targets to find implicit sites that the grep cannot see. Candidates: the iptables
     `SetEntries` blob, nftables batch-then-evaluate, and route/rule netlink. Some fork-only code was not read for
     implicit sites (ebpf_sock.go, winnat/tcp.go, veth, tcp/accept.go). In this ADR, or as a separate roadmap node?
  3. Should CI (unit and parity runs) fail on any nonzero `/netstack/defects/*` counter, so that drops do not hide
     netstack bugs in tests?
