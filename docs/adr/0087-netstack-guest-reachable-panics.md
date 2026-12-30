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
- Audit (base eecba1ec3, method and exclusions in the appendix): 399 explicit sites (`panic(`, `Must*`; no
  `log.Fatalf`) in pkg/tcpip and the Sentry glue (netfilter, netlink incl. nftables, netstack, ebpfhooks).
  - R, reachable today: 5. `nat.go:122` (R1); IPv4 and IPv6 `handleForwardingError` default arms (R2): a
    forwarded packet that hits a policy-routing `prohibit`/`blackhole`/`unreachable` rule or route (ADR 0082) gets
    an error the forwarding code does not expect; `header/checksum.go:76` (R3): iptables REDIRECT in PREROUTING on
    an interface without an IPv4 address (a guest's tun device) rewrites the destination with an invalid address;
    and one implicit site (R4): an nftables verdict-map `goto` cycle is accepted (set-element verdicts are not
    loop-checked) and `goto` recurses without a depth bound, so the first matching packet overflows the goroutine
    stack. R4 is a Go fatal error, which `recover()` cannot catch.
  - U, unsure: 2. Netlink `PutAttr` over 64 KiB on dump paths (U1); xt NAT targets in non-base nftables chains skip
    the hook check (U2).
  - I, internal invariants: 394, in ten groups. 23 of them (I-distant) hold only because a validator in another
    file or package rejects the bad state at install time (iptables hook/target and underflow checks, nftables
    chain-type/hook and verdict-code checks): the same shape as the trigger.
  - eBPF in the netstack (cgroup skb/sock, xt_bpf) already turns interpreter panics into a counted deny
    (`ebpf.execRecover`, `ebpfhooks.DefectMetric`); nothing to add there.
- Upstream gVisor has all of these panic lines (391 of 399 verbatim; the other 8 are fork constants). R2 is
  reachable only through this fork's policy routing; R4 exists upstream behind nftables, which is off by default
  there and on by default here (runsc/config/flags.go:174).

## Decision
1. **Fix at the decision point, as Linux does.** Each R site gets Linux's behaviour where the guest input enters,
   and the deeper panic becomes unreachable (it stays as an invariant):
   - R1: android-fix-double-nat (NAT once per packet per hook). In addition `handlePacket` drops and counts instead
     of panicking, as Linux's `nf_nat_setup_info` does (WARN_ON, NF_DROP).
   - R2: forwarding maps the route errors as Linux's `ip_error`/`ip6_pkt_prohibit` do: unreachable and prohibit
     send the ICMP(v6) error and drop, blackhole drops silently, all counted in the existing
     `Forwarding.Unrouteable`. This is correct behaviour, not a defect. The default arm becomes drop + defect
     counter for any error added later.
   - R3: `RedirectTarget` drops when the incoming interface has no address (`nf_nat_redirect_ipv4/6`: NF_DROP).
   - R4: install-time loop and depth validation that follows verdict-map elements (Linux
     `nft_chain_validate`/`nft_setelem_validate`: ELOOP refuses the batch), and at run time `goto` counts against
     the same 16-level budget as `jump`. Linux applies that budget to `goto` at validation, so every ruleset Linux
     accepts still runs. Exceeding the budget drops the packet and counts it.
   - U1, U2: traced first during the build; if reachable, the same treatment (U1: split the dump like Linux's
     EMSGSIZE path; U2: the hook check walks the chains that jump to the rule's chain, then EINVAL).
2. **I-distant sites also become drop or refuse plus count.** They are cold default arms, so converting them costs
   nothing, and they are where the next composition bug will land. All other I groups (state machines, copy
   lengths, bookkeeping, init, parsing already bounded, config-disabled NDP/SLAAC/DAD, dumps of our own state,
   restore) stay panics: they report bugs in the netstack itself, and a drop would hide those without protecting
   against any guest input.
3. **Mechanism.**
   - Counters: one `*StatCounter` per site in a new `tcpip.Stats.Defects` struct. `Stats.FillIn` allocates it, and
     `netstack.Metrics` (shared by every netns stack in the Sentry) registers each counter as
     `/netstack/defects/<site>`, the way the existing stack stats are registered. A counter is an atomic add on the
     drop branch only.
   - Log: one package-level `log.BasicRateLimitedLogger` (one line per minute per process), warning level, with the
     site name and the counter value. Arguments are formatted only on the drop branch.
   - Drop semantics per path: the hook returns its existing drop result (iptables `RuleDrop`/`chainDrop`, nftables
     `NF_DROP`, forwarding returns a `ForwardingError` the caller counts). Install paths return the Linux errno:
     ELOOP, EINVAL or EOPNOTSUPP.
   - No blanket `recover()` around packet processing. A panic mid-packet leaves conntrack and table locks held,
     packet refcounts unbalanced and headers half rewritten. Go fatal errors (stack overflow, concurrent map write)
     are not recoverable anyway. Recovering would also hide every real bug behind a drop. The eBPF interpreter keeps
     its `recover()` because a program run has no state outside its own run state.
4. **Tests, one per case, written first (they panic or fail before the fix):**
   - Go unit tests for packet-path cases and every I-distant conversion. Each test builds the bad state directly
     (bypassing the validator where needed), sends the packet, and asserts the drop, the counter and that nothing
     panicked. Placed in pkg/tcpip/stack, pkg/tcpip/network/ipv4, pkg/tcpip/network/ipv6, pkg/tcpip/nftables and
     pkg/tcpip/tests/nat (the fix branch adds that one). Each package is listed in test/parity/gotest.txt.
   - linux-parity C cases where one guest can trigger the case through syscalls, compared against a native run:
     R3 (tun device without an address plus an iptables REDIRECT rule: a write to the tun device must not kill the
     engine, and the packet is dropped as natively), R4 (an nft batch with a vmap goto cycle: the batch fails with
     ELOOP as natively), R2 (a netns with forwarding and an `ip rule ... prohibit`: the forwarded packet gets the
     same ICMP error as natively), and U2 if it is confirmed (EINVAL).
5. **Zero cost on hot paths.** The only new work on a packet path: one `IsValid()` when a REDIRECT rule fires, and
   one integer compare per nftables `goto`. Everything else changes default arms, error arms or install-time
   validation. Built after android-fix-double-nat merges, on top of it.

## Consequences
- A guest can no longer stop the Sentry through the five known R sites; a bad rule or packet costs a drop, a
  counter and one log line a minute.
- The 371 remaining panics stay. A future change that makes one of them guest-reachable is found by its test or a
  crash, not hidden. The audit appendix is the list to re-check when policy routing, nftables or the NDP sysctls
  (I-config: accept_ra, autoconf, dad_transmits) change.
- Two behaviour changes visible to guests, both toward Linux: forwarded packets to prohibit/unreachable routes now
  get ICMP errors, and vmap goto cycles are refused with ELOOP.
- Upstream keeps the same sites; we file no upstream PRs (fork policy).
- Open for the owner:
  1. Convert the 23 I-distant sites (recommended above), or limit the work to R and confirmed U?
  2. Fuzzing: add fuzz targets for the iptables `SetEntries` blob, nftables batch-then-evaluate, and route/rule
     netlink, to find implicit sites the grep cannot see. In this ADR, or as a separate roadmap node?
  3. Should CI (unit and parity runs) treat any nonzero `/netstack/defects/*` counter as a failure, so drops do not
     hide netstack bugs in tests?
