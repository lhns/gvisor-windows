# 2v: published port after `podman restart`

Verdict: with nat expressions dumped, netavark deletes the old container's dnat rule on teardown, and a published port answers Windows again after every `podman restart` (dev VM, rewrite-fxsave, two restarts in a row).

Node: `net-stale-dnat-after-restart`. Branch `nat-dump`.

## Symptom
On the dev VM (podman-portable dev-f8c9ff14 = a01691738), `podman run -p 127.0.0.1:15434:5432 postgres:16`, then `podman restart`: Windows connects to 127.0.0.1:15434, the connection is accepted and closed at once. Fresh containers work. Inside the engine, 127.0.0.1:15434 answered from the old container's address, not postgres.

## Cause
`nft list table inet netavark` in the engine still held the first instance's dnat rule ahead of the new one. Netavark removes a container's rules by listing them and matching each by its expressions. `natOp.Dump()` in `pkg/tcpip/nftables/nft_nat.go` was not implemented, so the dnat rule came back without its nat expression (printed as `ct mark set meta mark | 0x00001000 snat`), never matched, and stayed. Its traffic went to the old IP.

## Fix
`natOp.Dump` emits NFTA_NAT_TYPE, FAMILY, REG_ADDR_MIN/MAX, REG_PROTO_MIN/MAX (when set) and FLAGS (when non-zero), with registers formatted by `formatRegIdxForDump` as the other expressions do (a 32-bit register at a 16-byte boundary is dumped under its 16-byte name, as Linux does). Test: a `nat` case in `TestDumpOperations` that dumps a DNAT op and parses the dump back. nftables -race workflow: run 46262335189, green.

## Measurement (dev VM, podman-portable branch nat-dump-test, build dev-89eafee6)
| step | until pg_isready | SSLRequest from Windows via 127.0.0.1:15440 |
|---|---|---|
| first start (initdb) | 66.6 s | `N` (answered) |
| restart 1 | 4.5 s | `N` |
| restart 2 | 4.5 s | `N` |

Before the fix, the same Windows query after a restart got a closed connection.

## Open
- Other expressions without Dump (byteorder, last, ranged, route): netavark does not use them today.
- The podman-portable acceptance publishes a port only on a fresh container; a restart-then-query case goes into its CI with the Java/postgres job.
