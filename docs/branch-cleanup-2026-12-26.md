# Branch cleanup, 2026-12-26

Node `ops-cleanup-v0110`. Deleted remote branches that were merged (their head is in gvisor-windows `windows` or podman-portable `main`; `stub-commit` and `healthcheck-one-call` by identical patches). Restore one with `git push origin <sha>:refs/heads/<name>`.

Kept, unmerged (owner to decide):
- podman-portable `edge-stuck-diag` and the 15 `edge-stuck-data-*`: diagnosis and data of the open node platform-commit-edge-stuck-engine.
- podman-portable `diag/compose-cut-cp-hang` (cploop of engine-win-api-hang-after-cp), `exec-hang-diag`, `exec-hang-nocatatonit`, `healthcheck-probe-timing`, `idle-profile-diag`, `limits-rep/*`, `linux-ab/*`, `teardown-cost2`, `teardown-cost3`, `teardown/*`: diagnosis branches whose results are recorded in the roadmap.
- podman-portable `api-not-reachable-tcp`, `diag-cache`, `dir-fsync`, `gv-bump`, `nat-dump-test`, `vm-reserve`: kept on 2026-12-10 (docs/branch-cleanup-2026-12-10.md).
- gvisor-windows `java-threads-ab`, `java-threads-ab2` (appspeed Java heap diagnosis), `slow-start`, `stub-spin-livelock`, `win-call-cpu`, `cluster-20261207.4`: unmerged diagnosis or experiment branches.
- gvisor-windows `dr-spike`, `pr-17083`, `stdin-hang-guest`, `upstream-merge-2026-11-30`: kept on 2026-12-10.
- Upstream mirror branches (`master`, `go`, `release/*`, `test/*`, `dependabot/*`, `pgo/*`) are not ours.

| repo | branch | head |
|---|---|---|
| gvisor-windows | `abs-sleep-early` | d1798cf6f9a736e06588a4f588648a938343d5fb |
| gvisor-windows | `ch-cold` | 26002015b0bef451e45b1007dee6074745f20cc8 |
| gvisor-windows | `content-id-evict` | 352f6e3d000f83c1eaacda96e2c296b74a45b66a |
| gvisor-windows | `content-id-test-flake` | 9a13eccbc09058671b7cc49d8c1c1c3e0c8c0194 |
| gvisor-windows | `cpu-charge-cputime` | 2b753eff3102363c1184b7b4526116c119d00339 |
| gvisor-windows | `digest-memo` | 6d2cc1a0d0467fdfe798182ac70d983a8162376a |
| gvisor-windows | `dotnet-events` | 0482b14323e7319564fc949eaee7b79365951bd3 |
| gvisor-windows | `dotnet-events-ab` | 0482b14323e7319564fc949eaee7b79365951bd3 |
| gvisor-windows | `fast-scan` | 9c99045bdde337c9f2c3f216ea684acf65d21ea7 |
| gvisor-windows | `fs-near-veneers` | 2d8962d678a808e47cf886ba64bfb4511b9cd27d |
| gvisor-windows | `fs-reloc-cut` | 6178ff514307baa16d66414ec4ec16db36cc5d5d |
| gvisor-windows | `fs-reloc-lazy` | 8d1ecc6209eb0f969eba7b7cf0fb505c751a7a6c |
| gvisor-windows | `fs-reloc-rewrite` | 41e8c399576a056b91d2a3781a228ddf75668d81 |
| gvisor-windows | `fs-veneer-cost` | 8a3dca5836b02f8ecd172bede062519a6a1ae12f |
| gvisor-windows | `keyring-release` | 381024076ff3846d3a8cd1b67f351b7b7bc8eb2c |
| gvisor-windows | `native-fs-guarantee` | 5ac04e33a58e188bd34bd3fc9acea9728670e8bf |
| gvisor-windows | `parity-defects` | 60366a14fb612e2c33010720d84d5bf819c10036 |
| gvisor-windows | `patchcache-disk` | c968d75ad869c13073bd836d9fa0eedefc06b999 |
| gvisor-windows | `py-known` | 408c3b4031ff511e75ad34153b61467a9fb6c8db |
| gvisor-windows | `rw-ab` | 26002015b0bef451e45b1007dee6074745f20cc8 |
| gvisor-windows | `stub-commit` | 47963301e8ffb6787f44faeea4fd0eef94d5b454 |
| gvisor-windows | `textcache-grow` | 03b87add4aa812c4a16548cefc27ee0d7b2e5e7c |
| gvisor-windows | `traced-leader-exit` | bb7608bc9b0e6fa7dee6c3fb5ab4a264e9056a9b |
| podman-portable | `clickhouse-checksum-row` | a13c92d7fbe077fd9e81d05231e61af346b09fb3 |
| podman-portable | `clickhouse-workaround` | 08082ca946acd0e6e8280b6392955dffe8736e33 |
| podman-portable | `cpu-charge-cputime` | af9c5f059acd41bf4c2382dbe9319a9e766c86df |
| podman-portable | `cpu-charge-cputime-2` | 9b520667e5bd810329d49d12bc2cf1dbca4942bb |
| podman-portable | `cpu-charge-cputime-base` | 9b520667e5bd810329d49d12bc2cf1dbca4942bb |
| podman-portable | `cpu-charge-cputime-diag` | 9933de7825fd131a1c2dcfe62bbaa100dc29b400 |
| podman-portable | `cpu-charge-cputime-red` | 5efa9a98e84bd6efe9d1fc815535249cef5fb7b6 |
| podman-portable | `healthcheck-one-call` | de91fd055f257eb38b96cd633605f24a18f91b7d |
| podman-portable | `healthcheck-one-call-main` | bcad79a195d1b22fdd69346c37e3c36a1f839a54 |
| podman-portable | `parity-defects` | 49c0dc520e593d852ede5054242c56a488b9aa32 |
| podman-portable | `pin-dotnet` | 9e27aafbcbb8b91b30906b88ea364373efba5d41 |
| podman-portable | `pin-memo` | 9f1f63c8dc9a95bbb28120485eefdfe10fd67f61 |
| podman-portable | `pin-textcache` | 63add5b512f7242e4211bbbf4e44290142ee5f75 |
| podman-portable | `pin-traced-exit` | 111b7abaa4e34f1239c6d84a719869d2d57a183b |
| podman-portable | `teardown-cost` | 40924b96795b40b1c725a424e784e22c1372d246 |
| podman-portable | `textcache-option` | 09ce67c7f11bd95a56ffbcca28e2a052a28d1b53 |
| podman-portable | `zombie-red` | c557d30c1f53382faacc4cbb090282449871bd8c |
