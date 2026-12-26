# Branch cleanup, 2026-12-26

Node `ops-cleanup-v0110`. Deleted remote branches that were merged, and (below) finished diagnosis branches (their head is in gvisor-windows `windows` or podman-portable `main`; `stub-commit` and `healthcheck-one-call` by identical patches). Restore one with `git push origin <sha>:refs/heads/<name>`.

Also deleted, unmerged, by the owner's decision (2026-12-26): finished diagnosis branches whose results are in the roadmap (podman-portable `diag/compose-cut-cp-hang`, `exec-hang-diag`, `exec-hang-nocatatonit`, `healthcheck-probe-timing`, `idle-profile-diag`, `limits-rep/*`, `linux-ab/*`, `teardown-cost2`, `teardown-cost3`, `teardown/*`; gvisor-windows `java-threads-ab`, `java-threads-ab2`, `slow-start`, `stub-spin-livelock`, `win-call-cpu`). They are in the table below.

Kept:
- podman-portable `edge-stuck-diag` and the 15 `edge-stuck-data-*`: diagnosis and data of the open node platform-commit-edge-stuck-engine.
- gvisor-windows `cluster-20261207.4`.
- Everything kept on 2026-12-10 (docs/branch-cleanup-2026-12-10.md): podman-portable `api-not-reachable-tcp`, `diag-cache`, `dir-fsync`, `gv-bump`, `nat-dump-test`, `vm-reserve`; gvisor-windows `dr-spike`, `pr-17083`, `stdin-hang-guest`, `upstream-merge-2026-11-30`.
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
| podman-portable | `diag/compose-cut-cp-hang` | cc86aeee9f5447904ca3cb694069468686620f0d |
| podman-portable | `exec-hang-diag` | 2e98a7ccc344c435fd0d2a581bf00106cbe7a2df |
| podman-portable | `exec-hang-nocatatonit` | cf323afedd674ca926a49e081cc05199de8c8543 |
| podman-portable | `healthcheck-probe-timing` | 01909e21b5d549cb75ed35dbb635682f441d15a3 |
| podman-portable | `idle-profile-diag` | 9fa050f02e9ef4d318e9e96115271117c56ae1c0 |
| podman-portable | `limits-rep/e0da98` | 0e23703a6930b2194ec02dc9a3cf85912d4f77ae |
| podman-portable | `limits-rep/vdso` | b491b7bca49d7c43d37b5cd04495a7770213f8e0 |
| podman-portable | `linux-ab/adr0064` | ba16a6d0138863554080d4d63839d52bb295e88d |
| podman-portable | `linux-ab/cputime-entries` | 401dbd2b7086064fb3c5bd37669859175b104787 |
| podman-portable | `linux-ab/cputime-final` | 9b9a73fba906eee925332abf9fa1d22af9c0e053 |
| podman-portable | `linux-ab/cputime-final-8` | 99127f772c0a6c18098cc936a256f7ec63606c0e |
| podman-portable | `linux-ab/digest-memo` | 6600cb8ab3889dd13da36b2af67e5e57bb273d6b |
| podman-portable | `teardown-cost2` | b0595cf4727b749b33aaa55a814f3167e74f6cba |
| podman-portable | `teardown-cost3` | ce824f8add82ca0aa987026efcfceeeac67ef8b3 |
| podman-portable | `teardown/base` | 361ed32497e84c81ef191d61b410df6e95ac0d3d |
| podman-portable | `teardown/cgroup` | 4bee06558852b63c456fd4a902dd3abe3d338500 |
| podman-portable | `teardown/fastpath` | f12ecb8fe227f826f31e779435ee5751630d3013 |
| podman-portable | `teardown/main-fp` | 429bfd7b7b101504165fb792fc861552de7ebbda |
| podman-portable | `teardown/main-work` | b2406ba0099a2f65ba4084871abf72f1a7e16f34 |
| podman-portable | `teardown/main-work2` | 7ea2f0d5867f59872beffae03940b1c7a43659d8 |
| podman-portable | `teardown/profile` | 4d8776a30b2e06df16651ba4b5cd40ce80f196c3 |
| podman-portable | `teardown/split` | c0f032009bbf1ebd0fdf971c7fc7acdfa24419a8 |
| gvisor-windows | `java-threads-ab` | 318d9d3919752b50fcb58cc344b521ffcec6e1cb |
| gvisor-windows | `java-threads-ab2` | 318d9d3919752b50fcb58cc344b521ffcec6e1cb |
| gvisor-windows | `slow-start` | 51ae92e0f27fc9346d184ed5a1c8fb3b1568e81b |
| gvisor-windows | `stub-spin-livelock` | af22f0791782f1845cf604d94c041e0b96790ad2 |
| gvisor-windows | `win-call-cpu` | 8081400ef48ee92f741291779a37245fd74f7e89 |
