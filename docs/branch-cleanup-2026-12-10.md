# Branch cleanup, 2026-12-10

Node `ops-stale-branches`. Deleted remote branches that were merged (their head is in gvisor-windows `windows` or podman-portable `pin-post070`; `adr-memory-limit-warn` by identical patches). Restore one with `git push origin <sha>:refs/heads/<name>`.

Kept, unmerged:
- podman-portable `api-not-reachable-tcp`: interim TCP-only API fix, superseded by ADR 0013.
- podman-portable `diag-cache`: one-off file-cache diagnostic.
- podman-portable `dir-fsync`: sqlite directory-sync script change and a test pin (results 3v).
- podman-portable `gv-bump`, `nat-dump-test`: pin experiments of 2026-11-29.
- podman-portable `vm-reserve`: pin for one dev VM check, not for main.
- gvisor-windows `dr-spike`: DynamoRIO spike, ADR 0048 (draft).
- gvisor-windows `pr-17083`: an upstream-style unix connect fix, never merged.
- gvisor-windows `stdin-hang-guest`: seqclose guest test, never merged.
- gvisor-windows `upstream-merge-2026-11-30`: an old upstream merge.
- Upstream mirror branches (`master`, `go`, `release/*`, `test/*`, `dependabot/*`, `pgo/*`) are not ours.

| repo | branch | head |
|---|---|---|
| podman-portable | `adr-memory-limit` | 752a3ca164aca6421fac8151960a07aebb3dbb51 |
| podman-portable | `adr-memory-limit-warn` | 9699eacd44267bb4fa0c218e5fa9c176afc95fe0 |
| podman-portable | `api-not-reachable` | fba3caad2d3cc3a9e1261c86374ca6337b454f09 |
| podman-portable | `app-check` | d2ba4756eb36f080458f015b97e941bb5c03add8 |
| podman-portable | `ci-gaps` | 582216758716db7b16d43edb02a6d14ba89261d0 |
| podman-portable | `cleanup` | 4ef640355a3b49239e98a15750850d379d01066e |
| podman-portable | `coverage` | e4394ef4258d9a305268ac094274225b28403f46 |
| podman-portable | `defects-2` | 2c4fdd37c5891f0ea51cfa3af7609afa977dd3a7 |
| podman-portable | `engine-docker-socket` | cce990d21883097627046453d2858cdede7813c3 |
| podman-portable | `fs-defects-1` | 40840a6dd75b247c36b4e11ac3ef3aa7edc65e3a |
| podman-portable | `hard-apps` | a025707845f0f1763db2d471d78d2eb896107f20 |
| podman-portable | `healthcheck-sched` | 72d4f4570163565d59987701f7f459b139212e7b |
| podman-portable | `isolation` | 39548893fc04134798705c19fa5d9e69e9c65d72 |
| podman-portable | `share-handle-option` | 08a3a67791d9783b9431c70ae7cdd27de3f771c3 |
| podman-portable | `space-reserve` | 41e9cb34277c5fc427cf2dbec7f895c04a452213 |
| podman-portable | `stdin-hang` | 3d91b9d2b5a019b4e0bdfa859360ce3bdfadc56c |
| podman-portable | `store-check` | 17d369b9a4cc83facb06510b6b1d7fc050d7f2e0 |
| podman-portable | `train-1` | 7c45b68f7646956e329a0503f2c09dad1fee3ff0 |
| podman-portable | `train-2` | 52682f895806b64f62bf03a2f3f927e45a2ec15c |
| podman-portable | `train-5` | 393903d2f5d949e17cba8179d47dfe1c8c5c1b62 |
| podman-portable | `train-5d` | 3418fe8a04aaee8107b8d41ae21d4953120745ad |
| podman-portable | `workloads` | 09d0df39d98dea66c92ed3932432b614b1bbfbbb |
| podman-portable | `workloads-agent-workspace` | 25fcb448a4ae2de2ed7e9f0ae7b143cd47f9714e |
| gvisor-windows | `adr-memory-limit` | 086f1ce66f10da9df3c6186f2c952adad97860ca |
| gvisor-windows | `api-unix-forward` | 15e9d7c68980646d3256b06f6652ee8999a43ec5 |
| gvisor-windows | `app-speed` | f2cc255745342a4fcf40ff34201f20f9dea2721b |
| gvisor-windows | `cleanup` | 5dc6b093654b54df175699e1cce5ceda71a944c8 |
| gvisor-windows | `cleanup-platform` | 721cd8f47051a8f332ed2aa95c2dd342e1ad6d59 |
| gvisor-windows | `defects-2` | 480ef0fae8854fe32fbed159afb932a50830b910 |
| gvisor-windows | `dns-aaaa-nodata` | 1f8ac0e4aaf6a76663cb107404d1afeca6d3ad14 |
| gvisor-windows | `engine-exec-enomem` | 665550d75f3cf9529a0ae0fe827b9d70197d1f1f |
| gvisor-windows | `engine-hang` | 2ef1169ebee0e7515f655e8e32309d0dc6f20628 |
| gvisor-windows | `engine-symlink-eof` | 0174d81001d3fbc46cf502015169e07e9a907a46 |
| gvisor-windows | `fs-defects-1` | 03ea108ec7374757836501e5706500e2a4fb8181 |
| gvisor-windows | `fs-indirect-branch` | 2d4d321ec8728fa59d62c66f3a33a927884b2c59 |
| gvisor-windows | `fsync-flush` | 169e0efdca1f66e4b2eb2515f1308144da69bc71 |
| gvisor-windows | `idle-memory` | bd262ed5d93d60f1863e7ec323e96ead04762c5f |
| gvisor-windows | `isolation` | e4705ebe5b594411d15718756cce0e7e288cbe26 |
| gvisor-windows | `java-native-speed` | 95efb104b7f3686228499f437d4e11a5e1ee8f78 |
| gvisor-windows | `java-speed` | 265b2ee93eaf53df3178cfbc33508772268c9fd4 |
| gvisor-windows | `jvm-crash` | 08ec38ca6b44f19a8c727e85bccb82301a0d4834 |
| gvisor-windows | `nat-dump` | dc567d5029876734e8bac71452239b1bacfd1770 |
| gvisor-windows | `patch-cache` | 90605b297aa111abe4807888cfffea542ab37f00 |
| gvisor-windows | `pg-start` | 9b8d6c66ebd2a9e3a848b6a912eb0e8be04696a0 |
| gvisor-windows | `pgstart-regress` | 6339abda8c9c21756912d0d125dfe306ca37ff32 |
| gvisor-windows | `scan-elf-data` | f6850ffd6927ec1faf09863ce4a9b27ce108b3b7 |
| gvisor-windows | `security-boundary` | 54cff5d715d6941847915d5f7b5b2faad79c86ec |
| gvisor-windows | `share-handle-option` | d1bbef53cc4020e5d0ee208f91f1865f74bc68ea |
| gvisor-windows | `space-reserve` | d9ba14564234867c697489750f39812fb766735d |
| gvisor-windows | `stage2-finish` | eeb79d5cf5272fe2e3371377605b33c9a623ccec |
| gvisor-windows | `stage2-measure` | ea61f7b2b03cebe672a841985fb2b847922d5a9b |
| gvisor-windows | `stage2-raw` | df8407e9e26a177870528c25800d52ffbaeb974f |
| gvisor-windows | `stdin-hang` | 6c42a98f7ad0223a05ad8ff2c2d8d45dbacd815b |
| gvisor-windows | `text-reloc` | 5dacfa4bd03c3514288700e79c00d14626d4b20d |
| gvisor-windows | `tls-rewrite-fix` | 7ed2c4c888c59999b3b3315839693a49db9baf14 |
| gvisor-windows | `train-1` | 41b4a33e2ba775150d5ce16066757ac2d9c573fd |
| gvisor-windows | `train-2` | 9463a61a1732f2ba4a517956d0380c7734077d96 |
| gvisor-windows | `train-3` | adff1bf0ea906ddb8890aa08affd6974a6093334 |
| gvisor-windows | `train-4` | f48d2006805451d29aa2f78d660eace72b6f4c34 |
| gvisor-windows | `train-6` | 094c9e3b2df07c76dd5eb1bc846d896cc05ab4bc |
| gvisor-windows | `train-7` | 6daea92d548e1f88aea294284b2803b20f3bf43f |
| gvisor-windows | `train-8` | 8bae1abe97d5d844157cb15d68fa74a21f4b09c4 |
| gvisor-windows | `train-9` | 9ac7666e57b9172958fdcb3496c30e43868c3cb0 |
| gvisor-windows | `wx-fix` | d978c2a7916484dd3e5c9a7eca2ce0a285dc0391 |
| gvisor-windows | `adr-memory-limit-warn` | 5c7f5125ac4edf8eee6978c36ef285ca215f111d |
