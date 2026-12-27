# Provenance of elf/

The 18 BPF ELF objects of the Android 15 image the census boots, copied unmodified.

- Image: redroid/redroid:15.0.0_64only-250627 (BP1A.250505.005.D1, userdebug, tethering APEX 352090000).
- Census: workflow `binder-census`, job `ebpf`, run 51983941223 (artifact r4-full, `elf/`).
- Paths below are the paths in the image; `elf/` mirrors them without the leading slash.
  APEX objects are loaded by netbpfload, /system and /vendor ones by bpfloader.
- They are untrusted data for the tests: parsed by `loader.c`, never executed.

sha256 and image path:

- 249873a8a05c4ee854c1022c349e49f40476c074ea181b6f141c81b0a1d8815b  /apex/com.android.tethering/etc/bpf/net_shared/clatd.o
- c3d9aadffaadff82f02d2634019d7fea11e74c3e54bbe7c2596888641d3cd349  /apex/com.android.tethering/etc/bpf/net_shared/dscpPolicy.o
- 57e57e81a32de00e1b62bbb1fd8bcefa73beb17db2b95d6904c03c9f1a3c1817  /apex/com.android.tethering/etc/bpf/netd_shared/netd.o
- ba432f41e3ed0f0238b65e8490b7a8cfe0faffd1143867b750e48e058dd6fce0  /apex/com.android.tethering/etc/bpf/offload.o
- 248d177bcd1047d7171350cdd40494e3a1ed45dbf1539f39b6aedd4436fa7ea8  /apex/com.android.tethering/etc/bpf/offload@mainline.o
- 3afd8b3aae6f08ba02694db5e31f6c5f6e335fc0872d153f5caa0198066c6eae  /apex/com.android.tethering/etc/bpf/test.o
- 5505a55144b3b56caf8dc2429b4f2dc7154ea1f66aec7fc06f639bfa272b7e50  /apex/com.android.tethering/etc/bpf/test@mainline.o
- b2088414e626beec57b20dfc5ec2436e9604f665f04a65d5d9fa2cb39249aa5c  /system/etc/bpf/bpfRingbufProg.o
- 60c06b34274dc7dc962c6741db5ac6847c1116a61733cbb8804717d54eb13770  /system/etc/bpf/fuseMedia.o
- 1d5f9e633598cbe59d87fdec24656564a068d5986e93a30c82efa71d9f2609a2  /system/etc/bpf/gpuMem.o
- 15efa113e8552f3f4bd6dab92f5693c79e45197246f96fd01332d0368a14d21a  /system/etc/bpf/gpuWork.o
- 00154efaaa4579c4531b0fc18f62ae27670ccaf20348e26530145fb0f365bd51  /system/etc/bpf/memevents/bpfMemEvents.o
- a236cf18b5aa9b8b8cd7cacf41eca7ee2675ca9957c8fad7cf8d668f1c52e1e2  /system/etc/bpf/memevents/bpfMemEventsTest.o
- 1ae4a3f4e302f5351e855536cf8f2f393268f78078cb435f48eaaa9d717819d9  /system/etc/bpf/timeInState.o
- f24676c1faa2f678eda5126e684b0e0696e0cc243e7e448d0353a4d66ad1d967  /system/etc/bpf/uprobestats/BitmapAllocation.o
- 3cd8f2660aecf404470b2a56ea48d1d416e96e69c76e5119208a1d3cd5160d0d  /system/etc/bpf/uprobestats/GenericInstrumentation.o
- c5bd99403864c9b9680b6735febe35dffb09cdb895c628d50272888c0f481c59  /system/etc/bpf/uprobestats/ProcessManagement.o
- 27abd945bb43678877723b8ca5d181e1255b38a3618499b28a1bf69607e53cf2  /vendor/etc/bpf/filterPowerSupplyEvents.o
