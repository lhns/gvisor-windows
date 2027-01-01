#!/usr/bin/env python3
"""usage: android-probe-spec.py IN OUT STRIPPED
docker's config.json of `docker run --privileged IMG args`, without what only a Linux host has
(windows-android-probe.yml). root.path becomes @ROOTFS@ for the Windows side. STRIPPED lists
every removed or converted item."""
import json, sys

spec = json.load(open(sys.argv[1]))
notes = []


def drop(d, key, why, where):
    if isinstance(d, dict) and key in d:
        notes.append(f'removed {where}.{key}: {why} ({json.dumps(d[key])[:200]})')
        del d[key]


drop(spec, 'hooks', 'host hooks (libnetwork, prestart)', 'spec')
p = spec.get('process', {})
for k in ('apparmorProfile', 'selinuxLabel', 'oomScoreAdj'):
    drop(p, k, 'host LSM or OOM setting', 'process')
l = spec.setdefault('linux', {})
# linux.devices stays: runsc creates those device files (the loop devices apexd needs) as it does on Linux.
for k in ('cgroupsPath', 'seccomp', 'mountLabel', 'intelRdt'):
    drop(l, k, 'host cgroup path, seccomp or label', 'linux')
drop(l.get('resources'), 'devices', 'device cgroup rules', 'linux.resources')
for ns in l.get('namespaces', []):
    drop(ns, 'path', 'joins a host namespace', f'linux.namespaces[{ns.get("type")}]')
mounts = []
for m in spec.get('mounts', []):
    d, src, ty = m.get('destination', ''), m.get('source', ''), m.get('type', '')
    if d in ('/etc/hosts', '/etc/resolv.conf', '/etc/hostname'):
        notes.append(f'removed mount {d} <- {src}: a file of the host docker made'); continue
    if ty == 'bind' and src.startswith('/var/lib/docker/volumes/'):
        notes.append(f'converted mount {d} <- {src} (the image VOLUME) to a tmpfs')
        m = {'destination': d, 'type': 'tmpfs', 'source': 'tmpfs', 'options': ['nosuid', 'nodev', 'mode=755']}
    elif ty == 'bind' or src.startswith('/'):
        notes.append(f'removed mount {d} <- {src} ({ty}): a host path'); continue
    mounts.append(m)
spec['mounts'] = mounts
root = spec.setdefault('root', {})
notes.append(f'set root.path {root.get("path")} -> @ROOTFS@, readonly=false')
root['path'] = '@ROOTFS@'; root['readonly'] = False
json.dump(spec, open(sys.argv[2], 'w'), indent=1)
open(sys.argv[3], 'w').write('\n'.join(notes) + '\n')
