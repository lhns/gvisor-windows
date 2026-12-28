"""A: dynamic execution counts of %fs: sites in libcrypto copies while redroid boots (native Linux).
Uprobes via tracefs uprobe_events + per-event hist triggers (keys common_pid.execname), read at two phases.
usage (root): run_dyn.py sites.json OUTDIR"""
import collections, glob, json, os, re, subprocess, sys, time

IMG = os.environ.get("IMG", "redroid/redroid:15.0.0_64only-250627")
RDARGS = "androidboot.redroid_gpu_mode=guest androidboot.use_memfd=true".split()
APATH = "/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin"
ALL = set()  # whole-text probing is off in this round (an int3 outside bcm is fine, but the patched hash covers bcm only)
PROBE = ["/system/lib64/libcrypto.so", "/vendor/lib64/libcrypto.so"]  # modified copies; APEX copies stay unprobed
sites = json.load(open(sys.argv[1]))
OUT = sys.argv[2]
os.makedirs(OUT, exist_ok=True)
TR = next((p for p in ("/sys/kernel/tracing", "/sys/kernel/debug/tracing") if os.path.exists(p + "/uprobe_events")), None)
if TR is None:
    sys.exit("no tracefs uprobe_events")
LOG = open(OUT + "/log.txt", "w")


def log(*a):
    s = " ".join(str(x) for x in a)
    print(s, flush=True)
    LOG.write(s + "\n")
    LOG.flush()


def sh(*a, timeout=60):
    try:
        return subprocess.run(a, capture_output=True, text=True, errors="replace", timeout=timeout).stdout
    except subprocess.TimeoutExpired:
        return ""


def wr(path, text):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND)
        try:
            os.write(fd, text.encode())
        finally:
            os.close(fd)
        return None
    except OSError as e:
        return str(e)


attached = []
seen_ino = set()
seen_key = set()
errs = collections.Counter()


def attach(path, key, via):
    ent = sites.get(key)
    if ent is None:
        log("skip (no site list):", key, path)
        return False
    try:
        st = os.stat(path)
    except OSError:
        return False
    if (st.st_dev, st.st_ino) in seen_ino:
        return False
    seen_ino.add((st.st_dev, st.st_ino))
    ci = len(attached)
    names = []
    bad = 0
    t0 = time.time()
    for i, s in enumerate(ent["sites"]):
        if key not in ALL and not s[3]:
            continue
        n = "c%ds%d" % (ci, i)
        e = wr(TR + "/uprobe_events", "p:fips/%s %s:0x%x\n" % (n, path, s[1]))
        if e:
            bad += 1
            errs[e] += 1
        else:
            names.append((n, i))
    for n, i in names:
        e = wr("%s/events/fips/%s/trigger" % (TR, n), "hist:keys=common_pid.execname\n") or wr("%s/events/fips/%s/enable" % (TR, n), "1\n")
        if e:
            bad += 1
            errs[e] += 1
    t1 = time.time()
    attached.append({"key": key, "path": path, "via": via, "names": names, "bad": bad, "t_start": t0, "t_done": t1})
    log("attached %s via %s: %d probes ok, %d failed, took %.2fs" % (key, via, len(names), bad, t1 - t0))
    return True


# --- container created (not started): system/vendor copies from the image layers, attached before start
sh("docker", "rm", "-f", "rd")
log(sh("docker", "create", "--name", "rd", "--privileged", IMG, *RDARGS).strip())
gd = json.loads(sh("docker", "inspect", "rd"))[0]["GraphDriver"]
log("graphdriver", gd.get("Name"), list(gd.get("Data", {}).keys()))
d = gd.get("Data", {})
layers = [x for x in [d.get("UpperDir")] + d.get("LowerDir", "").split(":") if x]
for key in PROBE:
    for l in layers:
        if os.path.isfile(l + key):
            attach(l + key, key, "layer " + l[-40:])
            break

T0 = time.time()
log(sh("docker", "start", "rd").strip(), "started")
pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", "rd").strip()
log("container init pid", pid)


def poll_attach():
    return  # APEX copies are not probed (their hash cannot be fixed without breaking the APEX signature)
    for pat in ("/apex/*/lib64/libcrypto.so", "/bootstrap-apex/*/lib64/libcrypto.so"):
        for p in glob.glob("/proc/%s/root%s" % (pid, pat)):
            comp = p.split("/")
            name = comp[5].split("@")[0]
            attach(p, "/apex/%s/lib64/libcrypto.so" % name, "proc " + "/".join(comp[4:6]))


def snapshot():
    res = []
    for a in attached:
        r = {}
        for n, i in a["names"]:
            try:
                txt = open("%s/events/fips/%s/hist" % (TR, n)).read()
            except OSError:
                continue
            for m in re.finditer(r"\{ common_pid:\s*(.*?)\s*\[\s*(\d+)\]\s*\}\s+hitcount:\s+(\d+)", txt):
                r.setdefault(i, {})[(int(m[2]), m[1])] = int(m[3])
        res.append(r)
    return res


labels = {}


def label(tid, comm):
    if tid in labels:
        return labels[tid]
    try:
        tgid = next(int(l.split()[1]) for l in open("/proc/%d/status" % tid) if l.startswith("Tgid:"))
        cl = open("/proc/%d/cmdline" % tgid, "rb").read().split(b"\0")[0].decode(errors="replace")
        labels[tid] = cl or comm
        return labels[tid]
    except (OSError, StopIteration):
        return "[exited] " + re.sub(r"\d+", "N", comm)


def getprop():
    return sh("docker", "exec", "-e", "PATH=" + APATH, "rd", "/system/bin/getprop", "sys.boot_completed", timeout=20).strip()


def top(c, n=20):
    return c.most_common(n)


def summarize(name, snap, t_snap):
    bcm = collections.Counter()   # per file
    allc = collections.Counter()  # per file, whole text (ALL copies only)
    proc_b, proc_a, site_b, site_a = collections.Counter(), collections.Counter(), collections.Counter(), collections.Counter()
    hit_sites = set()
    for a, r in zip(attached, snap):
        ent = sites[a["key"]]
        for i, m in r.items():
            s = ent["sites"][i]
            n = sum(m.values())
            if a["key"] in ALL:
                allc[a["key"]] += n
                site_a[(a["key"], "%#x" % s[0], s[2])] += n
            if s[3]:
                bcm[a["key"]] += n
                hit_sites.add((a["key"], i))
                site_b[(a["key"], "%#x" % s[0], s[2])] += n
            for (tid, comm), c in m.items():
                lb = label(tid, comm)
                if s[3]:
                    proc_b[lb] += c
                if a["key"] in ALL:
                    proc_a[lb] += c
    tb, ta = sum(bcm.values()), sum(allc.values())
    res = {"phase": name, "t_since_start_s": round(t_snap - T0, 1), "bcm_total": tb, "all_text_total_system_vendor": ta,
           "bcm_by_file": dict(bcm), "all_by_file": dict(allc), "distinct_bcm_sites_hit": len(hit_sites),
           "bcm_s_at_50us": tb * 50e-6, "bcm_s_at_130us": tb * 130e-6, "all_s_at_50us": ta * 50e-6, "all_s_at_130us": ta * 130e-6,
           "top_proc_bcm": top(proc_b), "top_proc_all": top(proc_a), "top_sites_bcm": [[list(k), v] for k, v in top(site_b)],
           "top_sites_all": [[list(k), v] for k, v in top(site_a)]}
    return res


def fmt(r):
    L = ["### phase %s (t=%ss after docker start)" % (r["phase"], r["t_since_start_s"]), "",
         "- executions of the 343 bcm sites, all attached copies: **%d** (distinct sites hit: %d)" % (r["bcm_total"], r["distinct_bcm_sites_hit"]),
         "- executions of every %%fs site (whole text), system+vendor copies only: **%d**" % r["all_text_total_system_vendor"],
         "- derived CPU time (spread over processes), bcm only: %.2fs at 50us, %.2fs at 130us" % (r["bcm_s_at_50us"], r["bcm_s_at_130us"]),
         "- derived CPU time, all sites (system+vendor copies): %.2fs at 50us, %.2fs at 130us" % (r["all_s_at_50us"], r["all_s_at_130us"]), "",
         "per file (bcm): " + json.dumps(r["bcm_by_file"]), "", "per file (whole text): " + json.dumps(r["all_by_file"]), "",
         "top processes, bcm sites:", ""]
    L += ["| process | executions |", "|---|---|"] + ["| %s | %d |" % (k, v) for k, v in r["top_proc_bcm"]]
    L += ["", "top processes, all sites (system+vendor):", "", "| process | executions |", "|---|---|"] + ["| %s | %d |" % (k, v) for k, v in r["top_proc_all"]]
    L += ["", "top bcm sites:", "", "| file | site | function | executions |", "|---|---|---|---|"] + ["| %s | %s | %s | %d |" % (k[0], k[1], k[2], v) for k, v in r["top_sites_bcm"]]
    L += ["", "top sites, whole text (system+vendor):", "", "| file | site | function | executions |", "|---|---|---|---|"] + ["| %s | %s | %s | %d |" % (k[0], k[1], k[2], v) for k, v in r["top_sites_all"]]
    return "\n".join(L) + "\n"


# --- wait for boot, attaching APEX copies as soon as they appear (poll 0.5 s)
end = "timeout"
deadline = T0 + 7 * 60
last_prop = 0
while time.time() < deadline:
    poll_attach()
    if time.time() - last_prop > 3:
        last_prop = time.time()
        if sh("docker", "inspect", "-f", "{{.State.Running}}", "rd").strip() != "true":
            end = "container exited"
            break
        if getprop() == "1":
            end = "boot_completed"
            break
    time.sleep(0.5)
t_boot = time.time()
log("boot end:", end, "after %.1fs" % (t_boot - T0))
poll_attach()
snap1 = snapshot()
r1 = summarize("boot_completed", snap1, t_boot)

am = sh("docker", "exec", "-e", "PATH=" + APATH, "rd", "/system/bin/am", "start", "-W", "-n", "com.android.settings/.Settings", timeout=180)
log("am start:", am.strip()[:300])
time.sleep(10)
poll_attach()
t2 = time.time()
snap2 = snapshot()
r2 = summarize("settings_plus_10s", snap2, t2)

# which libcrypto copies are mapped by how many processes
maps = sh("docker", "exec", "-e", "PATH=" + APATH, "rd", "/system/bin/sh", "-c", "cat /proc/[0-9]*/maps 2>/dev/null | grep libcrypto.so", timeout=60)
mapped = collections.Counter()
for l in maps.splitlines():
    p = l.split()
    if len(p) >= 6 and p[2].startswith("0000000"):
        mapped[re.sub(r"@[^/]*", "", p[5])] += 1
log("processes mapping each libcrypto copy (offset-0 mapping lines):", dict(mapped))

delta = {"bcm_total": r2["bcm_total"] - r1["bcm_total"], "all": r2["all_text_total_system_vendor"] - r1["all_text_total_system_vendor"]}
att = [{"key": a["key"], "via": a["via"], "probes_ok": len(a["names"]), "failed": a["bad"], "attach_start_s": round(a["t_start"] - T0, 2), "attach_done_s": round(a["t_done"] - T0, 2)} for a in attached]
md = ["## fips-uprobe", "", "boot end: %s after %.1fs; kernel: %s" % (end, t_boot - T0, sh("uname", "-r").strip()), "",
      "attach times (seconds relative to `docker start`; negative = before start; counts before the attach are missed):", "",
      "| copy | via | probes ok | failed | attach start | attach done |", "|---|---|---|---|---|---|"]
md += ["| %s | %s | %d | %d | %s | %s |" % (a["key"], a["via"], a["probes_ok"], a["failed"], a["attach_start_s"], a["attach_done_s"]) for a in att]
md += ["", "attach errors: " + json.dumps(errs.most_common(5)), "", "libcrypto copies mapped (processes): " + json.dumps(mapped), "",
       "delta settings phase: bcm %d, whole text (system+vendor) %d" % (delta["bcm_total"], delta["all"]), "", fmt(r1), fmt(r2)]
open(OUT + "/result.md", "w").write("\n".join(md))
json.dump({"attach": att, "r1": r1, "r2": r2, "mapped": mapped, "delta": delta}, open(OUT + "/result.json", "w"), indent=1)
print("\n".join(md))
sh("docker", "rm", "-f", "rd")
