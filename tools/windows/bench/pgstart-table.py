#!/usr/bin/env python3
"""Tables of the pgstart job (docs/results/3b-stage2-pg-start-fsync.md) from its speed-*.txt files.

Usage: pgstart-table.py DIR. Labels "<mode>" and "<mode>-r2" are merged per mode; every run counts.
"""
import glob
import os
import statistics as st
import sys


def load(d):
    vals = {}  # label -> name -> [values]
    for f in sorted(glob.glob(os.path.join(d, "**", "speed-*.txt"), recursive=True)):
        for line in open(f, encoding="utf-8", errors="replace"):
            p = line.split()
            if len(p) >= 3 and p[0] == "SPEED":
                vals.setdefault(p[1], {}).setdefault(p[2], []).extend(p[3:])
    return vals


def nums(v):
    out = []
    for x in v:
        try:
            out.append(float(x.replace(",", "")))
        except ValueError:
            pass
    return out


def merge(vals):
    modes = {}
    for label, d in vals.items():
        mode = label.rsplit("-r", 1)[0] if label.rsplit("-r", 1)[-1].isdigit() else label
        m = modes.setdefault(mode, {})
        for k, v in d.items():
            m.setdefault(k, []).extend(nums(v))
            m.setdefault(k + "@" + label, []).extend(nums(v))
    return modes


def spread(v, d=2):
    if not v:
        return "n/a"
    return f"{st.median(v):.{d}f} ({min(v):.{d}f} to {max(v):.{d}f}, n={len(v)})"


def pairs(m, label):
    """Per flush set: container fdatasync and fsync ms over the flush before and after it (set means, since
    pg_test_fsync's ops/s is a mean too)."""
    fl, fd, fs = m.get("win_flush_ms@" + label, []), m.get("fsync_fdatasync@" + label, []), m.get("fsync_fsync@" + label, [])
    out = []
    for i in range(min(len(fl) // 2, len(fd), len(fs))):
        w = (fl[2 * i] + fl[2 * i + 1]) / 2
        out.append((w, 1000 / fd[i], 1000 / fs[i]))
    return out


def main():
    vals = load(sys.argv[1])
    modes = merge(vals)
    ref = modes.get("linux-runsc", {})
    rwall, rcpu = ref.get("pgstart_wall", []), ref.get("cpu_loop", [])
    known = ("native", "rewrite", "rewrite-fxsave")
    order = [m for m in known if m in modes] + sorted(m for m in modes if m not in known + ("linux-runsc",))
    order += ["linux-runsc"] if "linux-runsc" in modes else []
    print("## Postgres start (s): median (min to max, n)\n")
    print("| mode | container start to pg_isready, host wall | x Linux runsc | first 3 of each round | CPU loop x runsc | in the container | initdb | pg_ctl start to ready | after an engine restart, host wall | per round (host wall) |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for mo in order:
        m = modes[mo]
        w, c = m.get("pgstart_wall", []), m.get("cpu_loop", [])
        first3 = [v for k in m if k.startswith("pgstart_wall@") for v in m[k][:3]]
        x = f"{st.median(w) / st.median(rwall):.2f}x" if w and rwall else "n/a"
        cx = f"{st.median(c) / st.median(rcpu):.2f}x" if c and rcpu else "n/a"
        rounds = "; ".join(f"{k.split('@')[1]}: " + " ".join(f"{v:.2f}" for v in m[k]) for k in m if k.startswith("pgstart_wall@"))
        print(f"| {mo} | {spread(w)} | {x} | {spread(first3)} | {cx} | {spread(m.get('pgready_in', []))} | {spread(m.get('pg_initdb', []))} | "
              f"{spread(m.get('pg_ready', []))} | {spread(m.get('prof_pgstart_wall', []))} | {rounds} |")
    print("\n## Durable writes (ms per op): median (min to max, n)\n")
    print("| mode | Windows flush, op median per set | flush mean per set | flush p90 | flush max | container fdatasync | container fsync | fdatasync / flush, per set | fsync / flush, per set | flush + write-time set | data-sync flush | write-time set + data-sync flush | open, write, close, open, flush, close | the same + write-time set | flush, appending | guest loop: write + fdatasync | guest loop: write + fsync | guest loop: append + fdatasync |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for mo in order:
        m = modes[mo]
        fd = [1000 / v for v in m.get("fsync_fdatasync", []) if v]
        fs = [1000 / v for v in m.get("fsync_fsync", []) if v]
        rd, rs = [], []
        for k in m:
            if k.startswith("win_flush_ms@"):
                for w, a, b in pairs(m, k.split("@")[1]):
                    rd.append(a / w)
                    rs.append(b / w)
        print(f"| {mo} | {spread(m.get('win_flush_p50', []), 3)} | {spread(m.get('win_flush_ms', []), 3)} | {spread(m.get('win_flush_p90', []), 3)} | "
              f"{spread(m.get('win_flush_max', []), 3)} | {spread(fd, 3)} | {spread(fs, 3)} | {spread(rd)} | {spread(rs)} | " + " | ".join(spread(m.get(f'win_flush{h}_p50', []), 3) for h in ('mt', 'ds', 'mtds', 'oc', 'ocmt', 'ap')) + " | " + " | ".join(spread(m.get('trace_' + k, m.get(k, [])), 3) for k in ('sync_fdatasync_s', 'sync_fsync_s', 'sync_append_fdatasync_s')) + " |")


if __name__ == "__main__":
    main()
