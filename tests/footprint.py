#!/usr/bin/env python3
"""Artifact footprint report: run a payload through the stub and record what it
leaves behind - files, registry keys, child processes, network connections.

    python tests/footprint.py out/hshell.exe --seconds 8

The baseline (before) is taken while the process runs, and the "after" snapshot
is taken once it has exited, so anything that appears in between is attributed
to the payload.  Nothing is deleted: the report lists every artifact with its
path so you can clean up deliberately.
"""
import argparse, json, os, subprocess, time

WATCH_DIRS = [os.environ.get("TEMP", r"C:\Windows\Temp"), r"C:\tmp\pavokwi", r"C:\Users\Public"]
WATCH_REG = [r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
             r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
             r"HKCU\Software\Classes\CLSID"]
WATCH_KEYS = ["svc", "pvk", "WinSvcHost", "Microsoft\\Windows\\svc", "GalaxySave"]

def ps(cmd):
    r = subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True)
    return r.stdout.strip()

def files():
    seen = {}
    for d in WATCH_DIRS:
        if not os.path.isdir(d):
            continue
        try:
            for name in os.listdir(d):
                p = os.path.join(d, name)
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                if st.st_mtime > time.time() - 3600:
                    seen[p] = int(st.st_mtime)
        except OSError:
            pass
    return seen

def registry():
    out = {}
    for root in WATCH_REG:
        text = ps("reg query '%s' 2>$null" % root)
        for line in text.splitlines():
            if any(k.lower() in line.lower() for k in WATCH_KEYS):
                out[line.strip()] = root
    return out

def processes():
    text = ps("Get-CimInstance Win32_Process | Select-Object -ExpandProperty Name")
    return set(l.strip().lower() for l in text.splitlines() if l.strip())

def connections():
    text = ps("Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | "
              "Select-Object -ExpandProperty OwningProcess")
    return set(l.strip() for l in text.splitlines() if l.strip().isdigit())

def snapshot():
    return {"files": files(), "registry": registry(), "processes": processes(),
            "connections": connections()}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("exe")
    ap.add_argument("--seconds", type=int, default=10)
    ap.add_argument("--json", default="")
    a = ap.parse_args()

    before = snapshot()
    p = subprocess.Popen([os.path.abspath(a.exe)])
    t0 = time.time()
    while p.poll() is None and time.time() - t0 < a.seconds:
        time.sleep(0.3)
    if p.poll() is None:
        subprocess.run(["powershell", "-NoProfile", "-Command",
                        "Get-Process %s -ErrorAction SilentlyContinue | Stop-Process -Force"
                        % os.path.splitext(os.path.basename(a.exe))[0]], capture_output=True)
        time.sleep(1)
    after = snapshot()

    new_files = sorted(set(after["files"]) - set(before["files"]))
    new_reg = [k for k in after["registry"] if k not in before["registry"]]
    new_proc = sorted(after["processes"] - before["processes"])
    new_conn = sorted(after["connections"] - before["connections"])

    report = {"exe": a.exe, "seconds": a.seconds,
              "files": new_files, "registry": new_reg[:20],
              "processes": new_proc, "connections": new_conn}
    print("footprint of %s (%ds)" % (os.path.basename(a.exe), a.seconds))
    print("  files       : %d" % len(new_files))
    for f in new_files[:12]:
        print("      " + f)
    print("  registry    : %d" % len(new_reg))
    for r in new_reg[:8]:
        print("      " + r[:160])
    print("  processes   : %d %s" % (len(new_proc), ", ".join(new_proc[:8])))
    print("  connections : %d" % len(new_conn))
    if a.json:
        json.dump(report, open(a.json, "w"), indent=1)
        print("  -> %s" % a.json)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
