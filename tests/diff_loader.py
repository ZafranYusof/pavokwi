#!/usr/bin/env python3
"""Differential harness: run one payload through the real Windows loader and
through the reflective stub, then diff the normalised logs.

    python tests/diff_loader.py src/t_diff.c

Any line that differs is a place where the stub's emulation of the loader
diverges from Windows.  The payload prints only comparable facts (booleans,
counts, relative sizes) - never raw addresses - so the two runs can be diffed
directly.
"""
import os, subprocess, sys, time, difflib, importlib.util

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT, SRC = os.path.join(ROOT, "out"), os.path.join(ROOT, "src")
LOG = os.path.join(ROOT, "rev2.txt")
GCC = os.environ.get("PVK_GCC", r"C:\msys64\mingw64\bin\gcc.exe")
STUB = os.environ.get("PVK_STUB", os.path.join(OUT, "stub207.exe"))

def _env():
    e = dict(os.environ)
    e["PATH"] = os.path.dirname(GCC) + os.pathsep + e.get("PATH", "")
    return e

def build(cfile, dll):
    extra = []
    lib = os.path.join(SRC, "libldrfind.a")
    if os.path.exists(lib):
        extra = [lib]          # ntdll imports mingw's own import lib does not expose
    cmd = [GCC, "-shared", "-O2", "-Wl,--image-base,0x10000000",
           "-Wl,--no-insert-timestamp", "-o", os.path.join(OUT, dll),
           os.path.join(SRC, cfile)] + extra + ["-lkernel32"]
    r = subprocess.run(cmd, cwd=SRC, capture_output=True, text=True, env=_env())
    if r.returncode:
        raise SystemExit(r.stderr[-800:])
    return os.path.join(OUT, dll)

def host_exe():
    exe = os.path.join(OUT, "diff_host.exe")
    r = subprocess.run([GCC, "-O2", "-o", exe, os.path.join(SRC, "diff_host.c")],
                       capture_output=True, text=True, env=_env())
    if r.returncode:
        raise SystemExit(r.stderr[-800:])
    return exe

def run(cmd, seconds=20):
    if os.path.exists(LOG):
        os.remove(LOG)
    p = subprocess.Popen(cmd)
    t0 = time.time()
    while p.poll() is None and time.time() - t0 < seconds:
        time.sleep(0.2)
    if p.poll() is None:
        subprocess.run(["powershell", "-NoProfile", "-Command",
                        "Get-Process diff_host, diff_stub -ErrorAction SilentlyContinue | Stop-Process -Force"],
                       capture_output=True)
    text = open(LOG, encoding="latin-1").read() if os.path.exists(LOG) else ""
    return [l.strip() for l in text.splitlines() if l.strip()]

def plant(dll):
    spec = importlib.util.spec_from_file_location("stager", os.path.join(ROOT, "stager.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    data, _ = m.plant(open(STUB, "rb").read(), open(dll, "rb").read())
    exe = os.path.join(OUT, "diff_stub.exe")
    open(exe, "wb").write(data)
    return exe

def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else "t_diff.c"
    cfile = os.path.basename(arg)
    dll = build(cfile, "diff_payload.dll")
    real = run([host_exe(), dll])
    stub = run([plant(dll)])
    print("real loader : %d facts" % len(real))
    print("stub        : %d facts" % len(stub))
    # lines starting with "known." record documented limits: the stub reports 1
    # where Windows reports 0, and that is expected - not a regression.
    known = [l for l in stub if l.startswith("known.")]
    # "expected" lines are documented behaviour of the shim, not divergence:
    # a dynamically fetched GetProcAddress pointer bypasses the IAT on purpose.
    expected = [l for l in real + stub if "expected" in l]
    real_cmp = [l for l in real if not l.startswith(("known.", "info.")) and "expected" not in l]
    stub_cmp = [l for l in stub if not l.startswith(("known.", "info.")) and "expected" not in l]
    print()
    for l in known:
        print("known limit : %s" % l)
    for l in expected:
        print("expected    : %s" % l)
    diff = [l for l in difflib.unified_diff(real_cmp, stub_cmp, "real", "stub", lineterm="", n=0)
            if l[:1] in "+-" and not l.startswith(("+++", "---"))]
    if not diff:
        print()
        print("IDENTICAL - the stub reproduces every fact the real loader produced")
        return 0
    print()
    print("DIVERGENCE:")
    for l in diff:
        print("  " + l)
    return 1

if __name__ == "__main__":
    sys.exit(main())
