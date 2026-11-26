"""adb measurements shared by the local lab driver and the AgentCore Runtime probe.

Every command is a fixed argument list; nothing here assembles a shell string. The same cases as
scripts/runtime_instances_kvm/agent.py, so the numbers line up with the Runtime Instances and EKS reports.
"""
from __future__ import annotations

import statistics
import subprocess
import time

TEST_PKG = "com.example.cwesample.test/androidx.test.runner.AndroidJUnitRunner"


def run(args, timeout=60):
    t = time.monotonic()
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        out, rc = (p.stdout + p.stderr).strip(), p.returncode
    except Exception as e:  # noqa: BLE001
        out, rc = f"{type(e).__name__}: {e}", -1
    return {"rc": rc, "out": out[-4000:], "sec": round(time.monotonic() - t, 2)}


def serial(adb):
    """The one device the bridge exposes, or None."""
    out = run([adb, "devices"], 30)["out"]
    rows = [line.split("\t")[0] for line in out.splitlines()[1:] if line.endswith("\tdevice")]
    return rows[0] if rows else None


def props(adb, s):
    keys = ["ro.product.model", "ro.build.version.release", "ro.build.version.sdk", "ro.kernel.qemu", "ro.boot.qemu"]
    return {k: run([adb, "-s", s, "shell", "getprop", k], 30)["out"] for k in keys}


def bench(adb, s, n=10):
    d = [adb, "-s", s]
    cases = {
        "shell": d + ["shell", "echo", "ok"],
        "tap": d + ["shell", "input", "tap", "500", "500"],
        "key": d + ["shell", "input", "keyevent", "3"],
        "launch": d + ["shell", "am", "start", "-W", "-n", "com.android.settings/.Settings"],
        "ui_tree": d + ["exec-out", "uiautomator", "dump", "/dev/tty"],
        "screenshot": d + ["exec-out", "screencap", "-p"],
    }
    res = {}
    for name, cmd in cases.items():
        xs, rcs, size = [], set(), 0
        for _ in range(n):
            t = time.monotonic()
            p = subprocess.run(cmd, capture_output=True, timeout=120)
            xs.append(time.monotonic() - t)
            rcs.add(p.returncode)
            size = len(p.stdout)
        xs.sort()
        res[name] = {"p50_ms": round(statistics.median(xs) * 1000), "p90_ms": round(xs[int(0.9 * (n - 1))] * 1000),
                     "rc": sorted(rcs), "last_bytes": size}
    return res


def install_test(adb, s, app, test):
    steps = {"install_app": run([adb, "-s", s, "install", "-r", "-t", app], 300),
             "install_test": run([adb, "-s", s, "install", "-r", "-t", test], 300)}
    steps["instrument"] = run([adb, "-s", s, "shell", "am", "instrument", "-w", "-r", TEST_PKG], 600)
    ok = "OK (" in steps["instrument"]["out"]
    return {"ok": ok, **{k: {"rc": v["rc"], "sec": v["sec"], "tail": v["out"][-600:]} for k, v in steps.items()}}


def screenshot(adb, s):
    t = time.monotonic()
    p = subprocess.run([adb, "-s", s, "exec-out", "screencap", "-p"], capture_output=True, timeout=120)
    return p.returncode, p.stdout, round(time.monotonic() - t, 2)
