"""Probe agent for AgentCore Runtime Instances with nested virtualization.

Implements the AgentCore Runtime HTTP contract (GET /ping, POST /invocations on 8080) and accepts only the fixed
actions in ACTIONS. It never runs a command string taken from the payload. The same file runs in two images:

- emulator image (an emu-docker Android emulator image plus a standalone Python): diag, kvmtest, boot, status,
  bench, screenshot, install_test, log, stop
- builder image (the Gradle builder image plus the sample app): diag, build, job

Two runtimes that share a capacity provider and are invoked with the same runtimeSessionId run on one instance
and share the capacity-provider volume mounted at WORK (/mnt/work). The builder writes APKs there and the
emulator side installs them.

The slim emulator image (Dockerfile.emulator-slim) has no Android system image; with CWE_SYSIMG_* set, `boot` first
fetches it from S3 (see "system image fetched at boot" below). Without those variables nothing changes.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import statistics
import subprocess
import tarfile
import threading
import time
import traceback
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, urlsplit

ADB = "/android/sdk/platform-tools/adb"
SERIAL = "emulator-5556"  # launch-emulator.sh in emu-docker images uses -ports 5556,5557
EMU_LOG = "/var/log/cwe-emulator.log"  # launch-emulator.sh clears /tmp at start
WORK = os.environ.get("CWE_LAB_WORK", "/mnt/work")
SAMPLE = "/opt/cwe/android-sample"
VARIANTS = {  # fixed emulator parameter sets; "eks" matches AndroidEmulatorProfile.emulator_params
    "eks": "-gpu swiftshader_indirect -no-audio -memory 3072",
    "cores2": "-gpu swiftshader_indirect -no-audio -memory 2048 -cores 2",
    "novulkan": "-gpu swiftshader_indirect -no-audio -memory 3072 -feature -Vulkan",
    "nogpu": "-gpu off -no-audio -memory 3072 -feature -Vulkan",
}
TEST_PKG = "com.example.cwesample.test/androidx.test.runner.AndroidJUnitRunner"
NOFILE_SOFT = (1024, 65536, 1048576)  # allowed soft RLIMIT_NOFILE values for the emulator (like `ulimit -Sn`)

STATE: dict = {"emu": None, "t0": None, "booted_at": None, "launched_at": None, "preparing": False, "starting": False}
BOOT_LOCK = threading.Lock()
JOBS: dict = {}


def sh(args, timeout=60, cwd=None, env=None):
    t = time.monotonic()
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, cwd=cwd, env=env)
        out, rc = (p.stdout + p.stderr).strip(), p.returncode
    except Exception as e:  # noqa: BLE001
        out, rc = f"{type(e).__name__}: {e}", -1
    return {"rc": rc, "out": out[-4000:], "sec": round(time.monotonic() - t, 2)}


def read(path, limit=4000):
    try:
        with open(path, errors="replace") as f:
            return f.read()[-limit:]
    except Exception as e:  # noqa: BLE001
        return f"{type(e).__name__}: {e}"


# ---------------------------------------------------------------- environment


def diag(_req):
    cpu = read("/proc/cpuinfo", 10**7)
    status = read("/proc/self/status", 10**5)
    caps = {l.split(":")[0]: l.split(":")[1].strip() for l in status.splitlines()
            if l.startswith(("CapEff", "Seccomp", "NoNewPrivs"))}
    kvm = "absent"
    if os.path.exists("/dev/kvm"):
        try:
            import fcntl
            fd = os.open("/dev/kvm", os.O_RDWR)
            kvm = f"open ok, KVM API {fcntl.ioctl(fd, 0xAE00)}"
            os.close(fd)
        except Exception as e:  # noqa: BLE001
            kvm = f"{type(e).__name__}: {e}"
    out = {
        "kernel": os.uname().release,
        "hostname": os.uname().nodename,
        "netns": os.readlink("/proc/self/ns/net"),
        "cpu_model": next((l.split(":", 1)[1].strip() for l in cpu.splitlines() if l.startswith("model name")), None),
        "vcpus": os.cpu_count(),
        "vmx_vcpus": sum(1 for l in cpu.splitlines() if l.startswith("flags") and " vmx" in l),
        "mem_total": next((l.split(":", 1)[1].strip() for l in read("/proc/meminfo", 10**5).splitlines()
                           if l.startswith("MemTotal")), None),
        "dev_kvm": kvm,
        "uid": os.getuid(),
        "shm": shm_size(),
        "rlimits": rlimits(),
        "cgroup": read("/proc/self/cgroup", 300).strip(),
        "caps": caps,
        "work_volume": sh(["df", "-h", WORK])["out"].splitlines()[-1:] if os.path.isdir(WORK) else "not mounted",
    }
    if os.path.exists("/android/sdk/emulator/emulator"):
        out["accel_check"] = sh(["/android/sdk/emulator/emulator", "-accel-check"])["out"].replace("\n", " ")
    return out


def shm_size():
    try:
        st = os.statvfs("/dev/shm")
        return f"{st.f_blocks * st.f_frsize // 2**20} MiB"
    except OSError as e:
        return f"{type(e).__name__}: {e}"


def rlimits():
    import resource
    fmt = lambda v: "unlimited" if v == resource.RLIM_INFINITY else v  # noqa: E731
    return {n: fmt(resource.getrlimit(getattr(resource, n))[0]) for n in ("RLIMIT_MEMLOCK", "RLIMIT_NOFILE", "RLIMIT_NPROC", "RLIMIT_AS")}


def kvmtest(_req):
    """Smallest possible VM: a real-mode guest runs `out 0x3f8, al` 1000 times then `hlt`.

    Proves that KVM_RUN executes guest code and measures the cost of one VM exit (nested: L2 -> L1 KVM).
    """
    import ctypes
    import fcntl
    import mmap
    import struct

    kvm = os.open("/dev/kvm", os.O_RDWR | os.O_CLOEXEC)
    vm = fcntl.ioctl(kvm, 0xAE01, 0)  # KVM_CREATE_VM
    mem = mmap.mmap(-1, 0x10000, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    addr = ctypes.addressof(ctypes.c_char.from_buffer(mem))
    fcntl.ioctl(vm, 0x4020AE46, struct.pack("IIQQQ", 0, 0, 0, 0x10000, addr))  # KVM_SET_USER_MEMORY_REGION
    # 0x1000: mov cx,1000 | 0x1003: mov dx,0x3f8 ; mov al,'A' ; out dx,al ; loop 0x1003 | hlt
    code = bytes([0xB9, 0xE8, 0x03, 0xBA, 0xF8, 0x03, 0xB0, 0x41, 0xEE, 0xE2, 0xF8, 0xF4])
    mem[0x1000:0x1000 + len(code)] = code
    vcpu = fcntl.ioctl(vm, 0xAE41, 0)  # KVM_CREATE_VCPU
    run = mmap.mmap(vcpu, fcntl.ioctl(kvm, 0xAE04, 0), flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    sregs = bytearray(312)
    fcntl.ioctl(vcpu, 0x8138AE83, sregs)  # KVM_GET_SREGS
    sregs[0:8] = struct.pack("Q", 0)  # cs.base
    sregs[12:14] = struct.pack("H", 0)  # cs.selector
    fcntl.ioctl(vcpu, 0x4138AE84, bytes(sregs))  # KVM_SET_SREGS
    regs = bytearray(144)
    regs[128:136] = struct.pack("Q", 0x1000)  # rip
    regs[136:144] = struct.pack("Q", 2)  # rflags
    fcntl.ioctl(vcpu, 0x4090AE82, bytes(regs))  # KVM_SET_REGS
    ios, t = 0, time.monotonic()
    while True:
        fcntl.ioctl(vcpu, 0xAE80, 0)  # KVM_RUN
        reason = struct.unpack_from("I", run, 8)[0]
        if reason != 2:  # 2 = KVM_EXIT_IO
            break
        ios += 1
    dt = time.monotonic() - t
    for fd in (vcpu, vm, kvm):
        os.close(fd)
    return {"ok": reason == 5 and ios == 1000, "final_exit": {5: "HLT"}.get(reason, reason), "io_exits": ios,
            "us_per_exit": round(dt * 1e6 / max(ios, 1), 1)}


# ---------------------------------------------------------------- background jobs


def start_job(name, args, cwd=None, env=None, log=None):
    if JOBS.get(name, {}).get("proc") and JOBS[name]["proc"].poll() is None:
        return {"job": name, "already_running": True}
    log = log or f"/var/log/cwe-{name}.log"
    f = open(log, "w")
    JOBS[name] = {"proc": subprocess.Popen(args, cwd=cwd, env=env, stdout=f, stderr=subprocess.STDOUT),
                  "t0": time.monotonic(), "log": log, "end": None}
    return {"job": name, "started": True}


def job_status(name):
    j = JOBS.get(name)
    if not j:
        return {"job": name, "state": "none"}
    rc = j["proc"].poll()
    if rc is not None and j["end"] is None:
        j["end"] = time.monotonic()
    return {"job": name, "state": "running" if rc is None else "exited", "rc": rc,
            "sec": round((j["end"] or time.monotonic()) - j["t0"], 1), "log_tail": read(j["log"], 3000)}


def job(req):
    return job_status(req.get("job", ""))


# ---------------------------------------------------------------- emulator


def boot_completed():
    return sh([ADB, "-s", SERIAL, "shell", "getprop", "sys.boot_completed"], 10)["out"].strip() == "1"


# ---------------------------------------------------------------- system image fetched at boot (slim image)
#
# The slim image (Dockerfile.emulator-slim) has no Android system image, so the instance pulls a much smaller image.
# Its runtime sets CWE_SYSIMG_BUCKET / CWE_SYSIMG_KEY / CWE_SYSIMG_SHA256; `boot` then takes a presigned GET URL for
# exactly that object (the caller signs it, so the agent needs no AWS credentials), downloads it with parallel ranged
# GETs onto the shared volume, checks the pinned SHA-256, unpacks it once per instance and links it where the AVD
# config expects it (image.sysdir.1=system-images/android/x86_64/). A second agent in the session reuses the copy.

SYSIMG_DIR = "/android/sdk/system-images/android/x86_64"
SYSIMG_PART = 32 << 20
SYSIMG_WORKERS = 16


def sysimg_config():
    cfg = {k: os.environ.get(f"CWE_SYSIMG_{k.upper()}", "") for k in ("bucket", "key", "sha256")}
    return cfg if all(cfg.values()) else None


def check_sysimg_url(url, cfg):
    """Accept only an HTTPS virtual-hosted S3 URL for the configured bucket and key (query = the presigned signature)."""
    u = urlsplit(url or "")
    host_ok = re.fullmatch(re.escape(cfg["bucket"]) + r"\.s3\.[a-z0-9-]+\.amazonaws\.com", u.hostname or "")
    if u.scheme != "https" or not host_ok or u.port or u.username or u.path != "/" + quote(cfg["key"]) or not u.query:
        raise ValueError("sysimg_url must be a presigned https URL for the configured S3 object")
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        raise OSError("redirect refused")


def fetch_ranged(url, dst):
    """Parallel ranged GETs into a preallocated file; returns the size. Range is not part of the presigned signature."""
    opener = urllib.request.build_opener(_NoRedirect)

    def get(lo, hi):
        with opener.open(urllib.request.Request(url, headers={"Range": f"bytes={lo}-{hi}"}), timeout=120) as r:
            rng = r.headers.get("Content-Range", "")
            if r.status != 206 or not re.fullmatch(rf"bytes {lo}-\d+/\d+", rng):
                raise OSError(f"expected 206 with Content-Range for bytes {lo}-{hi}, got {r.status} {rng!r}")
            return rng, r.read()

    rng, _ = get(0, 0)
    total = int(rng.rsplit("/", 1)[1])
    fd = os.open(dst, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        os.ftruncate(fd, total)

        def part(lo):
            hi = min(lo + SYSIMG_PART, total) - 1
            for attempt in range(3):
                try:
                    _, data = get(lo, hi)
                    if len(data) != hi - lo + 1:
                        raise OSError(f"short read at {lo}")
                    os.pwrite(fd, data, lo)
                    return
                except Exception:  # noqa: BLE001
                    if attempt == 2:
                        raise
                    time.sleep(1 + attempt)

        with ThreadPoolExecutor(SYSIMG_WORKERS) as ex:
            list(ex.map(part, range(0, total, SYSIMG_PART)))
    finally:
        os.close(fd)
    return total


def prepare_sysimg(url, cfg):
    """Make SYSIMG_DIR usable; returns timings.

    Runtimes in one session share /mnt/work, so the fetch runs under an flock on the shared volume and re-checks the
    `.ok` marker after taking it; temporary names are unique per call (containers have separate PID namespaces), and a
    failed download or unpack removes its partial files.
    """
    import fcntl
    root = os.path.join(WORK, "sysimg")
    base = os.path.join(root, cfg["sha256"][:16])
    out = {"sha256": cfg["sha256"], "dir": base}
    os.makedirs(root, exist_ok=True)
    with open(base + ".lock", "w") as lock:
        t = time.monotonic()
        fcntl.flock(lock, fcntl.LOCK_EX)
        out["lock_wait_sec"] = round(time.monotonic() - t, 1)
        if os.path.exists(os.path.join(base, ".ok")):
            out["reused"] = True
        else:
            suffix = uuid.uuid4().hex[:12]
            tmp, blob = f"{base}.tmp-{suffix}", f"{base}.tar.zst-{suffix}"
            try:
                t = time.monotonic()
                out["bytes"] = fetch_ranged(check_sysimg_url(url, cfg), blob)
                out["download_sec"] = round(time.monotonic() - t, 1)
                out["download_mb_s"] = round(out["bytes"] / 2**20 / max(out["download_sec"], 0.1))
                t = time.monotonic()
                h = hashlib.sha256()
                with open(blob, "rb") as f:
                    for chunk in iter(lambda: f.read(8 << 20), b""):
                        h.update(chunk)
                if h.hexdigest() != cfg["sha256"]:
                    raise ValueError("system image checksum mismatch")
                out["verify_sec"] = round(time.monotonic() - t, 1)
                t = time.monotonic()
                import zstandard  # only in the slim image (requirements-slim.txt)
                with open(blob, "rb") as f, zstandard.ZstdDecompressor().stream_reader(f) as zr, \
                        tarfile.open(fileobj=zr, mode="r|") as tf:
                    tf.extractall(tmp, filter="data")
                open(os.path.join(tmp, ".ok"), "w").close()
                shutil.rmtree(base, ignore_errors=True)  # an unmarked leftover from an interrupted run
                os.rename(tmp, base)
                out["extract_sec"] = round(time.monotonic() - t, 1)
            finally:
                if os.path.exists(blob):
                    os.remove(blob)
                shutil.rmtree(tmp, ignore_errors=True)
        if os.path.lexists(SYSIMG_DIR) and not os.path.exists(SYSIMG_DIR):  # dangling link from an earlier volume
            os.remove(SYSIMG_DIR)
        if not os.path.exists(SYSIMG_DIR):
            os.symlink(os.path.join(base, "x86_64"), SYSIMG_DIR)
    return out


def boot(req):
    variant = req.get("variant") if req.get("variant") in VARIANTS else "eks"
    nofile = req.get("nofile") if req.get("nofile") in NOFILE_SOFT else None
    cfg = sysimg_config()
    if cfg and not os.path.exists(SYSIMG_DIR):
        check_sysimg_url(req.get("sysimg_url"), cfg)  # fail fast in the response, before the background thread
    with BOOT_LOCK:  # one emulator per agent: "starting" stays set until STATE["emu"] holds the new process
        if (STATE["emu"] and STATE["emu"].poll() is None) or STATE.get("starting"):
            return {"already_running": True}
        STATE.update(t0=time.monotonic(), booted_at=None, emu=None, sysimg=None, prep_error=None,
                     preparing=bool(cfg), starting=True)

    def limit_fds():  # runs in the child before exec; lowers only the soft limit, as `ulimit -Sn` does
        import resource
        if nofile:
            resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))

    def launch():
        try:
            STATE["emu"] = subprocess.Popen(["/android/sdk/launch-emulator.sh"], cwd="/android/sdk",
                                            stdout=open(EMU_LOG, "w"), stderr=subprocess.STDOUT, preexec_fn=limit_fds,
                                            env={**os.environ, "EMULATOR_PARAMS": VARIANTS[variant]})
            STATE["launched_at"] = time.monotonic()
        except Exception as e:  # noqa: BLE001
            STATE["prep_error"] = f"launch failed: {type(e).__name__}: {e}"
            return
        finally:
            STATE["starting"] = False
        while STATE["emu"].poll() is None and STATE["booted_at"] is None:  # record boot time at 1 s resolution
            if boot_completed():
                STATE["booted_at"] = time.monotonic()
                return
            time.sleep(1)

    def run():
        if cfg:
            try:
                STATE["sysimg"] = prepare_sysimg(req.get("sysimg_url"), cfg)
            except Exception as e:  # noqa: BLE001
                STATE.update(prep_error=f"{type(e).__name__}: {e}", preparing=False, starting=False)
                return
            STATE["preparing"] = False  # "starting" stays set until launch() has STATE["emu"]
        launch()

    threading.Thread(target=run, daemon=True).start()
    if cfg:
        return {"started": True, "variant": variant, "nofile_soft": nofile or "inherited", "sysimg": "fetching"}
    return {"started": True, "variant": variant, "nofile_soft": nofile or "inherited", "emulator_nofile": emulator_nofile()}


def emulator_nofile():
    """Max open files as the emulator process tree sees it (/proc/<pid>/limits of the launcher)."""
    time.sleep(1)
    p = STATE["emu"]
    lim = read(f"/proc/{p.pid}/limits", 5000) if p else ""
    return next((" ".join(l.split()[3:5]) for l in lim.splitlines() if l.startswith("Max open files")), None)


def status(_req):
    p = STATE["emu"]
    if STATE.get("prep_error"):
        return {"running": False, "sysimg_error": STATE["prep_error"], "elapsed": round(time.monotonic() - STATE["t0"], 1)}
    if STATE.get("preparing"):
        return {"preparing_sysimg": True, "elapsed": round(time.monotonic() - STATE["t0"], 1)}
    if not p:
        return {"emulator": "not started"}
    hung = [l for l in read(EMU_LOG, 10**6).splitlines() if "hanging thread" in l][:3]
    qemu = [d for d in os.listdir("/proc") if d.isdigit() and "qemu-system" in read(f"/proc/{d}/cmdline", 400)]
    qemu_nofile = None
    if qemu:
        lim = read(f"/proc/{qemu[0]}/limits", 5000)
        qemu_nofile = next((" ".join(l.split()[3:5]) for l in lim.splitlines() if l.startswith("Max open files")), None)
    return {"qemu_nofile_soft_hard": qemu_nofile, "running": p.poll() is None, "exit": p.poll(), "elapsed": round(time.monotonic() - STATE["t0"], 1),
            "boot_sec": round(STATE["booted_at"] - STATE["t0"], 1) if STATE["booted_at"] else None,
            "emulator_boot_sec": round(STATE["booted_at"] - STATE["launched_at"], 1) if STATE["booted_at"] else None,
            "sysimg": STATE.get("sysimg"),
            "hanging_thread_lines": hung}


def log(_req):
    t = read(EMU_LOG, 10**7)
    keys = ("kvm", "error", "fail", "hang", "abort", "signal", "denied")
    return {"size": len(t), "matches": [l[:240] for l in t.splitlines() if any(k in l.lower() for k in keys)][-60:]}


def bench(req):
    n = int(req.get("n") or 10)
    d = [ADB, "-s", SERIAL]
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
        xs, rcs = [], set()
        for _ in range(n):
            t = time.monotonic()
            rcs.add(subprocess.run(cmd, capture_output=True, timeout=60).returncode)
            xs.append(time.monotonic() - t)
        xs.sort()
        res[name] = {"p50_ms": round(statistics.median(xs) * 1000), "p90_ms": round(xs[int(0.9 * (n - 1))] * 1000),
                     "rc": sorted(rcs)}
    return res


def screenshot(_req):
    p = subprocess.run([ADB, "-s", SERIAL, "exec-out", "screencap", "-p"], capture_output=True, timeout=60)
    return {"rc": p.returncode, "bytes": len(p.stdout), "png_b64": base64.b64encode(p.stdout).decode()}


def install_test(req):
    out = os.path.join(WORK, "out")
    app, test = os.path.join(out, "app-debug.apk"), os.path.join(out, "app-debug-androidTest.apk")
    if not (os.path.exists(app) and os.path.exists(test)):
        return {"error": f"APKs not found under {out}", "ls": sorted(os.listdir(out)) if os.path.isdir(out) else []}
    steps = {"install_app": sh([ADB, "-s", SERIAL, "install", "-r", "-t", app], 180),
             "install_test": sh([ADB, "-s", SERIAL, "install", "-r", "-t", test], 180)}
    steps["instrument"] = sh([ADB, "-s", SERIAL, "shell", "am", "instrument", "-w", "-r", TEST_PKG], 600)
    ok = "OK (" in steps["instrument"]["out"]
    return {"ok": ok, **{k: {"rc": v["rc"], "sec": v["sec"], "tail": v["out"][-700:]} for k, v in steps.items()}}


def stop(_req):
    p = STATE["emu"]
    if p and p.poll() is None:
        sh([ADB, "-s", SERIAL, "emu", "kill"], 20)
        try:
            p.wait(30)
        except subprocess.TimeoutExpired:
            p.kill()
    return {"stopped": True}


# ---------------------------------------------------------------- builder


def build(_req):
    """Copy the baked sample app to the shared volume and build the app and test APKs in the background."""
    src = os.path.join(WORK, "src")
    shutil.rmtree(src, ignore_errors=True)
    shutil.copytree(SAMPLE, src)
    os.chmod(os.path.join(src, "gradlew"), 0o755)
    os.makedirs(os.path.join(WORK, "out"), exist_ok=True)
    script = ("./gradlew --no-daemon -q assembleDebug assembleDebugAndroidTest && "
              "cp app/build/outputs/apk/debug/app-debug.apk "
              "app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk ../out/")
    env = {**os.environ, "GRADLE_USER_HOME": os.path.join(WORK, "gradle-home")}
    return start_job("build", ["/bin/sh", "-c", script], cwd=src, env=env)  # fixed script, no payload input


ACTIONS = {"diag": diag, "kvmtest": kvmtest, "boot": boot, "status": status, "log": log, "bench": bench,
           "screenshot": screenshot, "install_test": install_test, "stop": stop, "build": build, "job": job}


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        # AgentCore delivers /invocations with Transfer-Encoding: chunked and no Content-Length.
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            raw = b""
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    self.rfile.readline()
                    return raw
                raw += self.rfile.read(size)
                self.rfile.readline()
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        if self.path == "/ping":
            return self._send(200, {"status": "Healthy", "time_of_last_update": int(time.time())})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/invocations":
            return self._send(404, {"error": "not found"})
        try:
            req = json.loads(self._body() or b"{}")
        except ValueError:
            return self._send(400, {"error": "payload is not JSON"})
        fn = ACTIONS.get(req.get("action"))
        if not fn:
            return self._send(400, {"error": "unknown action", "allowed": sorted(ACTIONS)})
        t = time.monotonic()
        try:
            out = fn(req)
        except Exception as e:  # noqa: BLE001
            out = {"error": f"{type(e).__name__}: {e}", "trace": traceback.format_exc()[-1200:]}
        self._send(200, {"action": req["action"], "sec": round(time.monotonic() - t, 3), "result": out})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
