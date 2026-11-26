"""AWS Device Farm backend: the agent drives a Device Farm device with its own `adb` through Device Connect.

Measured in docs/verification-devicefarm.md (option C in docs/android-device-options.md). The orchestrator
process (an AgentCore Runtime microVM or a laptop) opens a remote access session, attaches it with
`devicefarm-connect device add`, and from then on talks plain `adb` to 127.0.0.1:5037, where the bridge
stands in for the adb server. No KVM, cluster or emulator image is involved.

- DeviceFarmHost : session lifecycle (create, wait RUNNING, attach, stop), registry describe/attach, reap.
- ADBDevice      : the AndroidDevice API over local `adb` with fixed argument lists.

Device Farm and Device Connect exist only in us-west-2; the orchestrator can run anywhere, but every action
pays the round trip to Oregon. The device cannot build: `android_build` runs Gradle on the session's EKS
workload Pod instead (DevSession.android_build) and installs the APKs it copies back.
"""
from __future__ import annotations

import base64
import ipaddress
import logging
import os
import re
import shlex
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
from typing import Any
from urllib.parse import urlsplit

from cwe.android import AndroidDevice, AndroidEmulatorProfile

log = logging.getLogger(__name__)

REGION = "us-west-2"   # the only Device Farm region
MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024
_SESSION_RE = re.compile(r"sess_[0-9a-f]{12}")
_PROJECT_ARN_RE = re.compile(r"arn:aws:devicefarm:us-west-2:\d{12}:project:[0-9a-f-]{36}")
_REMOTE_ARN_RE = re.compile(r"arn:aws:devicefarm:us-west-2:\d{12}:session:[0-9a-f-]{36}/[0-9a-f-]{36}/\d{5}")
_PACKAGE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+")
_COMPONENT_RE = re.compile(r"[A-Za-z0-9_.$/]+")
_KEYCODE_RE = re.compile(r"(KEYCODE_[A-Z0-9_]+|\d{1,3})")
_ARG_RE = re.compile(r"[A-Za-z0-9_.,:#/=-]{1,500}")
_UI_NODE_RE = re.compile(r'<node[^>]*?text="([^"]*)"[^>]*?resource-id="([^"]*)"[^>]*?class="([^"]*)"[^>]*?content-desc="([^"]*)"'
                         r'[^>]*?clickable="([^"]*)"[^>]*?bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"')


def parse_device_spec(spec: str) -> tuple[str, str | None]:
    """'Google Pixel 10 Emulator:16' -> ('Google Pixel 10 Emulator', '16'); a device ARN passes through."""
    if spec.startswith("arn:"):
        return spec, None
    name, _, os_version = spec.rpartition(":") if re.search(r":[0-9.]+$", spec) else (spec, "", "")
    return name.strip(), (os_version or None)


def _check_public_https(url: str) -> None:
    """HTTPS only, and never a private, loopback or link-local address (the microVM's metadata endpoint included)."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("APK url must be https")
    for info in socket.getaddrinfo(parts.hostname, parts.port or 443, proto=socket.IPPROTO_TCP):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError("APK url resolves to a non-public address")


class _CheckedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_public_https(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_apk(url: str, dst: str) -> int:
    _check_public_https(url)
    n = 0
    with urllib.request.build_opener(_CheckedRedirect).open(url, timeout=120) as r, open(dst, "wb") as f:   # noqa: S310 (https checked)
        while chunk := r.read(1 << 20):
            n += len(chunk)
            if n > MAX_DOWNLOAD_BYTES:
                raise ValueError("APK download too large")
            f.write(chunk)
    return n


def parse_instrument(out: str) -> dict[str, Any]:
    tests = re.findall(r"INSTRUMENTATION_STATUS: test=(\S+).*?INSTRUMENTATION_STATUS_CODE: (-?\d+)", out, re.S)
    passed = sum(1 for _, c in tests if c == "0")
    failed = sum(1 for _, c in tests if c in {"-2", "-1"})
    m = re.search(r"INSTRUMENTATION_RESULT: stream=(.*?)INSTRUMENTATION_CODE", out, re.S)
    return {"passed": passed, "failed": failed, "raw": (m.group(1) if m else out)[-8000:]}


def parse_ui(xml: str) -> list[dict[str, Any]]:
    nodes = []
    for m in _UI_NODE_RE.finditer(xml):
        text, rid, cls, desc, clickable, x1, y1, x2, y2 = m.groups()
        if text or desc or clickable == "true":
            nodes.append({"text": text, "id": rid, "class": cls.split(".")[-1], "desc": desc, "clickable": clickable == "true",
                          "center": [(int(x1) + int(x2)) // 2, (int(y1) + int(y2)) // 2]})
    return nodes[:200]


class ADBDevice(AndroidDevice):
    """AndroidDevice over the local `adb` that Device Connect serves. Every call is a fixed argument list.

    `shell` passes the agent's command to the device shell, as the EKS device agent does: it runs on the
    Device Farm device, which Device Farm wipes after the session, not on the orchestrator.
    """

    supports_build = False

    def __init__(self, serial: str, adb: str = "adb", builds_dir: str | None = None, runner=None):
        self.base_url = f"devicefarm://{serial}"
        self.serial, self.adb = serial, adb
        self.device_index = 0
        self.builds_dir = os.path.realpath(builds_dir or tempfile.mkdtemp(prefix="cwe-df-builds-"))
        self._run = runner or subprocess.run
        self._record: subprocess.Popen | None = None
        self._record_lock = threading.Lock()

    # -- adb -------------------------------------------------------------------
    def _adb(self, *args: str, timeout: int = 120, binary: bool = False) -> tuple[int, Any, str]:
        try:
            p = self._run([self.adb, "-s", self.serial, *args], capture_output=True, timeout=timeout, text=not binary)
        except subprocess.TimeoutExpired:
            return 124, b"" if binary else "", f"adb {args[0]} timed out after {timeout}s"
        err = p.stderr.decode(errors="replace") if binary else p.stderr
        return p.returncode, p.stdout, err

    def _shell(self, *args: str, timeout: int = 120) -> dict[str, Any]:
        rc, out, err = self._adb("shell", *args, timeout=timeout)
        return {"ok": rc == 0, "out": (out + err)[-4000:]}

    # -- AndroidDevice API -------------------------------------------------------
    def for_device(self, index: int) -> "AndroidDevice":
        if index != 0:
            raise ValueError("a Device Farm session has one device")
        return self

    def devices(self) -> list[str]:
        return [self.serial]

    def health(self) -> dict[str, Any]:
        rc, out, err = self._adb("shell", "getprop", "sys.boot_completed", timeout=30)
        return {"booted": rc == 0 and out.strip() == "1", "serial": self.serial, "detail": err[-200:]}

    def wait_boot(self, timeout: int = 600) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.health()["booted"]:
                return {"booted": True, "serial": self.serial}
            time.sleep(3)
        raise TimeoutError(f"Device Farm device {self.serial} did not report boot_completed within {timeout}s")

    def build(self, source_url: str, tasks: str = "", timeout: int = 1800, build_id: str | None = None) -> dict[str, Any]:
        raise RuntimeError("a Device Farm device cannot build; android_build runs Gradle on the session's workload Pod")

    def screenshot(self) -> bytes:
        rc, png, err = self._adb("exec-out", "screencap", "-p", timeout=60, binary=True)
        if rc != 0 or not png.startswith(b"\x89PNG"):
            raise RuntimeError(f"screencap failed: {err[:300]}")
        return png

    def stream_frame(self) -> bytes:
        return self.screenshot()

    def view_url(self) -> str:
        raise RuntimeError("no live view through Device Connect; watch the session's video in the Device Farm console")

    def ui(self) -> list[dict[str, Any]]:
        rc, xml, err = self._adb("exec-out", "uiautomator", "dump", "/dev/tty", timeout=60)
        if rc != 0:
            raise RuntimeError(f"uiautomator dump failed: {err[:300]}")
        return parse_ui(xml)

    def tap(self, x: int, y: int) -> dict[str, Any]:
        return self._shell("input", "tap", str(int(x)), str(int(y)))

    def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> dict[str, Any]:
        return self._shell("input", "swipe", *(str(int(v)) for v in (x1, y1, x2, y2, duration_ms)))

    def text(self, text: str) -> dict[str, Any]:
        # adb joins argv into one string that the device shell parses again, so quote it first.
        return self._shell("input", "text", shlex.quote(text.replace(" ", "%s")))

    def key(self, keycode: str) -> dict[str, Any]:
        if not _KEYCODE_RE.fullmatch(str(keycode)):
            raise ValueError("keycode must be KEYCODE_* or a number")
        return self._shell("input", "keyevent", str(keycode))

    def shell(self, cmd: str, timeout: int = 120) -> dict[str, Any]:
        rc, out, err = self._adb("shell", cmd, timeout=timeout)
        return {"exit_code": rc, "stdout": out[-200000:], "stderr": err[-20000:]}

    def _install_file(self, path: str) -> dict[str, Any]:
        rc, out, err = self._adb("install", "-r", "-t", path, timeout=600)
        return {"ok": rc == 0 and "Success" in out, "out": (out + err)[-4000:]}

    def install(self, url: str) -> dict[str, Any]:
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
            path = f.name
        try:
            download_apk(url, path)
            return self._install_file(path)
        finally:
            os.unlink(path)

    def install_path(self, host_path: str) -> dict[str, Any]:
        """Install an APK that android_build copied into this device's builds directory (and nothing else)."""
        real = os.path.realpath(host_path)
        if not real.startswith(self.builds_dir + os.sep) or not real.endswith(".apk") or not os.path.isfile(real):
            raise ValueError(f"APK path must be a file under {self.builds_dir}")
        return self._install_file(real)

    def launch(self, package: str, activity: str | None = None) -> dict[str, Any]:
        if not _PACKAGE_RE.fullmatch(package) or (activity and not _COMPONENT_RE.fullmatch(activity)):
            raise ValueError("invalid package or activity")
        if activity:
            return self._shell("am", "start", "-n", f"{package}/{activity}")
        return self._shell("monkey", "-p", package, "-c", "android.intent.category.LAUNCHER", "1")

    def logcat(self, lines: int = 200, grep: str | None = None) -> str:
        rc, out, err = self._adb("logcat", "-d", "-t", str(min(max(int(lines), 1), 5000)), timeout=60)
        if grep:
            if len(grep) > 200:
                raise ValueError("grep pattern too long")
            pat = re.compile(grep)
            out = "\n".join(l for l in out[-500000:].splitlines()[-2000:] if pat.search(l[:1000]))
        return out[-20000:]

    def instrument(self, package: str, runner: str, args: dict[str, str] | None = None, timeout: int = 900) -> dict[str, Any]:
        if not _PACKAGE_RE.fullmatch(package) or not _COMPONENT_RE.fullmatch(runner):
            raise ValueError("invalid test package or runner")
        extra: list[str] = []
        for k, v in (args or {}).items():
            if not (_ARG_RE.fullmatch(k) and _ARG_RE.fullmatch(v)):
                raise ValueError("instrumentation arguments allow letters, digits and _.,:#/=- only")
            extra += ["-e", k, v]
        rc, out, err = self._adb("shell", "am", "instrument", "-w", "-r", *extra, f"{package}/{runner}", timeout=timeout)
        return {**parse_instrument(out), "exit_code": rc, "stderr": err[-2000:]}

    def screenrecord_start(self, time_limit: int = 180) -> None:
        with self._record_lock:
            if self._record and self._record.poll() is None:
                raise RuntimeError("already recording")
            self._record = subprocess.Popen([self.adb, "-s", self.serial, "shell", "screenrecord", "--time-limit",
                                             str(min(max(int(time_limit), 1), 180)), "--bit-rate", "2000000", "/sdcard/cwe_record.mp4"],
                                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def screenrecord_stop(self) -> bytes:
        with self._record_lock:
            proc, self._record = self._record, None
        if proc and proc.poll() is None:
            self._adb("shell", "pkill", "-INT", "screenrecord", timeout=30)
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
        time.sleep(1)
        rc, mp4, err = self._adb("exec-out", "cat", "/sdcard/cwe_record.mp4", timeout=120, binary=True)
        if rc != 0 or len(mp4) < 100:
            raise RuntimeError(f"no recording: {err[:300]}")
        return mp4

    def close(self) -> None:
        shutil.rmtree(self.builds_dir, ignore_errors=True)


class DeviceFarmHost:
    """One Device Farm remote access session per cwe session, attached to this process through Device Connect."""

    kind = "android-devicefarm"

    def __init__(self, project_arn: str, device: str, connect: str = "devicefarm-connect", adb: str = "adb",
                 client=None, runner=None, session_minutes: int = 150, poll: float = 3.0):
        if not _PROJECT_ARN_RE.fullmatch(project_arn or ""):
            raise ValueError("CWE_DEVICEFARM_PROJECT_ARN must be a Device Farm project ARN in us-west-2")
        if not device:
            raise ValueError("CWE_DEVICEFARM_DEVICE (e.g. 'Google Pixel 10 Emulator:16') is required")
        self.project_arn, self.device_spec = project_arn, device
        self.connect, self.adb = connect, adb
        self.session_minutes, self.poll = session_minutes, poll
        self._run = runner or subprocess.run
        if client is None:
            import boto3

            client = boto3.client("devicefarm", region_name=REGION)
        self.df = client
        self.remote_arn: str | None = None
        self.device: ADBDevice | None = None
        self._session_id: str | None = None

    @classmethod
    def from_env(cls, settings=None, **kwargs):
        from cwe.config import get_settings

        st = settings or get_settings()
        return cls(project_arn=st.devicefarm_project_arn or "", device=st.devicefarm_device or "",
                   connect=st.devicefarm_connect, adb=st.devicefarm_adb, **kwargs)

    # -- devices -----------------------------------------------------------------
    def find_device(self, spec: str) -> dict[str, Any]:
        name, os_version = parse_device_spec(spec)
        if name.startswith("arn:"):
            return self.df.get_device(arn=name)["device"]
        pages = self.df.get_paginator("list_devices").paginate(
            filters=[{"attribute": "PLATFORM", "operator": "EQUALS", "values": ["ANDROID"]}])
        hits = [d for page in pages for d in page["devices"]
                if d["name"] == name and (not os_version or d["os"] == os_version) and d.get("remoteAccessEnabled")]
        if not hits:
            raise ValueError(f"no Device Farm Android device with remote access named {spec!r}")
        return hits[0]

    # -- bridge ------------------------------------------------------------------
    def _connect(self, *args: str, timeout: int = 120) -> str:
        env = {**os.environ, "AWS_REGION": REGION, "AWS_DEFAULT_REGION": REGION}
        p = self._run([self.connect, *args], capture_output=True, text=True, timeout=timeout, env=env)
        if p.returncode:
            raise RuntimeError(f"devicefarm-connect {args[0]} {args[1] if len(args) > 1 else ''} failed: {(p.stdout + p.stderr)[-800:]}")
        return p.stdout

    def _serial(self, timeout: int = 60) -> str:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            p = self._run([self.adb, "devices"], capture_output=True, text=True, timeout=30)
            rows = [line.split("\t")[0] for line in p.stdout.splitlines()[1:] if line.endswith("\tdevice")]
            if rows:
                return rows[-1]
            time.sleep(1)
        raise TimeoutError("Device Connect attached the session but adb lists no device")

    def _attach(self, remote_arn: str, timeout: int) -> ADBDevice:
        if not _REMOTE_ARN_RE.fullmatch(remote_arn):
            raise ValueError("invalid remote access session ARN")
        self._connect("device", "add", "--session-arn", remote_arn)
        self.device = ADBDevice(self._serial(), adb=self.adb, runner=self._run)
        self.device.wait_boot(timeout)
        return self.device

    # -- lifecycle -----------------------------------------------------------------
    def start(self, profile: AndroidEmulatorProfile, session_id: str) -> AndroidDevice:
        if self.remote_arn:
            raise RuntimeError("host already started")
        if not _SESSION_RE.fullmatch(session_id or ""):
            raise ValueError("invalid session id")
        if profile.count != 1:
            raise ValueError("the Device Farm backend opens one device per session")
        self._session_id = session_id
        device = self.find_device(profile.device or self.device_spec)
        session = self.df.create_remote_access_session(
            projectArn=self.project_arn, deviceArn=device["arn"], name=f"cwe-{session_id}",
            configuration={"billingMethod": "METERED"}, interactionMode="INTERACTIVE")["remoteAccessSession"]
        self.remote_arn = session["arn"]
        log.info("Device Farm session for %s on %s (Android %s)", session_id, device["name"], device["os"])
        try:
            self._wait_running(profile.boot_timeout)
            # A session with no device attached ends by itself after about five minutes, so attach right away.
            return self._attach(self.remote_arn, profile.boot_timeout)
        except Exception:
            self.stop()
            raise

    def _wait_running(self, timeout: int) -> None:
        deadline = time.monotonic() + timeout
        status = "?"
        while time.monotonic() < deadline:
            status = self.df.get_remote_access_session(arn=self.remote_arn)["remoteAccessSession"]["status"]
            if status == "RUNNING":
                return
            if status in ("COMPLETED", "STOPPING"):
                raise RuntimeError(f"Device Farm session ended before it ran ({status})")
            time.sleep(self.poll)
        raise TimeoutError(f"Device Farm session not RUNNING within {timeout}s (last {status})")

    def stop(self) -> None:
        arn, self.remote_arn = self.remote_arn, None
        if self.device:
            self.device.close()
            self.device = None
        if not arn:
            return
        try:
            self._connect("device", "remove", "--session-arn", arn, timeout=60)
        except Exception as e:   # the session stop below is what ends billing
            log.warning("device remove failed: %s", e)
        try:
            self.df.stop_remote_access_session(arn=arn)
        except self.df.exceptions.NotFoundException:
            pass
        except Exception:
            self.remote_arn = arn
            raise

    def detach(self) -> None:
        """Forget the session without stopping it: the registry keeps it for the next microVM."""
        if self.device:
            self.device.close()
        self.device, self.remote_arn = None, None

    # -- registry --------------------------------------------------------------------
    def describe(self) -> dict[str, Any]:
        return {"kind": self.kind, "session_id": self._session_id, "remote_session_arn": self.remote_arn}

    def attach(self, record: dict[str, Any], timeout: int = 120) -> AndroidDevice:
        if self.remote_arn:
            raise RuntimeError("host already started")
        if not _SESSION_RE.fullmatch(record.get("session_id") or ""):
            raise ValueError("invalid session id")
        arn = record.get("remote_session_arn") or ""
        if not _REMOTE_ARN_RE.fullmatch(arn) or not arn.startswith(self.project_arn.replace(":project:", ":session:") + "/"):
            raise ValueError("record does not name a remote access session of the configured project")
        status = self.df.get_remote_access_session(arn=arn)["remoteAccessSession"]["status"]
        if status != "RUNNING":
            raise RuntimeError(f"Device Farm session is {status}, not RUNNING")
        self._session_id, self.remote_arn = record["session_id"], arn
        return self._attach(arn, timeout)

    def reap(self, apply: bool = False, max_age_seconds: int = 150 * 60) -> list[str]:
        """cwe-* sessions of the project still open after max_age_seconds, the longest a remote access session may run."""
        from datetime import datetime, timezone

        expired = []
        for s in self.df.get_paginator("list_remote_access_sessions").paginate(arn=self.project_arn):
            for r in s["remoteAccessSessions"]:
                age = (datetime.now(timezone.utc) - r["created"]).total_seconds()
                if r.get("name", "").startswith("cwe-") and r["status"] not in ("COMPLETED", "STOPPING") and age > max_age_seconds:
                    expired.append(r["arn"])
                    if apply:
                        self.df.stop_remote_access_session(arn=r["arn"])
        return expired
