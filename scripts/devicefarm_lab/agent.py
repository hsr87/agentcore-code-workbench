"""Probe agent: an AgentCore Runtime (microVM, no KVM) that drives a Device Farm device through Device Connect.

Implements the Runtime HTTP contract (GET /ping, POST /invocations on 8080) and accepts only the fixed actions in
ACTIONS. The only payload value passed to a program is a remote access session ARN, and only after it matches
SESSION_ARN. The bridge (devicefarm-connect) runs inside this microVM and listens on 127.0.0.1:5037 in place of an
adb server; it reaches Device Farm over an outbound WebSocket with the Runtime execution role's credentials.
"""
from __future__ import annotations

import base64
import json
import os
import platform
import re
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import adbkit

ADB = os.environ.get("CWE_ADB", "/usr/bin/adb")
CONNECT = os.environ.get("CWE_DF_CONNECT", "/usr/local/bin/devicefarm-connect")
APKS = os.environ.get("CWE_APKS", "/opt/cwe/apks")
SESSION_ARN = re.compile(r"^arn:aws:devicefarm:us-west-2:\d{12}:session:[0-9a-f-]{36}/[0-9a-f-]{36}/\d{5}$")


def _session(req):
    arn = req.get("session_arn") or ""
    if not SESSION_ARN.match(arn):
        raise ValueError("session_arn is not a Device Farm remote access session ARN")
    return arn


def _serial():
    s = adbkit.serial(ADB)
    if not s:
        raise RuntimeError("no device attached; call attach first")
    return s


def diag(_req):
    return {
        "arch": platform.machine(), "kernel": os.uname().release, "dev_kvm": os.path.exists("/dev/kvm"),
        "cpus": os.cpu_count(),
        "adb": adbkit.run([ADB, "version"], 20)["out"].splitlines()[:2],
        "devicefarm_connect": adbkit.run([CONNECT, "--version"], 20)["out"],
        "aws_credential_env": sorted(k for k in os.environ if k.startswith("AWS_") and "SECRET" not in k and "TOKEN" not in k),
        "apks": sorted(os.listdir(APKS)) if os.path.isdir(APKS) else [],
    }


def doctor(req):
    return adbkit.run([CONNECT, "doctor", "--session-arn", _session(req)], 120)


def attach(req):
    add = adbkit.run([CONNECT, "device", "add", "--session-arn", _session(req)], 180)
    s = adbkit.serial(ADB)
    return {"device_add": add, "serial": s, "props": adbkit.props(ADB, s) if s else None}


def bench(req):
    return adbkit.bench(ADB, _serial(), int(req.get("n") or 10))


def install_test(_req):
    return adbkit.install_test(ADB, _serial(), f"{APKS}/app-debug.apk", f"{APKS}/app-debug-androidTest.apk")


def screenshot(_req):
    rc, png, sec = adbkit.screenshot(ADB, _serial())
    return {"rc": rc, "bytes": len(png), "adb_sec": sec, "png_b64": base64.b64encode(png).decode()}


def detach(_req):
    return {"remove": adbkit.run([CONNECT, "device", "remove"], 60), "stop": adbkit.run([CONNECT, "bridge", "stop"], 60)}


ACTIONS = {"diag": diag, "doctor": doctor, "attach": attach, "bench": bench, "install_test": install_test,
           "screenshot": screenshot, "detach": detach}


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
        except ValueError as e:
            return self._send(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001
            out = {"error": f"{type(e).__name__}: {e}", "trace": traceback.format_exc()[-1200:]}
        self._send(200, {"action": req["action"], "sec": round(time.monotonic() - t, 3), "result": out})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
