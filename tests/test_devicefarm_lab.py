"""Offline checks for the Device Farm probe agent (scripts/devicefarm_lab/agent.py)."""
import http.client
import importlib.util
import json
import pathlib
import sys
import threading
from http.server import ThreadingHTTPServer

import pytest

LAB = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "devicefarm_lab"
ACCOUNT = "1" * 12  # placeholder account id
GOOD_ARN = (f"arn:aws:devicefarm:us-west-2:{ACCOUNT}:session:"
            "a1b2c3d4-5678-90ab-cdef-111111111111/c3d4e5f6-7890-12cd-ef01-333333333333/00000")


@pytest.fixture()
def server(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(LAB))
    spec = importlib.util.spec_from_file_location("df_agent", LAB / "agent.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    calls = []
    monkeypatch.setattr(mod.adbkit, "run", lambda args, timeout=60: calls.append(args) or {"rc": 0, "out": "", "sec": 0})
    monkeypatch.setattr(mod.adbkit, "serial", lambda adb: None)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield mod, srv.server_address[1], calls
    srv.shutdown()
    sys.modules.pop("adbkit", None)


def post(port, obj, chunked=True):
    body = json.dumps(obj).encode()
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    if chunked:
        c.putrequest("POST", "/invocations")
        c.putheader("Transfer-Encoding", "chunked")
        c.endheaders()
        c.send(f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n")
    else:
        c.request("POST", "/invocations", body=body)
    r = c.getresponse()
    return r.status, json.loads(r.read())


def test_ping(server):
    _, port, _ = server
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("GET", "/ping")
    assert json.loads(c.getresponse().read())["status"] == "Healthy"


def test_attach_passes_only_a_valid_session_arn(server):
    _, port, calls = server
    status, body = post(port, {"action": "attach", "session_arn": GOOD_ARN})
    assert status == 200
    assert calls == [["/usr/local/bin/devicefarm-connect", "device", "add", "--session-arn", GOOD_ARN]]


@pytest.mark.parametrize("arn", [
    "",
    GOOD_ARN + "; touch /tmp/x",
    GOOD_ARN.replace("us-west-2", "us-east-1"),
    "--debug",
    GOOD_ARN.replace("session:", "project:"),
])
def test_attach_rejects_anything_else(server, arn):
    _, port, calls = server
    status, body = post(port, {"action": "attach", "session_arn": arn}, chunked=False)
    assert status == 400 and "session_arn" in body["error"]
    assert calls == []


def test_unknown_action_rejected(server):
    mod, port, calls = server
    status, body = post(port, {"action": "shell", "cmd": "id"})
    assert status == 400 and set(body["allowed"]) == set(mod.ACTIONS)
    assert calls == []


def test_device_actions_need_an_attached_device(server):
    _, port, _ = server
    status, body = post(port, {"action": "bench"})
    assert status == 200 and "no device attached" in body["result"]["error"]
