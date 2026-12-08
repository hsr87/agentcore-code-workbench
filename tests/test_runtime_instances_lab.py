"""Offline checks for the Runtime Instances probe agent (scripts/runtime_instances_kvm/agent.py)."""
import http.client
import importlib.util
import json
import pathlib
import threading
from http.server import ThreadingHTTPServer

import pytest

AGENT = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "runtime_instances_kvm" / "agent.py"


@pytest.fixture()
def server():
    spec = importlib.util.spec_from_file_location("ri_agent", AGENT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield mod, srv.server_address[1]
    srv.shutdown()


def post(port, body: bytes, chunked: bool):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    if chunked:
        c.putrequest("POST", "/invocations")
        c.putheader("Transfer-Encoding", "chunked")
        c.endheaders()
        for i in range(0, len(body), 7):
            part = body[i:i + 7]
            c.send(f"{len(part):x}\r\n".encode() + part + b"\r\n")
        c.send(b"0\r\n\r\n")
    else:
        c.request("POST", "/invocations", body=body, headers={"Content-Type": "application/json"})
    r = c.getresponse()
    return r.status, json.loads(r.read())


def test_ping(server):
    _, port = server
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("GET", "/ping")
    r = c.getresponse()
    assert r.status == 200 and json.loads(r.read())["status"] == "Healthy"


@pytest.mark.parametrize("chunked", [True, False])
def test_chunked_and_plain_bodies_reach_the_action(server, chunked):
    _, port = server
    status, body = post(port, json.dumps({"action": "status"}).encode(), chunked)
    assert status == 200
    assert body["result"] == {"emulator": "not started"}


def test_unknown_action_rejected_and_payload_never_executed(server, tmp_path):
    mod, port = server
    marker = tmp_path / "pwned"
    status, body = post(port, json.dumps({"action": f"touch {marker}", "cmd": f"touch {marker}"}).encode(), True)
    assert status == 400 and "allowed" in body
    assert not marker.exists()
    assert set(body["allowed"]) == set(mod.ACTIONS)


def test_boot_variant_is_whitelisted(server):
    mod, _ = server
    assert all(v.startswith("-gpu ") for v in mod.VARIANTS.values())
    assert "; " not in " ".join(mod.VARIANTS.values())


def test_bad_json_is_400(server):
    _, port = server
    status, body = post(port, b"{not json", True)
    assert status == 400


# ---------------------------------------------------------------- slim image: system image fetched at boot

CFG = {"bucket": "cwe-emu-slim-1-ap-northeast-2-abc", "key": "sysimg/30-google-x64/1/sysimg.tar.zst", "sha256": "0" * 64}


@pytest.mark.parametrize("url", [
    "http://cwe-emu-slim-1-ap-northeast-2-abc.s3.ap-northeast-2.amazonaws.com/sysimg/30-google-x64/1/sysimg.tar.zst?X-Amz-Signature=x",
    "https://evil.example/sysimg/30-google-x64/1/sysimg.tar.zst?X-Amz-Signature=x",
    "https://other-bucket.s3.ap-northeast-2.amazonaws.com/sysimg/30-google-x64/1/sysimg.tar.zst?X-Amz-Signature=x",
    "https://cwe-emu-slim-1-ap-northeast-2-abc.s3.ap-northeast-2.amazonaws.com.evil.example/sysimg/30-google-x64/1/sysimg.tar.zst?x=1",
    "https://cwe-emu-slim-1-ap-northeast-2-abc.s3.ap-northeast-2.amazonaws.com/other/key?X-Amz-Signature=x",
    "https://cwe-emu-slim-1-ap-northeast-2-abc.s3.ap-northeast-2.amazonaws.com/sysimg/30-google-x64/1/sysimg.tar.zst",
    "https://u@cwe-emu-slim-1-ap-northeast-2-abc.s3.ap-northeast-2.amazonaws.com/sysimg/30-google-x64/1/sysimg.tar.zst?x=1",
    None,
])
def test_sysimg_url_must_be_the_configured_presigned_object(server, url):
    mod, _ = server
    with pytest.raises(ValueError):
        mod.check_sysimg_url(url, CFG)


def test_sysimg_url_accepts_presigned_object(server):
    mod, _ = server
    url = ("https://cwe-emu-slim-1-ap-northeast-2-abc.s3.ap-northeast-2.amazonaws.com/sysimg/30-google-x64/1/sysimg.tar.zst"
           "?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=abc")
    assert mod.check_sysimg_url(url, CFG) == url


def test_boot_without_sysimg_url_is_rejected_on_slim_image(server, monkeypatch):
    mod, port = server
    for k, v in CFG.items():
        monkeypatch.setenv(f"CWE_SYSIMG_{k.upper()}", v)
    monkeypatch.setattr(mod, "SYSIMG_DIR", "/nonexistent/cwe-sysimg")
    status, body = post(port, json.dumps({"action": "boot"}).encode(), True)
    assert status == 200 and "presigned" in body["result"]["error"]
    assert mod.STATE["emu"] is None


def test_prepare_sysimg_downloads_verifies_extracts_and_reuses(server, tmp_path, monkeypatch):
    import hashlib
    import io
    import tarfile
    from http.server import BaseHTTPRequestHandler

    zstandard = pytest.importorskip("zstandard")
    mod, _ = server
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        data = bytes(range(256)) * 4096  # 1 MiB
        info = tarfile.TarInfo("./x86_64/system.img")
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    blob = zstandard.ZstdCompressor().compress(raw.getvalue())

    class Ranged(BaseHTTPRequestHandler):
        def do_GET(self):
            lo, hi = map(int, self.headers["Range"].removeprefix("bytes=").split("-"))
            part = blob[lo:hi + 1]
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {lo}-{lo + len(part) - 1}/{len(blob)}")
            self.send_header("Content-Length", str(len(part)))
            self.end_headers()
            self.wfile.write(part)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Ranged)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/blob"
    monkeypatch.setattr(mod, "WORK", str(tmp_path / "work"))
    monkeypatch.setattr(mod, "SYSIMG_DIR", str(tmp_path / "x86_64"))
    monkeypatch.setattr(mod, "SYSIMG_PART", 4096)  # many parts, exercises the parallel path
    monkeypatch.setattr(mod, "check_sysimg_url", lambda u, c: u)  # local http server stands in for S3
    try:
        cfg = {**CFG, "sha256": hashlib.sha256(blob).hexdigest()}
        out = mod.prepare_sysimg(url, cfg)
        assert out["bytes"] == len(blob) and "extract_sec" in out
        assert (tmp_path / "x86_64" / "system.img").read_bytes() == data
        assert mod.prepare_sysimg(url, cfg)["reused"] is True
        bad = {**CFG, "sha256": "f" * 64}
        with pytest.raises(ValueError, match="checksum"):
            mod.prepare_sysimg(url, bad)
    finally:
        srv.shutdown()


def test_slim_build_context_and_buildspec_agree():
    import yaml

    here = AGENT.parent
    spec = importlib.util.spec_from_file_location("slim_build", here / "slim_build.py")
    sb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sb)
    assert all((here / f).is_file() for f in sb.CONTEXT_FILES)
    env = yaml.safe_load((here / "buildspec.slim.yml").read_text())["env"]["variables"]
    assert env["SYSIMG_NAME"] == sb.SYSIMG_NAME
    assert "@sha256:" in env["BASE"]  # base image pinned by digest
    assert "--hash=sha256:" in (here / "requirements-slim.txt").read_text()
