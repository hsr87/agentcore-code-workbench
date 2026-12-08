"""Offline checks for the Runtime Instances probe agent (scripts/runtime_instances_kvm/agent.py)."""
import http.client
import importlib.util
import json
import pathlib
import threading
import time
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


# ---------------------------------------------------------------- review fixes (PR #1)


def _blob_server(blob, status=206):
    from http.server import BaseHTTPRequestHandler

    class Ranged(BaseHTTPRequestHandler):
        def do_GET(self):
            lo, hi = map(int, self.headers["Range"].removeprefix("bytes=").split("-"))
            part = blob[lo:hi + 1] if status == 206 else blob
            self.send_response(status)
            if status == 206:
                self.send_header("Content-Range", f"bytes {lo}-{lo + len(part) - 1}/{len(blob)}")
            self.send_header("Content-Length", str(len(part)))
            self.end_headers()
            self.wfile.write(part)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Ranged)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/blob"


def _sysimg_blob():
    import io
    import tarfile
    zstandard = pytest.importorskip("zstandard")
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        data = b"x" * 300_000
        info = tarfile.TarInfo("./x86_64/system.img")
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    return zstandard.ZstdCompressor().compress(raw.getvalue())


@pytest.fixture()
def local_sysimg(server, tmp_path, monkeypatch):
    mod, _ = server
    monkeypatch.setattr(mod, "WORK", str(tmp_path / "work"))
    monkeypatch.setattr(mod, "SYSIMG_PART", 4096)
    monkeypatch.setattr(mod, "check_sysimg_url", lambda u, c: u)
    monkeypatch.setattr(mod, "SYSIMG_DIR", str(tmp_path / "link"))
    return mod, tmp_path


def test_boot_twice_starts_one_emulator(server, tmp_path, monkeypatch):
    mod, _ = server
    monkeypatch.setattr(mod, "EMU_LOG", str(tmp_path / "emulator.log"))
    started = []

    class FakeProc:
        pid = 1

        def __init__(self, *a, **k):
            started.append(self)

        def poll(self):
            return None

    monkeypatch.setattr(mod.subprocess, "Popen", FakeProc)
    monkeypatch.setattr(mod, "boot_completed", lambda: False)
    monkeypatch.setattr(mod, "emulator_nofile", lambda: None)
    monkeypatch.setattr(mod, "STATE", {**mod.STATE, "emu": None, "starting": False})
    results = []
    threads = [threading.Thread(target=lambda: results.append(mod.boot({}))) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    deadline = time.monotonic() + 5
    while not started and time.monotonic() < deadline:
        time.sleep(0.05)
    assert sum(1 for r in results if r.get("started")) == 1
    assert len(started) == 1
    assert mod.boot({}) == {"already_running": True}


def test_probe_without_206_raises_a_clear_error(local_sysimg):
    mod, tmp_path = local_sysimg
    srv, url = _blob_server(b"not ranged", status=200)
    try:
        with pytest.raises(OSError, match="expected 206"):
            mod.fetch_ranged(url, str(tmp_path / "blob"))
    finally:
        srv.shutdown()


def test_failed_unpack_leaves_no_partial_files(local_sysimg):
    import hashlib
    mod, tmp_path = local_sysimg
    pytest.importorskip("zstandard")
    blob = b"\x28\xb5\x2f\xfd" + b"garbage" * 1000  # zstd magic, corrupt frame; checksum matches, unpack fails
    srv, url = _blob_server(blob)
    try:
        with pytest.raises(Exception):
            mod.prepare_sysimg(url, {**CFG, "sha256": hashlib.sha256(blob).hexdigest()})
    finally:
        srv.shutdown()
    left = sorted(p.name for p in (tmp_path / "work" / "sysimg").iterdir())
    assert all(n.endswith(".lock") for n in left), left
    assert not (tmp_path / "link").exists()


def test_concurrent_prepare_downloads_once(local_sysimg):
    import hashlib
    mod, tmp_path = local_sysimg
    blob = _sysimg_blob()
    srv, url = _blob_server(blob)
    cfg = {**CFG, "sha256": hashlib.sha256(blob).hexdigest()}
    outs, errs = [], []

    def go(i):
        try:
            outs.append(mod.prepare_sysimg(url, cfg))
        except Exception as e:  # noqa: BLE001
            errs.append(e)

    threads = [threading.Thread(target=go, args=(i,)) for i in range(4)]
    try:
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        srv.shutdown()
    assert not errs
    assert sum(1 for o in outs if "extract_sec" in o) == 1 and sum(1 for o in outs if o.get("reused")) == 3
    assert (tmp_path / "link" / "system.img").stat().st_size == 300_000


def _load(name):
    spec = importlib.util.spec_from_file_location(name, AGENT.parent / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_ecr_repository_arn_uses_the_uri_region_and_account():
    lab = _load("lab")
    assert lab.ecr_repository_arn("111122223333.dkr.ecr.us-east-1.amazonaws.com/cwe-emu-slim-abc:slim-1") == \
        "arn:aws:ecr:us-east-1:111122223333:repository/cwe-emu-slim-abc"
    assert lab.ecr_repository_arn("444455556666.dkr.ecr.ap-northeast-2.amazonaws.com/a/b@sha256:" + "0" * 64) == \
        "arn:aws:ecr:ap-northeast-2:444455556666:repository/a/b"
    assert lab.ecr_repository_arn("us-docker.pkg.dev/android-emulator-268719/images/30-google-x64:latest") is None


@pytest.mark.parametrize("kw", [
    {"sysimg_s3": "s3://b/k"},          # tarball without its SHA-256
    {"sysimg_sha256": "a" * 64},        # SHA-256 without a tarball
])
def test_use_images_requires_tarball_and_sha_together(kw):
    import argparse
    lab = _load("lab")
    a = argparse.Namespace(**{"emulator": "e", "emulator_alt": "s", "sysimg_s3": None, "sysimg_sha256": None, **kw})
    with pytest.raises(SystemExit):
        lab.use_images(a)


def test_slim_build_setup_refuses_partial_state(tmp_path, monkeypatch):
    import argparse
    monkeypatch.setenv("CWE_SLIM_DIR", str(tmp_path))
    (tmp_path / "state.json").write_text(json.dumps({"region": "us-east-1", "bucket": "left-over"}))
    sb = _load("slim_build")
    with pytest.raises(SystemExit, match="cleanup"):
        sb.setup(argparse.Namespace(region="us-east-1", name="cwe-emu-slim", compute_type="BUILD_GENERAL1_LARGE"))
