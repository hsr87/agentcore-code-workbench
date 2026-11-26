"""Offline checks for the Device Farm backend (cwe.devicefarm): session lifecycle, adb argument lists, build on the workload Pod."""
import subprocess
import types

import pytest

from cwe.android import AndroidEmulatorProfile, emulator_host
from cwe.config import Settings
from cwe.devicefarm import ADBDevice, DeviceFarmHost, download_apk, parse_device_spec, parse_instrument, parse_ui

ACCOUNT = "1" * 12  # placeholder account id
PROJECT = f"arn:aws:devicefarm:us-west-2:{ACCOUNT}:project:a1b2c3d4-5678-90ab-cdef-111111111111"
REMOTE = (f"arn:aws:devicefarm:us-west-2:{ACCOUNT}:session:"
          "a1b2c3d4-5678-90ab-cdef-111111111111/c3d4e5f6-7890-12cd-ef01-333333333333/00000")
DEVICE_ARN = "arn:aws:devicefarm:us-west-2::device:ABCDEF0123456789ABCDEF0123456789"
SID = "sess_0123456789ab"


class NotFound(Exception):
    pass


class FakeDF:
    exceptions = types.SimpleNamespace(NotFoundException=NotFound)

    def __init__(self, statuses=("PENDING", "RUNNING")):
        self.statuses = list(statuses)
        self.created, self.stopped = [], []

    def get_paginator(self, name):
        assert name == "list_devices"
        devices = [{"name": "Google Pixel 10 Emulator", "os": "15", "arn": "other", "remoteAccessEnabled": True},
                   {"name": "Google Pixel 10 Emulator", "os": "16", "arn": DEVICE_ARN, "remoteAccessEnabled": True}]
        return types.SimpleNamespace(paginate=lambda **kw: [{"devices": devices[:1]}, {"devices": devices[1:]}])

    def create_remote_access_session(self, **kw):
        self.created.append(kw)
        return {"remoteAccessSession": {"arn": REMOTE, "status": "PENDING"}}

    def get_remote_access_session(self, arn):
        status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        return {"remoteAccessSession": {"arn": arn, "status": status}}

    def stop_remote_access_session(self, arn):
        self.stopped.append(arn)


class Runner:
    """Stands in for subprocess.run: records argv, answers adb and the bridge."""

    def __init__(self):
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append(list(argv))
        out = ""
        if argv[-1] == "devices":
            out = "List of devices attached\nemulator-5554\tdevice\n"
        elif "getprop" in argv:
            out = "1\n"
        elif "install" in argv:
            out = "Success\n"
        text = kw.get("text", False)
        return subprocess.CompletedProcess(argv, 0, out if text else out.encode(), "" if text else b"")


def host(df=None, runner=None):
    return DeviceFarmHost(PROJECT, "Google Pixel 10 Emulator:16", connect="/bin/dfc", adb="/bin/adb",
                          client=df or FakeDF(), runner=runner or Runner(), poll=0)


def test_device_spec():
    assert parse_device_spec("Google Pixel 10 Emulator:16") == ("Google Pixel 10 Emulator", "16")
    assert parse_device_spec("Samsung Galaxy S25") == ("Samsung Galaxy S25", None)
    assert parse_device_spec(DEVICE_ARN) == (DEVICE_ARN, None)


def test_start_attach_and_stop():
    df, run = FakeDF(), Runner()
    h = host(df, run)
    dev = h.start(AndroidEmulatorProfile(), SID)
    assert df.created[0]["projectArn"] == PROJECT and df.created[0]["deviceArn"] == DEVICE_ARN   # the paginated second page
    assert df.created[0]["name"] == f"cwe-{SID}"
    assert ["/bin/dfc", "device", "add", "--session-arn", REMOTE] in run.calls
    assert isinstance(dev, ADBDevice) and dev.serial == "emulator-5554"
    assert h.describe() == {"kind": "android-devicefarm", "session_id": SID, "remote_session_arn": REMOTE}
    h.stop()
    assert ["/bin/dfc", "device", "remove", "--session-arn", REMOTE] in run.calls
    assert df.stopped == [REMOTE] and h.remote_arn is None


def test_session_that_ends_early_is_stopped():
    df = FakeDF(statuses=("PENDING", "COMPLETED"))
    with pytest.raises(RuntimeError, match="ended before it ran"):
        host(df).start(AndroidEmulatorProfile(), SID)
    assert df.stopped == [REMOTE]


def test_rejects_bad_inputs():
    with pytest.raises(ValueError):
        DeviceFarmHost(PROJECT.replace("us-west-2", "us-east-1"), "x", client=FakeDF())
    with pytest.raises(ValueError):
        host().start(AndroidEmulatorProfile(count=2), SID)
    with pytest.raises(ValueError):
        host().start(AndroidEmulatorProfile(), "../other")


def test_reattach_only_to_own_project_and_running_sessions():
    other = REMOTE.replace("a1b2c3d4-5678-90ab-cdef-111111111111", "ffffffff-5678-90ab-cdef-111111111111")
    with pytest.raises(ValueError, match="configured project"):
        host().attach({"session_id": SID, "remote_session_arn": other})
    with pytest.raises(RuntimeError, match="COMPLETED"):
        host(FakeDF(statuses=("COMPLETED",))).attach({"session_id": SID, "remote_session_arn": REMOTE})
    run = Runner()
    dev = host(FakeDF(statuses=("RUNNING",)), run).attach({"session_id": SID, "remote_session_arn": REMOTE})
    assert dev.serial == "emulator-5554" and ["/bin/dfc", "device", "add", "--session-arn", REMOTE] in run.calls


def test_adb_device_uses_fixed_argument_lists(tmp_path):
    run = Runner()
    dev = ADBDevice("emulator-5554", adb="/bin/adb", builds_dir=str(tmp_path), runner=run)
    dev.tap(10, 20)
    dev.text("hello world; rm -rf /")
    dev.launch("com.example.app")
    assert run.calls[0] == ["/bin/adb", "-s", "emulator-5554", "shell", "input", "tap", "10", "20"]
    assert run.calls[1][-1] == "'hello%sworld;%srm%s-rf%s/'"   # quoted for the device shell
    with pytest.raises(ValueError):
        dev.key("3; reboot")
    with pytest.raises(ValueError):
        dev.launch("com.example; reboot")
    with pytest.raises(ValueError):
        dev.instrument("com.example.test", "androidx.test.runner.AndroidJUnitRunner", {"class": "x; reboot"})
    with pytest.raises(RuntimeError, match="workload Pod"):
        dev.build("https://example.com/src.tgz")


def test_install_path_stays_in_builds_dir(tmp_path):
    builds = tmp_path / "builds"
    builds.mkdir()
    (builds / "b1").mkdir()
    apk = builds / "b1" / "app-debug.apk"
    apk.write_bytes(b"PK")
    outside = tmp_path / "evil.apk"
    outside.write_bytes(b"PK")
    (builds / "b1" / "link.apk").symlink_to(outside)
    run = Runner()
    dev = ADBDevice("s", adb="/bin/adb", builds_dir=str(builds), runner=run)
    assert dev.install_path(str(apk))["ok"]
    for bad in (str(outside), str(builds / "b1" / "link.apk"), str(builds / "b1" / ".." / ".." / "evil.apk")):
        with pytest.raises(ValueError):
            dev.install_path(bad)


@pytest.mark.parametrize("url", ["http://example.com/a.apk", "https://127.0.0.1/a.apk", "https://169.254.169.254/latest", "file:///etc/passwd"])
def test_apk_download_refuses_non_public_https(url, tmp_path):
    with pytest.raises(ValueError):
        download_apk(url, str(tmp_path / "a.apk"))


def test_parsers():
    out = ("INSTRUMENTATION_STATUS: test=a\nINSTRUMENTATION_STATUS_CODE: 0\nINSTRUMENTATION_STATUS: test=b\n"
           "INSTRUMENTATION_STATUS_CODE: -2\nINSTRUMENTATION_RESULT: stream=\nFAILURES!!!\nINSTRUMENTATION_CODE: -1\n")
    assert parse_instrument(out)["passed"] == 1 and parse_instrument(out)["failed"] == 1
    xml = ('<node index="0" text="Login" resource-id="btn" class="android.widget.Button" package="p" content-desc="" '
           'checkable="false" checked="false" clickable="true" enabled="true" bounds="[0,0][100,50]" />')
    assert parse_ui(xml) == [{"text": "Login", "id": "btn", "class": "Button", "desc": "", "clickable": True, "center": [50, 25]}]


def test_backend_selection(monkeypatch):
    monkeypatch.setattr("boto3.client", lambda *a, **k: FakeDF())
    st = Settings(android_backend="devicefarm", devicefarm_project_arn=PROJECT)
    assert isinstance(emulator_host(st), DeviceFarmHost)
    with pytest.raises(ValueError, match="project ARN"):
        emulator_host(Settings(android_backend="devicefarm", devicefarm_project_arn=None))


class FakeWorkload:
    def __init__(self):
        self.cmds = []

    def exec(self, cmd, timeout=600, cwd="."):
        self.cmds.append((cmd, cwd))
        if cmd.startswith("find"):
            return {"exit_code": 0, "output": "./app/build/outputs/apk/debug/app-debug.apk\n"
                                               "./app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk\n"}
        return {"exit_code": 0, "output": "BUILD SUCCESSFUL"}

    def read_file(self, path, max_bytes=200_000):
        return b"PK-" + path.encode()


def test_android_build_runs_on_the_workload_and_installs_locally(manager, tmp_path):
    sess = manager.create()
    run = Runner()
    dev = ADBDevice("s", adb="/bin/adb", builds_dir=str(tmp_path / "builds"), runner=run)
    sess.begin_run("t")
    sess.attach_android(dev)
    with pytest.raises(RuntimeError, match="start a workload"):
        sess.android_build()
    sess.workload = FakeWorkload()
    sess.sync_workspace_to_workload = lambda *a, **k: {"ok": True}
    res = sess.android_build(tasks="assembleDebug assembleDebugAndroidTest")
    assert res["ok"] and res["built_on"] == "workload" and len(res["apks"]) == 2
    assert sess.workload.cmds[0] == ("chmod +x ./gradlew && ./gradlew --no-daemon -q assembleDebug assembleDebugAndroidTest", "android-src")
    assert all(p.startswith(dev.builds_dir) for p in res["apks"])
    installed = sess.android_install_built()
    assert all(r["ok"] for r in installed)
    with pytest.raises(ValueError):
        sess.android_build(tasks="--init-script=/evil")
    sess.end_run("succeeded")
