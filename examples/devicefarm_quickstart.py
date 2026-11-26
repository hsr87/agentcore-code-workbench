"""Device Farm backend end to end (option C in docs/android-device-options.md).

Code Interpreter holds the sample app -> an EKS workload Pod with the Android SDK builds it -> a Device Farm device,
attached to this process through Device Connect, installs the APKs and runs the Espresso tests -> screenshot, UI tree,
tap -> the remote access session is handed to a fresh host as the session registry would after a microVM swap -> close.

    python examples/devicefarm_quickstart.py --env-file .env.eks --create-project \\
        --connect ~/bin/devicefarm-connect --adb ~/platform-tools/adb [--device "Google Pixel 10:16"]

Needs the EKS deployment from GUIDE.md (an S3 recordings store and the builder image), devicefarm-connect v1.0.0 and adb
on this machine. --create-project makes a throwaway Device Farm project and deletes it at the end. Charges: Device Farm
device minutes while the session lives, the build Pod, Code Interpreter.
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "com.example.cwesample"


def load_env(path: Path) -> None:
    for line in path.read_text().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if sep:
            parsed = shlex.split(value, comments=True)
            os.environ[key.strip()] = parsed[0] if parsed else ""


def sample_files() -> dict[str, bytes]:
    root = ROOT / "examples/android-sample"
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()
            and not any(part in (".gradle", "build", ".DS_Store", "local.properties") for part in p.relative_to(root).parts)}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--env-file", type=Path, default=ROOT / ".env.eks")
    ap.add_argument("--project-arn", default=os.environ.get("CWE_DEVICEFARM_PROJECT_ARN"))
    ap.add_argument("--create-project", action="store_true", help="create a throwaway Device Farm project and delete it at the end")
    ap.add_argument("--device", default="Google Pixel 10 Emulator:16")
    ap.add_argument("--connect", default=os.environ.get("CWE_DEVICEFARM_CONNECT", "devicefarm-connect"))
    ap.add_argument("--adb", default=os.environ.get("CWE_DEVICEFARM_ADB", "adb"))
    ap.add_argument("--output", type=Path)
    a = ap.parse_args()
    load_env(a.env_file)

    import boto3

    df = boto3.client("devicefarm", region_name="us-west-2")
    project = a.project_arn
    if a.create_project:
        project = df.create_project(name=f"cwe-backend-e2e-{int(time.time())}", defaultJobTimeoutMinutes=30)["project"]["arn"]
    if not project:
        raise SystemExit("--project-arn, CWE_DEVICEFARM_PROJECT_ARN or --create-project is required")
    os.environ.update(CWE_ANDROID_BACKEND="devicefarm", CWE_DEVICEFARM_PROJECT_ARN=project, CWE_DEVICEFARM_DEVICE=a.device,
                      CWE_DEVICEFARM_CONNECT=os.path.expanduser(a.connect), CWE_DEVICEFARM_ADB=os.path.expanduser(a.adb))

    from cwe.android import AndroidEmulatorProfile
    from cwe.devicefarm import DeviceFarmHost
    from cwe.models import EvalCheck, EvalCriteria
    from cwe.session import SessionManager
    from cwe.workload import WorkloadProfile

    result: dict = {"device": a.device, "stages": {}}

    def stage(name, t0, **info):
        result["stages"][name] = {"seconds": round(time.monotonic() - t0, 1), **info}
        print(f"[{name}] {result['stages'][name]}", flush=True)

    mgr = SessionManager()
    t = time.monotonic()
    sess = mgr.create(tags={"example": "devicefarm"})
    sess.begin_run("seed Android sample")
    sess.write_files(sample_files())
    sess.end_run()
    stage("sandbox", t)
    remote_arn = None
    try:
        t = time.monotonic()
        sess.start_workload(WorkloadProfile(name="android-build", image=os.environ["CWE_EKS_BUILDER_IMAGE"], inject_agent=True,
                                            read_only_root=False, cpu="4", memory="12Gi",
                                            env={"GRADLE_USER_HOME": "/opt/cwe/cache/gradle", "GRADLE_OPTS": "-Dorg.gradle.daemon=false"}))
        stage("workload_pod", t)

        t = time.monotonic()
        sess.start_android(AndroidEmulatorProfile(boot_timeout=600))
        host = sess._device_host
        remote_arn = host.remote_arn
        stage("devicefarm_session", t, serial_kind="emulator" if "emulator" in sess.device.serial else "device",
              android=sess.device.shell("getprop ro.build.version.release")["stdout"].strip(),
              model=sess.device.shell("getprop ro.product.model")["stdout"].strip())

        sess.begin_run("build install test", metadata={"task": "build the sample on the workload Pod and test it on Device Farm"})
        t = time.monotonic()
        build = sess.android_build(timeout=1800)
        stage("build_on_workload", t, ok=build["ok"], apks=[Path(p).name for p in build["apks"]], built_on=build.get("built_on"))
        assert build["ok"], build["log_tail"][-2000:]

        t = time.monotonic()
        installs = sess.android_install_built()
        stage("install", t, ok=all(i["ok"] for i in installs), count=len(installs))
        assert all(i["ok"] for i in installs)

        t = time.monotonic()
        rep = sess.run_instrumented_tests(f"{PACKAGE}.test", "androidx.test.runner.AndroidJUnitRunner")
        stage("espresso", t, passed=rep["passed"], failed=rep["failed"])
        assert rep["passed"] >= 1 and rep["failed"] == 0, rep["raw"]

        t = time.monotonic()
        sess.device_action("launch", {"package": PACKAGE}, sess.device.launch(PACKAGE))
        time.sleep(2)
        nodes = sess.device.ui()
        sess.device_action("ui", {}, {"ok": True, "nodes": len(nodes)})
        button = next(n for n in nodes if n["clickable"] and n["text"].upper() == "INCREMENT")
        sess.device_action("tap", {"center": button["center"]}, sess.device.tap(*button["center"]))
        time.sleep(1)
        after = [n["text"] for n in sess.device.ui() if n["text"]]
        png = sess.screenshot()
        stage("drive", t, before=[n["text"] for n in nodes if n["text"]], after=after, screenshot_bytes=len(png))
        assert "Count: 1" in after, after
        if a.output:
            (a.output.parent / "backend-screenshot.png").write_bytes(png)
        sess.end_run("succeeded")

        # What the next Runtime microVM does after a swap: forget the session here, attach it from the registry record there.
        t = time.monotonic()
        record = host.describe()
        host.detach()
        fresh = DeviceFarmHost.from_env()
        device = fresh.attach(record)
        sess._device_host, sess.device = fresh, device
        stage("reattach", t, booted=device.health()["booted"], screenshot_bytes=len(device.screenshot()))

        report = sess.evaluate(EvalCriteria(checks=[EvalCheck(type="device_action_count", value=4), EvalCheck(type="no_errors")],
                                            rubric="Did the session build the app, install it, pass its instrumented tests and drive the UI?",
                                            pass_threshold=0.8), task="build, install and test on Device Farm",
                               run_id=sess.info.runs[-1].run_id)
        result["eval"] = {"summary": report.summary, "items": [{"name": i.name, "source": i.source, "score": i.score, "passed": i.passed} for i in report.items]}
        print("EVAL:", report.summary)
    finally:
        t = time.monotonic()
        mgr.close(sess.info.session_id)
        status = df.get_remote_access_session(arn=remote_arn)["remoteAccessSession"]["status"] if remote_arn else None
        stage("close", t, devicefarm_session=status)
        if a.create_project:
            for _ in range(20):
                try:
                    df.delete_project(arn=project)
                    break
                except df.exceptions.ArgumentException:   # sessions still stopping
                    time.sleep(15)
        if a.output:
            a.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
