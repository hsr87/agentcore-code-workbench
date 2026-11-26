#!/usr/bin/env python3
"""Throwaway lab: the sample app's Android loop on AWS Device Farm, three ways.

1. local   - Device Connect on this machine: local adb drives a Device Farm device (real or emulator).
2. remote  - Device Connect inside an AgentCore Runtime (microVM, no KVM): the agent's own adb drives the device;
             this machine only calls InvokeAgentRuntime.
3. batch   - ScheduleRun with the INSTRUMENTATION test type: upload the APKs, Device Farm runs the Espresso tests.

Everything it creates is recorded in .cwe_data/devicefarm-lab/state.json and removed by `cleanup`. Measurements go
to .cwe_data/devicefarm-lab/results/.

    python scripts/devicefarm_lab/lab.py apks                       # build the sample APKs with the builder image
    python scripts/devicefarm_lab/lab.py setup                      # project, ECR, role, Runtime image and Runtime
    python scripts/devicefarm_lab/lab.py image                      # after `apks` again: rebuild and update the Runtime
    python scripts/devicefarm_lab/lab.py session start --device "Google Pixel 10 Emulator" --os 16
    python scripts/devicefarm_lab/lab.py local  --label emu16
    python scripts/devicefarm_lab/lab.py remote --label emu16
    python scripts/devicefarm_lab/lab.py session stop
    python scripts/devicefarm_lab/lab.py batch --device "Google Pixel 10 Emulator:16" --device "Google Pixel 10:16"
    python scripts/devicefarm_lab/lab.py cleanup

Device Farm is in us-west-2 only. Device Connect needs a public, metered device on Android 9 or later. Charges:
device minutes while a session or run is live (sessions are stopped by `session stop` and by `cleanup`), the
AgentCore Runtime, ECR storage. Local tools: finch (or docker with CWE_CONTAINER_CLI=docker), devicefarm-connect
and adb 1.0.41 (CWE_DF_CONNECT / CWE_ADB point at them when they are not on PATH).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
import urllib.request
import uuid

import boto3
from botocore.config import Config

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import adbkit  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = pathlib.Path(__file__).resolve().parent
LAB = pathlib.Path(os.environ.get("CWE_DFLAB_DIR") or ROOT / ".cwe_data" / "devicefarm-lab")
STATE, RESULTS, APKS = LAB / "state.json", LAB / "results", LAB / "apks"
REGION = "us-west-2"
CLI = os.environ.get("CWE_CONTAINER_CLI", "finch")
CONNECT = os.environ.get("CWE_DF_CONNECT") or shutil.which("devicefarm-connect") or "devicefarm-connect"
ADB = os.environ.get("CWE_ADB") or shutil.which("adb") or "adb"
DC_VERSION = "v1.0.0"
DC_URL = f"https://github.com/aws/device-connect-devicefarm/releases/download/{DC_VERSION}"
BUILDER_DOCKERFILE = ROOT / "device_agent" / "Dockerfile.builder"


def load():
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save(st):
    LAB.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(st, indent=1))


def say(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def record(name, data):
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / f"{time.strftime('%Y%m%d-%H%M%S')}-{name}.json"
    path.write_text(json.dumps(data, indent=1, default=str))
    say("wrote", path.relative_to(ROOT))
    return path


def df():
    return boto3.client("devicefarm", region_name=REGION)


# ---------------------------------------------------------------- APKs


def apks(a):
    """Build app-debug.apk and app-debug-androidTest.apk with the repository's Gradle builder image."""
    image = "cwe-dflab-builder:local"
    if subprocess.run([CLI, "image", "inspect", image], capture_output=True).returncode != 0:
        say("building", image)
        subprocess.run([CLI, "build", "--platform", "linux/amd64", "-f", str(BUILDER_DOCKERFILE), "-t", image,
                        str(BUILDER_DOCKERFILE.parent)], check=True)
    src = LAB / "src"
    shutil.rmtree(src, ignore_errors=True)
    shutil.copytree(ROOT / "examples" / "android-sample", src, ignore=shutil.ignore_patterns("build", ".gradle", "local.properties"))
    t = time.monotonic()
    subprocess.run([CLI, "run", "--rm", "--platform", "linux/amd64", "--user", "0:0", "-e", "GRADLE_USER_HOME=/src/.gradle-home",
                    "-v", f"{src}:/src", "-w", "/src", image, "./gradlew", "--no-daemon", "-q",
                    "assembleDebug", "assembleDebugAndroidTest"], check=True)
    APKS.mkdir(parents=True, exist_ok=True)
    for rel in ("app/build/outputs/apk/debug/app-debug.apk", "app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk"):
        shutil.copy(src / rel, APKS)
    say(f"APKs in {APKS.relative_to(ROOT)} ({time.monotonic() - t:.0f} s)")


# ---------------------------------------------------------------- setup


def fetch_connect(arch):
    """Download the Device Connect release binary for linux/<arch> and check it against SHA256SUMS."""
    name = f"devicefarm-connect_linux_{arch}"
    sums = urllib.request.urlopen(f"{DC_URL}/SHA256SUMS", timeout=60).read().decode()
    want = next(line.split()[0] for line in sums.splitlines() if line.endswith(name))
    data = urllib.request.urlopen(f"{DC_URL}/{name}", timeout=300).read()
    if hashlib.sha256(data).hexdigest() != want:
        sys.exit(f"{name} checksum mismatch")
    return data


def setup(a):
    st = load()
    if st.get("project_arn"):
        sys.exit(f"state exists ({STATE}); run cleanup first")
    if not (APKS / "app-debug.apk").exists():
        sys.exit("run `lab.py apks` first")
    s = boto3.Session(region_name=REGION)
    acct = s.client("sts").get_caller_identity()["Account"]
    iam, ecr, ctl = s.client("iam"), s.client("ecr"), s.client("bedrock-agentcore-control")
    st.update(name=a.name, account=acct)
    st["project_arn"] = df().create_project(name=a.name, defaultJobTimeoutMinutes=30)["project"]["arn"]
    save(st)
    project_id = st["project_arn"].split(":")[-1]

    st["repo"] = ecr.create_repository(repositoryName=a.name, imageScanningConfiguration={"scanOnPush": True})["repository"]["repositoryUri"]
    save(st)
    role = f"{a.name}-exec-{uuid.uuid4().hex[:6]}"
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
             "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": acct}}}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust))
    st["role"] = role
    save(st)
    iam.put_role_policy(RoleName=role, PolicyName="lab", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"], "Resource": f"arn:aws:ecr:{REGION}:{acct}:repository/{a.name}"},
        {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
         "Resource": f"arn:aws:logs:{REGION}:{acct}:log-group:/aws/bedrock-agentcore/*"},
        # Device Connect needs only GetRemoteAccessSession. IAM evaluates it against the project ARN (measured:
        # a session-ARN-only grant is denied "on resource ...:project:<id>"), so grant both.
        {"Effect": "Allow", "Action": "devicefarm:GetRemoteAccessSession",
         "Resource": [st["project_arn"], f"arn:aws:devicefarm:{REGION}:{acct}:session:{project_id}/*"]}]}))
    st["role_arn"] = f"arn:aws:iam::{acct}:role/{role}"
    save(st)

    st["image"] = build_image(st)
    save(st)
    time.sleep(10)  # IAM propagation
    r = ctl.create_agent_runtime(agentRuntimeName=a.name.replace("-", "_"), roleArn=st["role_arn"], **runtime_args(st))
    st["runtime_id"], st["runtime_arn"] = r["agentRuntimeId"], r["agentRuntimeArn"]
    save(st)
    wait_runtime(ctl, st)


def runtime_args(st):
    return dict(agentRuntimeArtifact={"containerConfiguration": {"containerUri": st["image"]}},
                networkConfiguration={"networkMode": "PUBLIC"},
                lifecycleConfiguration={"idleRuntimeSessionTimeout": 900, "maxLifetime": 3600})


def wait_runtime(ctl, st):
    while (status := ctl.get_agent_runtime(agentRuntimeId=st["runtime_id"])["status"]) not in ("READY", "CREATE_FAILED", "UPDATE_FAILED"):
        time.sleep(5)
    say("runtime", status)


def build_image(st):
    """Runtime image: Device Connect (linux/arm64), adb, the current APKs and the probe agent."""
    ctx = LAB / "ctx-runtime"
    shutil.rmtree(ctx, ignore_errors=True)
    (ctx / "apks").mkdir(parents=True)
    (ctx / "devicefarm-connect").write_bytes(fetch_connect("arm64"))
    (ctx / "devicefarm-connect").chmod(0o755)
    for f in ("app-debug.apk", "app-debug-androidTest.apk"):
        shutil.copy(APKS / f, ctx / "apks")
    for f in ("adbkit.py", "agent.py"):
        shutil.copy(HERE / f, ctx)
    uri = f"{st['repo']}:runtime-{time.strftime('%Y%m%d%H%M%S')}"
    ecr = boto3.client("ecr", region_name=REGION)
    tok = base64.b64decode(ecr.get_authorization_token()["authorizationData"][0]["authorizationToken"]).decode().split(":", 1)[1]
    subprocess.run([CLI, "login", "-u", "AWS", "--password-stdin", st["repo"].split("/")[0]], input=tok.encode(), check=True, capture_output=True)
    subprocess.run([CLI, "build", "--platform", "linux/arm64", "-f", str(HERE / "Dockerfile.runtime"), "-t", uri, str(ctx)], check=True)
    subprocess.run([CLI, "push", "--platform", "linux/arm64", uri], check=True)
    st.setdefault("built_images", []).append(uri)
    return uri


def image(_a):
    """Rebuild the Runtime image (after `apks` or an agent change) and point the Runtime at it."""
    st = load()
    st["image"] = build_image(st)
    save(st)
    ctl = boto3.client("bedrock-agentcore-control", region_name=REGION)
    ctl.update_agent_runtime(agentRuntimeId=st["runtime_id"], roleArn=st["role_arn"], **runtime_args(st))
    wait_runtime(ctl, st)


# ---------------------------------------------------------------- devices and sessions


def find_device(spec):
    """'Google Pixel 10 Emulator:16' or a device ARN -> device dict."""
    if spec.startswith("arn:"):
        return df().get_device(arn=spec)["device"]
    name, _, os_ver = spec.partition(":")
    pages = df().get_paginator("list_devices").paginate(filters=[{"attribute": "PLATFORM", "operator": "EQUALS", "values": ["ANDROID"]}])
    devs = [d for page in pages for d in page["devices"]]
    hits = [d for d in devs if d["name"] == name and (not os_ver or d["os"] == os_ver) and d.get("remoteAccessEnabled")]
    if not hits:
        sys.exit(f"no remote-access Android device named {spec!r}")
    return hits[0]


def session_start(a):
    st = load()
    dev = find_device(f"{a.device}:{a.os}" if a.os else a.device)
    t = time.monotonic()
    sess = df().create_remote_access_session(projectArn=st["project_arn"], deviceArn=dev["arn"], name=f"cwe-lab-{uuid.uuid4().hex[:8]}",
                                             configuration={"billingMethod": "METERED"}, interactionMode="INTERACTIVE")["remoteAccessSession"]
    st["session_arn"] = sess["arn"]
    st.setdefault("sessions", []).append(sess["arn"])
    st["session_device"] = {"name": dev["name"], "os": dev["os"], "arn": dev["arn"]}
    save(st)
    while True:
        g = df().get_remote_access_session(arn=sess["arn"])["remoteAccessSession"]
        if g["status"] == "RUNNING" or g["status"] == "COMPLETED":
            break
        time.sleep(3)
    st["session_ready_sec"] = round(time.monotonic() - t, 1)
    save(st)
    say(f"session {g['status']} after {st['session_ready_sec']} s on {dev['name']} (Android {dev['os']})")


def session_stop(_a):
    st = load()
    for arn in st.get("sessions", []):
        try:
            if df().get_remote_access_session(arn=arn)["remoteAccessSession"]["status"] not in ("COMPLETED", "STOPPING"):
                df().stop_remote_access_session(arn=arn)
                say("stopped", arn.split("/")[-2])
        except df().exceptions.NotFoundException:
            pass
    st.pop("session_arn", None)
    save(st)


# ---------------------------------------------------------------- local: Device Connect on this machine


def local(a):
    st = load()
    arn = st["session_arn"]
    res = {"mode": "local", "label": a.label, "device": st["session_device"], "session_ready_sec": st.get("session_ready_sec")}
    t = time.monotonic()
    res["device_add"] = adbkit.run([CONNECT, "device", "add", "--session-arn", arn], 180)
    res["attach_sec"] = round(time.monotonic() - t, 2)
    s = adbkit.serial(ADB)
    if not s:
        res["doctor"] = adbkit.run([CONNECT, "doctor", "--session-arn", arn], 120)
        record(f"local-{a.label}", res)
        sys.exit("no device after device add; see doctor output in the result file")
    res["props"] = adbkit.props(ADB, s)
    res["install_test"] = adbkit.install_test(ADB, s, str(APKS / "app-debug.apk"), str(APKS / "app-debug-androidTest.apk"))
    say("install + Espresso", res["install_test"]["ok"])
    res["bench"] = adbkit.bench(ADB, s, a.n)
    rc, png, sec = adbkit.screenshot(ADB, s)
    (RESULTS / f"{a.label}-local.png").parent.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"{a.label}-local.png").write_bytes(png)
    res["screenshot"] = {"rc": rc, "bytes": len(png), "sec": sec}
    res["device_remove"] = adbkit.run([CONNECT, "device", "remove"], 60)
    adbkit.run([CONNECT, "bridge", "stop"], 60)
    record(f"local-{a.label}", res)
    print(json.dumps({k: res[k] for k in ("attach_sec", "bench")}, indent=1))


# ---------------------------------------------------------------- remote: Device Connect inside AgentCore Runtime


def invoke(st, session, action, **extra):
    c = boto3.client("bedrock-agentcore", region_name=REGION, config=Config(read_timeout=900, connect_timeout=30, retries={"max_attempts": 1}))
    t = time.monotonic()
    r = c.invoke_agent_runtime(agentRuntimeArn=st["runtime_arn"], runtimeSessionId=session, qualifier="DEFAULT",
                               payload=json.dumps({"action": action, **extra}).encode())
    body = json.loads(r["response"].read(), strict=False)
    body["client_sec"] = round(time.monotonic() - t, 2)
    return body


def remote(a):
    st = load()
    rs = f"cwe-dflab-{a.label}-{uuid.uuid4().hex}"[:60]
    st.setdefault("runtime_sessions", []).append(rs)
    save(st)
    res = {"mode": "remote", "label": a.label, "device": st["session_device"], "runtime_session": rs}
    res["diag"] = invoke(st, rs, "diag")
    say("diag", res["diag"]["client_sec"], "s (first invoke, cold start)")
    res["attach"] = invoke(st, rs, "attach", session_arn=st["session_arn"])
    say("attach", res["attach"]["client_sec"], "s", (res["attach"]["result"] or {}).get("serial"))
    if not (res["attach"].get("result") or {}).get("serial"):
        res["doctor"] = invoke(st, rs, "doctor", session_arn=st["session_arn"])
        record(f"remote-{a.label}", res)
        sys.exit("attach failed inside the Runtime; see doctor output in the result file")
    res["install_test"] = invoke(st, rs, "install_test")
    say("install + Espresso", res["install_test"]["result"].get("ok"), res["install_test"]["client_sec"], "s")
    res["bench"] = invoke(st, rs, "bench", n=a.n)
    warm, shots = [], []
    for _ in range(5):
        warm.append(invoke(st, rs, "diag")["client_sec"])
        r = invoke(st, rs, "screenshot")
        shots.append({"client_sec": r["client_sec"], "adb_sec": r["result"]["adb_sec"], "bytes": r["result"]["bytes"]})
        png = base64.b64decode(r["result"].pop("png_b64"))
    (RESULTS / f"{a.label}-remote.png").write_bytes(png)
    res["warm_invoke_sec"], res["screenshot_via_invoke"] = sorted(warm), shots
    res["detach"] = invoke(st, rs, "detach")
    boto3.client("bedrock-agentcore", region_name=REGION).stop_runtime_session(
        agentRuntimeArn=st["runtime_arn"], runtimeSessionId=rs, qualifier="DEFAULT")
    record(f"remote-{a.label}", res)
    print(json.dumps({"attach_sec": res["attach"]["client_sec"], "warm_invoke_sec": res["warm_invoke_sec"],
                      "screenshot_via_invoke": shots, "bench": res["bench"]["result"]}, indent=1))


# ---------------------------------------------------------------- batch: ScheduleRun INSTRUMENTATION


def upload(st, path, kind):
    u = df().create_upload(projectArn=st["project_arn"], name=path.name, type=kind, contentType="application/octet-stream")["upload"]
    req = urllib.request.Request(u["url"], data=path.read_bytes(), method="PUT", headers={"Content-Type": "application/octet-stream"})
    urllib.request.urlopen(req, timeout=300).read()
    while (g := df().get_upload(arn=u["arn"])["upload"])["status"] not in ("SUCCEEDED", "FAILED"):
        time.sleep(2)
    if g["status"] != "SUCCEEDED":
        sys.exit(f"upload {path.name} failed: {g.get('metadata') or g.get('message')}")
    return u["arn"]


def batch(a):
    st = load()
    devs = [find_device(spec) for spec in a.device]
    t0 = time.monotonic()
    app, test = upload(st, APKS / "app-debug.apk", "ANDROID_APP"), upload(st, APKS / "app-debug-androidTest.apk", "INSTRUMENTATION_TEST_PACKAGE")
    up_sec = round(time.monotonic() - t0, 1)
    t1 = time.monotonic()
    run = df().schedule_run(projectArn=st["project_arn"], appArn=app, name=f"cwe-lab-{a.label}",
                            deviceSelectionConfiguration={"filters": [{"attribute": "ARN", "operator": "IN", "values": [d["arn"] for d in devs]}],
                                                          "maxDevices": len(devs)},
                            test={"type": "INSTRUMENTATION", "testPackageArn": test},
                            configuration={"billingMethod": "METERED"},
                            executionConfiguration={"jobTimeoutMinutes": 30, "videoCapture": True})["run"]
    st.setdefault("runs", []).append(run["arn"])
    save(st)
    while (r := df().get_run(arn=run["arn"])["run"])["status"] != "COMPLETED":
        time.sleep(10)
    res = {"mode": "batch", "label": a.label, "upload_sec": up_sec, "run_wall_sec": round(time.monotonic() - t1, 1),
           "result": r["result"], "counters": r["counters"], "device_minutes": r.get("deviceMinutes"), "jobs": []}
    for j in df().list_jobs(arn=run["arn"])["jobs"]:
        arts = df().list_artifacts(arn=j["arn"], type="FILE")["artifacts"] + df().list_artifacts(arn=j["arn"], type="SCREENSHOT")["artifacts"]
        suites = df().list_suites(arn=j["arn"])["suites"]
        res["jobs"].append({"device": j["device"]["name"], "os": j["device"]["os"], "result": j["result"], "counters": j["counters"],
                            "job_sec": round((j["stopped"] - j["started"]).total_seconds(), 1) if j.get("stopped") else None,
                            "device_minutes": j.get("deviceMinutes"),
                            "suites": [{"name": x["name"], "result": x["result"],
                                        "sec": round((x["stopped"] - x["started"]).total_seconds(), 1) if x.get("stopped") else None} for x in suites],
                            "artifacts": sorted({f"{x['type']}.{x['extension']}" for x in arts})})
    record(f"batch-{a.label}", res)
    print(json.dumps(res, indent=1, default=str))


# ---------------------------------------------------------------- cleanup


def cleanup(_a):
    st = load()
    if not st:
        return say("nothing to clean")
    session_stop(None)
    for arn in st.get("runs", []):
        try:
            if df().get_run(arn=arn)["run"]["status"] != "COMPLETED":
                df().stop_run(arn=arn)
        except Exception as e:  # noqa: BLE001
            say("run", arn.split("/")[-1], e)
    s = boto3.Session(region_name=REGION)
    ctl = s.client("bedrock-agentcore-control")
    if st.get("runtime_id"):
        try:
            ctl.delete_agent_runtime(agentRuntimeId=st["runtime_id"])
            say("deleted runtime")
        except ctl.exceptions.ResourceNotFoundException:
            pass
    if st.get("project_arn"):
        for _ in range(30):  # a project cannot be deleted while a session or run is still stopping
            try:
                df().delete_project(arn=st["project_arn"])
                say("deleted Device Farm project")
                break
            except Exception as e:  # noqa: BLE001
                say("project delete retry:", type(e).__name__)
                time.sleep(20)
    if st.get("repo"):
        try:
            s.client("ecr").delete_repository(repositoryName=st["name"], force=True)
            say("deleted ECR repository")
        except s.client("ecr").exceptions.RepositoryNotFoundException:
            pass
    if st.get("role"):
        iam = s.client("iam")
        try:
            iam.delete_role_policy(RoleName=st["role"], PolicyName="lab")
            iam.delete_role(RoleName=st["role"])
            say("deleted role")
        except iam.exceptions.NoSuchEntityException:
            pass
    logs = s.client("logs")
    for g in logs.describe_log_groups(logGroupNamePrefix="/aws/bedrock-agentcore/runtimes/")["logGroups"]:
        if st.get("runtime_id") and st["runtime_id"] in g["logGroupName"]:
            logs.delete_log_group(logGroupName=g["logGroupName"])
    for img in st.get("built_images", []):
        subprocess.run([CLI, "rmi", img], capture_output=True)
    STATE.rename(LAB / f"state.cleaned-{time.strftime('%Y%m%d%H%M%S')}.json")
    say("state archived")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("apks").set_defaults(fn=apks)
    sub.add_parser("image", help="rebuild the Runtime image and update the Runtime").set_defaults(fn=image)
    sp = sub.add_parser("setup")
    sp.add_argument("--name", default="cwe-dflab")
    sp.set_defaults(fn=setup)
    ss = sub.add_parser("session")
    ss_sub = ss.add_subparsers(dest="sub", required=True)
    s1 = ss_sub.add_parser("start")
    s1.add_argument("--device", required=True, help="device name or ARN")
    s1.add_argument("--os", help="Android version, e.g. 16")
    s1.set_defaults(fn=session_start)
    ss_sub.add_parser("stop").set_defaults(fn=session_stop)
    for name, fn in (("local", local), ("remote", remote)):
        x = sub.add_parser(name)
        x.add_argument("--label", required=True)
        x.add_argument("-n", type=int, default=10)
        x.set_defaults(fn=fn)
    b = sub.add_parser("batch")
    b.add_argument("--device", action="append", required=True, help="'Name:OS' or ARN; repeat for several devices")
    b.add_argument("--label", default="batch")
    b.set_defaults(fn=batch)
    sub.add_parser("cleanup").set_defaults(fn=cleanup)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
