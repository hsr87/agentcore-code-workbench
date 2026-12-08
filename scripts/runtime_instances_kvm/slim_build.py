#!/usr/bin/env python3
"""Build the full and the slim emulator probe images on AWS CodeBuild and compare their compressed sizes.

Every new Runtime Instances session pulls the agent image again, and 1365 MB of the API 30 emu-docker image's
1727 MB is the Android system image. Dockerfile.emulator-slim drops that layer; the system image goes to S3 as a zstd
tarball for the agent to fetch and unpack at boot, so it can also change without rebuilding the container image.

    python scripts/runtime_instances_kvm/slim_build.py setup --region us-east-1
    python scripts/runtime_instances_kvm/slim_build.py run       # one CodeBuild build: both images + the S3 tarball
    python scripts/runtime_instances_kvm/slim_build.py report    # compressed sizes from ECR, tarball size from S3
    python scripts/runtime_instances_kvm/slim_build.py cleanup

Creates, and `cleanup` deletes: one private S3 bucket, one ECR repository, one IAM role for CodeBuild and one
CodeBuild project with its log group. State lives in .cwe_data/emu-slim/state.json (CWE_SLIM_DIR overrides it).
"""
from __future__ import annotations

import argparse
import io
import json
import os
import pathlib
import sys
import time
import uuid
import zipfile

import boto3

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = pathlib.Path(__file__).resolve().parent
DIR = pathlib.Path(os.environ.get("CWE_SLIM_DIR") or ROOT / ".cwe_data" / "emu-slim")
STATE = DIR / "state.json"
CONTEXT_FILES = ("agent.py", "Dockerfile.emulator", "Dockerfile.emulator-slim", "buildspec.slim.yml", "requirements-slim.txt")
SYSIMG_NAME = "30-google-x64"  # matches SYSIMG_NAME in buildspec.slim.yml
TAGS = {"purpose": "runtime-instances-emu-slim"}


def load():
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save(st):
    DIR.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(st, indent=1))


def say(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def session(st):
    return boto3.Session(region_name=st["region"])


def setup(a):
    st = load()
    if any(st.get(k) for k in ("bucket", "repo_name", "role", "project")):  # also after a partial setup
        sys.exit(f"state exists ({STATE}); run cleanup first, which removes whatever setup created")
    s = boto3.Session(region_name=a.region)
    acct = s.client("sts").get_caller_identity()["Account"]
    sfx = uuid.uuid4().hex[:6]
    st.update(region=a.region, account=acct, name=a.name, suffix=sfx)
    save(st)
    s3, ecr, iam, cb = s.client("s3"), s.client("ecr"), s.client("iam"), s.client("codebuild")

    bucket = f"{a.name}-{acct}-{a.region}-{sfx}"
    kw = {} if a.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": a.region}}
    s3.create_bucket(Bucket=bucket, ObjectOwnership="BucketOwnerEnforced", **kw)
    st["bucket"] = bucket; save(st)
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}, "BucketKeyEnabled": True}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "TLSOnly", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in TAGS.items()]})

    repo = ecr.create_repository(repositoryName=f"{a.name}-{sfx}", imageScanningConfiguration={"scanOnPush": True},
                                 tags=[{"Key": k, "Value": v} for k, v in TAGS.items()])["repository"]
    st.update(repo=repo["repositoryUri"], repo_name=repo["repositoryName"]); save(st)

    project, log_group = f"{a.name}-{sfx}", f"/aws/codebuild/{a.name}-{sfx}"
    role = f"{a.name}-codebuild-{sfx}"
    iam.create_role(RoleName=role, Tags=[{"Key": k, "Value": v} for k, v in TAGS.items()],
                    AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"}, "Action": "sts:AssumeRole",
                        "Condition": {"StringEquals": {"aws:SourceAccount": acct}}}]}))
    st["role"] = role; save(st)
    iam.put_role_policy(RoleName=role, PolicyName="build", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": [f"arn:aws:logs:{a.region}:{acct}:log-group:{log_group}", f"arn:aws:logs:{a.region}:{acct}:log-group:{log_group}:*"]},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"], "Resource": f"arn:aws:s3:::{bucket}/src/*"},
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/sysimg/*"},
        {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
        {"Effect": "Allow", "Action": ["ecr:BatchCheckLayerAvailability", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart",
                                       "ecr:CompleteLayerUpload", "ecr:PutImage", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
         "Resource": repo["repositoryArn"]}]}))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    args = dict(name=project, serviceRole=role_arn, timeoutInMinutes=90,
                source={"type": "S3", "location": f"{bucket}/src/context.zip", "buildspec": "buildspec.slim.yml"},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "image": "aws/codebuild/amazonlinux-x86_64-standard:5.0",
                             "computeType": a.compute_type, "privilegedMode": True,  # privileged: docker build needs the daemon
                             "environmentVariables": [{"name": "REPO", "value": repo["repositoryUri"]},
                                                      {"name": "BUCKET", "value": bucket}]},
                logsConfig={"cloudWatchLogs": {"status": "ENABLED", "groupName": log_group}},
                tags=[{"key": k, "value": v} for k, v in TAGS.items()])
    for i in range(12):  # a new role takes a few seconds before CodeBuild can assume it
        try:
            cb.create_project(**args)
            break
        except cb.exceptions.InvalidInputException as e:
            if i == 11 or "role" not in str(e).lower():
                raise
            time.sleep(10)
    st.update(project=project, log_group=log_group); save(st)
    say("ready:", project, repo["repositoryUri"], f"s3://{bucket}")


def run(a):
    st = load()
    s = session(st)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in CONTEXT_FILES:
            z.write(HERE / f, f)
    s.client("s3").put_object(Bucket=st["bucket"], Key="src/context.zip", Body=buf.getvalue())
    tag = time.strftime("%Y%m%d%H%M%S")
    cb = s.client("codebuild")
    b = cb.start_build(projectName=st["project"], environmentVariablesOverride=[{"name": "TAG", "value": tag, "type": "PLAINTEXT"}])["build"]
    st.setdefault("builds", []).append({"id": b["id"], "tag": tag}); save(st)
    say("build", b["id"], "tag", tag)
    phase = None
    while True:
        b = cb.batch_get_builds(ids=[b["id"]])["builds"][0]
        if b.get("currentPhase") != phase:
            phase = b.get("currentPhase")
            say("phase", phase)
        if b["buildStatus"] != "IN_PROGRESS":
            break
        time.sleep(15)
    for p in b.get("phases", []):
        if p.get("durationInSeconds") is not None:
            say(f"  {p['phaseType']:<14} {p.get('phaseStatus', ''):<10} {p['durationInSeconds']:>5} s")
    tail = logs_tail(s, st, b)
    print("\n".join(tail))
    say("status", b["buildStatus"])
    if b["buildStatus"] != "SUCCEEDED":
        sys.exit(1)
    report(a, tag)


def logs_tail(s, st, b, n=60):
    lg = b.get("logs", {})
    if not lg.get("streamName"):
        return []
    ev = s.client("logs").get_log_events(logGroupName=st["log_group"], logStreamName=lg["streamName"], startFromHead=False, limit=n)
    return [e["message"].rstrip() for e in ev["events"]]


def report(a, tag=None):
    st = load()
    s = session(st)
    tag = tag or st["builds"][-1]["tag"]
    ecr = s.client("ecr")
    out = {"region": st["region"], "tag": tag, "images": {}}
    for kind in ("baseline", "slim"):
        d = ecr.describe_images(repositoryName=st["repo_name"], imageIds=[{"imageTag": f"{kind}-{tag}"}])["imageDetails"][0]
        layers = ecr.batch_get_image(repositoryName=st["repo_name"], imageIds=[{"imageTag": f"{kind}-{tag}"}],
                                     acceptedMediaTypes=["application/vnd.docker.distribution.manifest.v2+json",
                                                         "application/vnd.oci.image.manifest.v1+json"])["images"][0]
        n_layers = len(json.loads(layers["imageManifest"]).get("layers", []))
        mb = round(d["imageSizeInBytes"] / 2**20, 1)
        out["images"][kind] = {"uri": f"{st['repo']}:{kind}-{tag}", "digest": d["imageDigest"], "compressed_mb": mb,
                               "layers": n_layers}
    key = f"sysimg/{SYSIMG_NAME}/{tag}/sysimg.tar.zst"
    s3 = s.client("s3")
    try:
        h = s3.head_object(Bucket=st["bucket"], Key=key)
        sha = s3.get_object(Bucket=st["bucket"], Key=key.replace(".tar.zst", ".sha256"))["Body"].read().decode().strip()
        out["system_image"] = {"s3": f"s3://{st['bucket']}/{key}", "sha256": sha, "zstd_mb": round(h["ContentLength"] / 2**20, 1)}
    except Exception as e:  # noqa: BLE001
        out["system_image"] = {"error": f"{type(e).__name__}: {e}"}
    print(json.dumps(out, indent=1))
    (DIR / f"report-{tag}.json").write_text(json.dumps(out, indent=1))


def cleanup(a):
    st = load()
    if not st:
        return say("no state")
    s = session(st)
    if st.get("project"):
        cb = s.client("codebuild")
        try:
            cb.delete_project(name=st["project"])
        except cb.exceptions.ResourceNotFoundException:
            pass
    if st.get("repo_name"):
        ecr = s.client("ecr")
        try:
            ecr.delete_repository(repositoryName=st["repo_name"], force=True)
        except ecr.exceptions.RepositoryNotFoundException:
            pass
    if st.get("bucket"):
        b = s.resource("s3").Bucket(st["bucket"])
        try:
            b.objects.all().delete()
            b.delete()
        except s.client("s3").exceptions.NoSuchBucket:
            pass
    if st.get("role"):
        iam = s.client("iam")
        try:
            for p in iam.list_role_policies(RoleName=st["role"])["PolicyNames"]:
                iam.delete_role_policy(RoleName=st["role"], PolicyName=p)
            iam.delete_role(RoleName=st["role"])
        except iam.exceptions.NoSuchEntityException:
            pass
    if st.get("log_group"):
        logs = s.client("logs")
        try:
            logs.delete_log_group(logGroupName=st["log_group"])
        except logs.exceptions.ResourceNotFoundException:
            pass
    STATE.rename(STATE.with_suffix(f".deleted-{time.strftime('%Y%m%dT%H%M%S')}.json"))
    say("cleanup done")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("setup")
    s.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    s.add_argument("--name", default="cwe-emu-slim")
    s.add_argument("--compute-type", default="BUILD_GENERAL1_LARGE")
    sub.add_parser("run")
    sub.add_parser("report")
    sub.add_parser("cleanup")
    a = p.parse_args()
    {"setup": setup, "run": run, "report": report, "cleanup": cleanup}[a.cmd](a)


if __name__ == "__main__":
    main()
