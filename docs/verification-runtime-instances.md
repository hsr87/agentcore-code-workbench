# Verification: Android on AgentCore Runtime Instances (nested virtualization)

On 2026-11-19 AWS added nested virtualization to the **Instances** compute type of AgentCore Runtime: a capacity provider created with `cpuOptions.nestedVirtualization = ENABLED` exposes `/dev/kvm` to every agent on its instances. Before that, the same test (2026-10-14) found no `vmx` flag and no `/dev/kvm` on Instances, which is why this repository runs the emulator on EKS. This report records what works and what does not after the change. It is a measurement on real AWS, not a supported backend of this repository: the code path for Android is still the EKS Job.

Everything was run with [`scripts/runtime_instances_kvm/lab.py`](../scripts/runtime_instances_kvm/), which creates a throwaway VPC, IAM roles, an ECR repository, one capacity provider and the agent runtimes, then deletes them. Results: [verification.json](evidence/runtime-instances/verification.json), [screenshot taken through `InvokeAgentRuntime`](evidence/runtime-instances/screenshot.png).

## Setup under test

- Regions `us-east-1` and `ap-northeast-2` (Seoul), 2026-11-26.
- Capacity provider: `m8i.2xlarge` (Intel Xeon 6975P-C, 8 vCPU, 32 GiB), `LINUX_X86_64`, nested virtualization enabled, a 50 GiB gp3 capacity-provider volume mounted at `/mnt/work`, private subnets with NAT, a security group with no ingress.
- Instance kernel `6.18.62-127.179.amzn2023`.
- Runtimes: container agents in the default `STANDARD` privilege mode (root uid, every capability dropped, seccomp filter, `no_new_privs`), one more in `PRIVILEGED` mode for comparison.
- Images: the same emu-docker emulator image the EKS lab uses (API 30, emulator build 7148297) and the same Gradle builder image (`device_agent/Dockerfile.builder`), each with a small probe agent added that serves the Runtime HTTP contract and accepts only fixed actions.
- Control: plain EC2 `m8i.2xlarge` with nested virtualization, AL2023 kernel 6.12 and 6.18, `docker run --device /dev/kvm` with the same emulator parameters.

## What works

| Check | us-east-1 | Seoul |
|---|---|---|
| `/dev/kvm` in a `STANDARD` container | present, read-write, KVM API 12, `vmx` on all 8 vCPUs | same |
| `emulator -accel-check` | KVM installed and usable | same |
| Minimal KVM VM (real-mode guest, 1000 I/O exits then `HLT`) | passes, about 28 µs per exit | passes, about 30 µs per exit |
| Emulator boot, API 30, EKS parameters (`-gpu swiftshader_indirect -no-audio -memory 3072`) | `sys.boot_completed` after 36.7 s | 34.8 s |
| Gradle build of `examples/android-sample` in a co-located builder runtime (same `runtimeSessionId`, shared volume) | `assembleDebug assembleDebugAndroidTest` in 63.9 s, cold Gradle cache | 76.0 s |
| Install both APKs from the shared volume, run instrumentation | both installed, Espresso `OK (2 tests)` | same |
| Screenshot returned in the invocation response (PNG, about 140 KB) | 1.65 s from Korea | 0.56 s from Korea |
| Warm invocation round trip from Korea | about 0.7 s | about 0.15 s |
| Two emulators on one instance (two runtimes, one session) | both booted (37.3 s and 49.5 s); same host, separate network namespaces, so both use port 5556 without conflict | not run |
| `PRIVILEGED` mode, API 30 | booted in 32.0 s | not run |

Per-action latency inside the instance (adb from the agent container to the emulator, 10 calls each, p50): shell 19 to 117 ms, tap 0.70 to 0.76 s, key 0.61 to 0.63 s, activity launch 84 to 214 ms, UI tree 1.56 s, screenshot 0.43 to 0.47 s. The EKS figures in [verification-eks.md](verification-eks.md) were taken from a laptop through `kubectl port-forward`, so they include a trans-Pacific hop and are not directly comparable.

Startup: the first invocation of a new session took 94 to 104 s (instance launch plus pulling about 1.8 GB of emulator image). A second runtime invoked with the same session id joined the running instance in 6 to 14 s. The plain-EC2 control booted the same API 30 image in 53 to 55 s including container start, so the boot itself is not slower on Instances.

## What does not work

- **API 34 emu-docker image (emulator build 15917651) with the inherited open-files limit.** Containers on Instances inherit `RLIMIT_NOFILE` 1073741816 (soft and hard). With that limit the API 34 image hung on every attempt on 2026-11-26: QEMU reports `hanging thread 'QEMU2 CPU0 thread'` after 15 to 20 s and the emulator exits with SIGSEGV after about 60 s, in `STANDARD` and `PRIVILEGED` mode and with `-cores 2`, `-feature -Vulkan` and `-gpu off`. The same image booted in 60 to 62 s on plain EC2 `m8i`, where Docker gives containers a much lower limit.
  **Fix (2026-11-27, us-east-1):** lower the soft limit before starting the emulator, as `ulimit -Sn 65536` does (the hard limit can stay). Same capacity provider, image and parameters, one session each:

  | Soft `RLIMIT_NOFILE` for the emulator | Result |
|---|---|
  | inherited, 1073741816 | hang, SIGSEGV after 71 s (reproduced) |
  | 65536 | `sys.boot_completed` after 44.4 s, then 34.4 s in a second run |
  | 1048576 | booted in 34.3 s |

  With 65536 the adb actions inside the instance ran at shell 8 ms, tap 89 ms, key 41 ms, launch 112 ms, UI tree 2.1 s, screenshot 0.23 s (p50 of 10). The lab applies the limit with `scenario --nofile` (`agent.py` sets it in the emulator's child process). Evidence: [nofile.json](evidence/runtime-instances/nofile.json). The suggestion came from the AgentCore team.
- **No inbound network path.** An Instances agent is reachable only through `InvokeAgentRuntime`. The EKS lab's MJPEG live view and `kubectl port-forward` have no equivalent; screenshots and UI dumps have to travel in invocation responses, as above.
- **Managed policy naming.** The AWS managed operator policy only allows `iam:PassRole` for instance roles named `AmazonBedrockAgentCoreCapacityProviderDefaultInstanceRole*`. A capacity provider with a differently named instance profile fails with `Auto Scaling group creation failed. Access denied: You are not authorized to use launch template`.
- **Older SDKs.** boto3 1.43 and AWS CLI 2.37 do not know `cpuOptions`; boto3 1.44 or later is required.

## Implications for this repository

- The EKS KVM node group is no longer the only way to run the emulator. Instances give per-session EC2 isolation, a co-located builder and device on one instance, no cluster to operate, Seoul availability and faster screenshot round trips from Korea. What they do not give yet: a live video stream and a backend in `src/cwe/` (the device agent, recording and evaluation path still target EKS Jobs).
- The probe agent answers `/invocations` with chunked request bodies; AgentCore sends `Transfer-Encoding: chunked` without `Content-Length`, which a naive HTTP handler reads as an empty body.
- Like every Instances workload, all agents in one session share the instance and its volume, and `PRIVILEGED` agents cannot share a session. Use one session per user or per task, as with EKS Jobs.

## Found along the way

Running the same API 34 test as an EKS Pod failed with `ErrImagePull` i/o timeouts. The cause was in `infra/terraform/runtime`: with `private_access = "endpoints"` it creates ECR, STS, Logs, KMS and EKS interface endpoints with private DNS in the cluster VPC but admitted only the Runtime security group, so every other client in that VPC (EKS nodes included) resolved those services to endpoints it could not reach. Nodes kept working only with images already cached. The root now also admits the VPC's own CIDR blocks on 443 (`endpoints_from_vpc`); apply the `runtime` root to pick it up.

## Slim emulator image (2026-12-08)

AgentCore Runtime caps container images at 2048 MB compressed (Service Quotas `L-0A9E32B3`, not adjustable), and the emulator image above is 1760 MB, mostly the Android system image. A slim variant that fetches the system image from S3 at boot is 392 MB, and from a cold session in Seoul it reached a usable device in about 95 s against about 124 s. Details: [verification-runtime-instances-slim.md](verification-runtime-instances-slim.md).

## Reproduce

```bash
python scripts/runtime_instances_kvm/lab.py setup --region us-east-1 \
  --emulator-base <account>.dkr.ecr.<region>.amazonaws.com/<emulator repo>:30-google-x64-<tag> \
  --builder-base  <account>.dkr.ecr.<region>.amazonaws.com/<builder repo>:<tag>
python scripts/runtime_instances_kvm/lab.py images
python scripts/runtime_instances_kvm/lab.py runtimes
python scripts/runtime_instances_kvm/lab.py scenario all
python scripts/runtime_instances_kvm/lab.py cleanup
```

The lab costs one NAT gateway and one `m8i.2xlarge` per live session while it runs; `scenario` deletes its session when it finishes and `cleanup` removes everything else. All figures above are single-run measurements.
