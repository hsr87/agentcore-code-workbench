# Runtime Instances KVM lab

A throwaway lab that answers one question: can the Android emulator and its Gradle build run on AgentCore Runtime Instances with nested virtualization? Results are in [docs/verification-runtime-instances.md](../../docs/verification-runtime-instances.md).

- `agent.py`: a probe agent serving the AgentCore Runtime HTTP contract (`GET /ping`, `POST /invocations` on 8080). It accepts only fixed actions (`diag`, `kvmtest`, `boot`, `status`, `bench`, `screenshot`, `install_test`, `log`, `stop`, `build`, `job`) and never runs a command string from the payload.
- `Dockerfile.emulator`: an emu-docker emulator image plus a standalone CPython (checksum-pinned) and `agent.py`. No `RUN` steps, so it builds on an arm64 laptop.
- `Dockerfile.builder`: the Gradle builder image (`device_agent/Dockerfile.builder`) plus `examples/android-sample` and `agent.py`.
- `lab.py`: `setup` (VPC with NAT, IAM roles, ECR, capacity provider with `cpuOptions.nestedVirtualization=ENABLED` and a shared volume), `images` (finch by default, `CWE_CONTAINER_CLI=docker` to switch), `runtimes`, `scenario`, `invoke`, `cleanup`. State lives in `.cwe_data/runtime-instances-lab/` (`CWE_RILAB_DIR` overrides it, for one lab per region).

Requirements: boto3 1.44 or later (earlier releases do not know `cpuOptions`), finch or docker, an emulator image and a builder image in ECR (`./scripts/deploy.sh --stage images` produces both).

```bash
python scripts/runtime_instances_kvm/lab.py setup --region us-east-1 --emulator-base <emu image> --builder-base <builder image>
python scripts/runtime_instances_kvm/lab.py images
python scripts/runtime_instances_kvm/lab.py runtimes [--privileged] [--second-emulator]
python scripts/runtime_instances_kvm/lab.py scenario all            # kvm, boot, bench, screenshot, build, install, Espresso
python scripts/runtime_instances_kvm/lab.py scenario two-emulators  # needs runtimes --second-emulator
python scripts/runtime_instances_kvm/lab.py scenario emulator --alt --nofile 65536  # API 34 image; needs a soft open-files limit
python scripts/runtime_instances_kvm/lab.py cleanup
```

Slim image (optional): AgentCore Runtime rejects container images over 2048 MB compressed (Service Quotas `L-0A9E32B3`, not adjustable), and the API 30 emu-docker image alone is 1727 MB, 1365 MB of it the Android system image. `Dockerfile.emulator-slim` leaves the system image out (392 MB); it is a zstd tarball in S3 instead, which the agent downloads, checks against a pinned SHA-256 and unpacks onto `/mnt/work` during `boot`. `slim_build.py` builds both variants and the tarball on AWS CodeBuild (`buildspec.slim.yml`), and `lab.py use-images` points the `emulator` and `emulator_alt` runtimes at them instead of `images`. Results: [docs/verification-runtime-instances-slim.md](../../docs/verification-runtime-instances-slim.md).

```bash
python scripts/runtime_instances_kvm/slim_build.py setup --region ap-northeast-2   # S3 bucket, ECR repo, IAM role, CodeBuild project
python scripts/runtime_instances_kvm/slim_build.py run                             # both images + the system-image tarball, then a size report
python scripts/runtime_instances_kvm/lab.py use-images --emulator <baseline URI> --emulator-alt <slim URI> --sysimg-s3 <s3 URI> --sysimg-sha256 <sha256>
python scripts/runtime_instances_kvm/lab.py runtimes && python scripts/runtime_instances_kvm/lab.py scenario emulator --alt
python scripts/runtime_instances_kvm/slim_build.py cleanup
```

Cost while it exists: one NAT gateway, ECR storage, and one `m8i.2xlarge` for every live session. `scenario` deletes its session unless `--keep` is given; `cleanup` deletes sessions, runtimes, the capacity provider, the network, the roles, the repository and the log groups.

Two runtimes on the same capacity provider invoked with the same `runtimeSessionId` share one instance and the `/mnt/work` volume; that is how the builder hands APKs to the emulator. The instance role is named `AmazonBedrockAgentCoreCapacityProviderDefaultInstanceRole-*` because the managed operator policy allows `iam:PassRole` only for that prefix.
