# Device Farm lab

A throwaway lab that measures AWS Device Farm as the device for an AgentCore agent: Device Connect from a laptop, Device Connect from inside an AgentCore Runtime microVM, and batch `ScheduleRun` instrumentation runs. Results are in [docs/verification-devicefarm.md](../../docs/verification-devicefarm.md); the comparison with EKS and Runtime Instances is in [docs/android-device-options.md](../../docs/android-device-options.md).

- `adbkit.py`: the `adb` measurements (same cases as the Runtime Instances lab) and install plus Espresso. Fixed argument lists only.
- `agent.py`: a probe agent serving the AgentCore Runtime HTTP contract. It accepts only fixed actions (`diag`, `doctor`, `attach`, `bench`, `install_test`, `screenshot`, `detach`); the only payload value passed to a program is a session ARN, and only after it matches the Device Farm remote access session format in `us-west-2`.
- `Dockerfile.runtime`: `linux/arm64` Debian with `adb`, the Device Connect bridge (release binary checked against the release `SHA256SUMS`), the APKs and the agent.
- `lab.py`: `apks` (builds the sample with the repository's Gradle builder image), `setup` (Device Farm project, ECR, execution role, Runtime image and Runtime), `image` (rebuild after `apks`), `session start|stop`, `local`, `remote`, `batch`, `cleanup`. State and results live in `.cwe_data/devicefarm-lab/` (`CWE_DFLAB_DIR` overrides it).

Requirements: boto3 1.44 or later, finch (or docker with `CWE_CONTAINER_CLI=docker`), and for `local` the `devicefarm-connect` CLI and `adb` 1.0.41 on this machine (`CWE_DF_CONNECT` and `CWE_ADB` point at them when they are not on `PATH`). Everything runs in `us-west-2`, the only Device Farm region.

```bash
python scripts/devicefarm_lab/lab.py apks
python scripts/devicefarm_lab/lab.py setup
python scripts/devicefarm_lab/lab.py session start --device "Google Pixel 10" --os 16
python scripts/devicefarm_lab/lab.py local  --label real16
python scripts/devicefarm_lab/lab.py remote --label real16
python scripts/devicefarm_lab/lab.py session stop
python scripts/devicefarm_lab/lab.py batch --device "Google Pixel 10 Emulator:16" --device "Google Pixel 10 Emulator:17"
python scripts/devicefarm_lab/lab.py cleanup
```

Attach within about 5 minutes of `session start`: a session with no device attached ends by itself. Physical and virtual devices cannot be mixed in one `batch`. The execution role gets `devicefarm:GetRemoteAccessSession` on the project ARN and its session ARNs; a session-only grant is denied.

Cost while it exists: Device Farm device minutes for every live session and run, the Runtime while a session is active, ECR storage. `cleanup` stops sessions and runs, then deletes the project, Runtime, repository, role and log groups.
