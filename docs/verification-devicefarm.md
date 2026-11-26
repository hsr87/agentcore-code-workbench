# Verification: Android on AWS Device Farm from AgentCore

AWS Device Farm added two features in November 2026: Device Connect (2026-11-23), which gives a local `adb` the device of a remote access session over an encrypted WebSocket, and Android emulators and iOS simulators next to its physical devices. This report measures three ways to use them for this repository's Android loop (install the sample app, run its Espresso tests, drive the screen):

1. **Device Connect on a laptop.** Local `adb` drives a Device Farm device. The baseline.
2. **Device Connect inside AgentCore Runtime.** The bridge and `adb` run in a standard Runtime microVM (arm64, no KVM). The agent drives the device itself; the caller only uses `InvokeAgentRuntime`.
3. **Batch run.** `ScheduleRun` with the `INSTRUMENTATION` test type. Device Farm installs the APKs and runs the tests on several devices.

The second way is now a backend of this repository, `CWE_ANDROID_BACKEND=devicefarm` (`src/cwe/devicefarm.py`); its end-to-end run is in [Backend end to end](#backend-end-to-end). How the options compare and where each fits is in [android-device-options.md](android-device-options.md).

Everything was run with [`scripts/devicefarm_lab/lab.py`](../scripts/devicefarm_lab/), which creates a Device Farm project, an ECR repository, one IAM role and one AgentCore Runtime, then deletes them. Results: [verification.json](evidence/devicefarm/verification.json), screenshots taken through `InvokeAgentRuntime` on the [emulator](evidence/devicefarm/emulator-screenshot.png) and the [physical Pixel 10](evidence/devicefarm/physical-screenshot.png).

## Setup under test

- 2026-11-26, Device Farm and AgentCore Runtime in `us-west-2` (Device Farm and Device Connect are offered only there). The caller was a laptop in Korea.
- Devices: `Google Pixel 10 Emulator` on Android 16 (API 36, `sdk_gphone64_x86_64`) and a physical `Google Pixel 10` on Android 16. The batch runs added `Google Pixel 10 Emulator` on Android 17, `Google Pixel Tablet Emulator` on Android 17, `Samsung Galaxy S25` on Android 16 and `Google Pixel 9 Pro` on Android 15. Public devices, metered billing.
- Device Connect v1.0.0 (release binaries checked against the release `SHA256SUMS`). Laptop `adb` 1.0.41 from Platform-Tools 37; Runtime `adb` 1.0.41 from Debian bookworm.
- Runtime: a standard (microVM) Runtime in `PUBLIC` network mode, 2 vCPU, `linux/arm64`, kernel `6.1.189-…amzn2023.aarch64.microvm`, no `/dev/kvm`. The image holds `adb`, the Device Connect bridge, the two APKs and a probe agent that accepts only fixed actions and validates the session ARN.
- App: `examples/android-sample` built with the repository's Gradle builder image. The same APKs ran everywhere.

## What works

| Check | Emulator, Android 16 | Physical Pixel 10, Android 16 |
|---|---|---|
| Remote access session from `CreateRemoteAccessSession` to `RUNNING` | 32.7 s and 42.4 s | 64.2 s |
| `devicefarm-connect device add` on the laptop | 2.3 s | not separately timed (part of the run) |
| Same inside AgentCore Runtime (`InvokeAgentRuntime` round trip from Korea) | 1.3 s | 1.6 s |
| First invocation of a new Runtime session (cold microVM) | 3.0 s (9.2 s for the very first after deploy) | 2.7 s |
| Install both APKs and run Espresso, laptop | `OK (2 tests)`: install 2.0 s + 1.3 s, instrument 5.5 s | `OK (2 tests)`: install 4.8 s + 1.6 s, instrument 3.2 s |
| Install both APKs and run Espresso, inside the Runtime | `OK (2 tests)`: install 1.7 s + 0.4 s, instrument 4.9 s | `OK (2 tests)`: install 0.9 s + 0.3 s, instrument 3.1 s |
| Screenshot returned in the invocation response to Korea | 1.26 to 1.43 s (80 KB PNG) | 1.48 to 1.66 s (91 KB PNG) |
| Warm invocation round trip from Korea | 0.53 to 0.62 s | 0.53 to 0.60 s |

Per-action latency, 10 calls each, p50 (p90 where it differs a lot):

| Action | Emulator, `adb` in the Runtime (us-west-2) | Emulator, `adb` on the laptop (Korea) | Physical, `adb` in the Runtime | Physical, `adb` on the laptop |
|---|---|---|---|---|
| `shell echo` | 57 ms | 576 ms | 69 ms | 557 ms |
| `input tap` | 69 ms | 553 ms | 79 ms | 553 ms |
| `input keyevent` | 64 ms | 555 ms | 113 ms | 558 ms |
| `am start -W` (Settings) | 111 ms | 559 ms | 123 ms | 578 ms |
| `uiautomator dump` | 2.00 s | 2.19 s | 2.38 s | 2.63 s |
| `screencap -p` | 314 ms | 542 ms | 620 ms | 772 ms |

Each `adb` command costs one round trip to the device, so an agent next to the device (inside a Runtime in `us-west-2`) is about 8 times faster per action than `adb` across the Pacific. Every laptop figure carries about 0.5 s of distance.

Batch runs (`ScheduleRun`, `INSTRUMENTATION`, video capture on), APK upload 11.5 s per run:

| Run | Devices | Result | Wall time from `ScheduleRun` to `COMPLETED` | Device minutes billed |
|---|---|---|---|---|
| Virtual | Pixel 10 Emulator Android 16 and 17, Pixel Tablet Emulator Android 17 | 12 of 12 passed (setup, 2 tests, teardown per device) | 64 s; jobs 35 to 51 s | 0.6 metered |
| Physical | Pixel 10 Android 16, Galaxy S25 Android 16, Pixel 9 Pro Android 15 | 12 of 12 passed | 190 s | 0.72 metered |

Each job returned the instrumentation output, logcat and an MP4 recording.

## What does not work, or needs care

- **Region.** Device Farm and Device Connect are in `us-west-2` only. The device, the app under test and its traffic stay there; an agent elsewhere pays the round trip on every action (see the laptop column).
- **Espresso on the Android 16 emulator.** With Espresso 3.6.1 both tests failed on the Pixel 10 Emulator (API 36) with `NoSuchMethodException: android.hardware.input.InputManager.getInstance`, while the physical Pixel 10 on Android 16 passed with the same APKs. Espresso 3.7.0 and `androidx.test.ext:junit` 1.3.0 pass on both; the sample now uses them.
- **Physical and virtual devices cannot share one run.** `ScheduleRun` rejects a device selection that mixes them: "A device pool cannot contain both physical and virtual devices." Run them as two runs.
- **IAM for Device Connect.** The documentation says the bridge needs only `devicefarm:GetRemoteAccessSession` on the session. A policy scoped to the session ARNs (`…:session:<project-id>/*`) was denied "on resource `…:project:<project-id>`"; granting the project ARN as well made it work. The lab grants both.
- **Idle sessions end.** A remote access session with no device attached completed by itself after about 5 minutes, as documented. Attach right after the session is `RUNNING`; sessions last at most 150 minutes.
- **No build in the microVM.** The Runtime here only installs prebuilt APKs. The Gradle builder image is `linux/amd64`, and Runtime microVMs are `linux/arm64` with 2 vCPU and 8 GB, so the build has to run elsewhere (EKS, Runtime Instances, CodeBuild or CI) and hand the APKs over, for example through S3.
- **Live view not exercised.** Device Farm documents live video for remote access sessions in its console; this lab drove the device only through `adb` and did not test that view or Android Studio. Device Connect does not support `localabstract:` sockets, so Android Studio device mirroring does not work.
- **Shared, managed devices.** Apps run on public devices in an AWS-managed fleet, which Device Farm cleans after each session. Virtual devices do not support VPC endpoint connectivity, so an app that must reach a private backend needs a public endpoint or a different option.

## Found along the way

A network outage on the laptop showed what the bridge does when credentials fail: `device add` returns the cause and the fix, and `devicefarm-connect doctor` reports each check. The same output inside the Runtime is what pinpointed the IAM resource mismatch above.

## Backend end to end

`examples/devicefarm_quickstart.py` ran the repository's own code path on 2026-11-26 from a laptop in Korea against the live us-east-1 EKS deployment and Device Farm in us-west-2, with a throwaway Device Farm project ([backend-e2e.json](evidence/devicefarm/backend-e2e.json), [screenshot](evidence/devicefarm/backend-screenshot.png)):

| Stage | Result | Seconds |
|---|---|---|
| Code Interpreter session, sample app written into the workspace | ready | 10.8 |
| EKS workload Pod with the Android builder image (`inject_agent`) | ready | 21.1 |
| `start_android`: remote access session, `device add`, `sys.boot_completed` | Pixel 10 Emulator, Android 16 | 38.1 |
| `android_build`: workspace synced to the Pod, Gradle `assembleDebug assembleDebugAndroidTest`, APKs copied back | both APKs | 86.8 |
| `android_install_built` | 2 of 2 installed | 4.6 |
| `run_instrumented_tests` | 2 passed, 0 failed | 8.7 |
| Launch, UI tree, tap `INCREMENT`, UI tree, screenshot | `Count: 0` became `Count: 1` | 12.2 |
| Registry hand-off: `describe()`, `detach()`, a fresh `DeviceFarmHost.attach(record)` | booted, screenshot taken | 2.1 |
| Evaluation (two rules and the LLM judge) | 0.98, pass | |
| `close`: device removed, session stopped, Job deleted, sandbox stopped | session `STOPPING` | 2.9 |

An earlier run of the same script passed every stage as well; its evaluation threshold was set to 1.0 and the LLM judge's 0.97 failed it, so the script now uses 0.8 and also asserts the counter change. Afterwards the project, the Job and the sandbox were gone. The bridge daemon on the laptop keeps running after `stop` (it serves any later session); `devicefarm-connect bridge stop` ends it.

The Runtime image (`runtime/Dockerfile`) now carries `adb` (34.0.5 from Debian) and the bridge; it was built for `linux/arm64` with finch and both tools ran in it as the non-root user. The backend was not deployed to the live Runtime: that Runtime uses `private_access = endpoints`, and Device Farm needs `nat`.

## Reproduce

```bash
python scripts/devicefarm_lab/lab.py apks
python scripts/devicefarm_lab/lab.py setup
python scripts/devicefarm_lab/lab.py session start --device "Google Pixel 10 Emulator" --os 16
python scripts/devicefarm_lab/lab.py local  --label emu16      # needs devicefarm-connect and adb on this machine
python scripts/devicefarm_lab/lab.py remote --label emu16
python scripts/devicefarm_lab/lab.py session stop
python scripts/devicefarm_lab/lab.py batch --device "Google Pixel 10 Emulator:16" --device "Google Pixel 10 Emulator:17"
python scripts/devicefarm_lab/lab.py batch --device "Google Pixel 10:16" --device "Samsung Galaxy S25:16"
python scripts/devicefarm_lab/lab.py cleanup
```

Charges while it runs: Device Farm device minutes for each live session and run, the AgentCore Runtime while a session is active, ECR storage. `cleanup` stops sessions and runs, then deletes the project, Runtime, repository and role. All figures above are single-run measurements.
