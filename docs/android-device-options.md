# Android device options for an AgentCore agent

Four ways to give a coding agent on AgentCore an Android device, all measured on real AWS with the same sample app and Espresso tests. A and C are backends in `src/cwe` (`CWE_ANDROID_BACKEND=eks` and `devicefarm`); B and D are measurements with their own throwaway labs.

| Option | What it is | Report |
|---|---|---|
| A. EKS device lab | One emulator Job per session on a nested-virtualization node group | [verification-eks.md](verification-eks.md) |
| B. Runtime Instances emulator | The emulator inside an AgentCore Runtime agent on EC2 with nested virtualization | [verification-runtime-instances.md](verification-runtime-instances.md) |
| C. Runtime + Device Farm Device Connect | The agent (a standard Runtime microVM) runs `adb` against a Device Farm physical device or emulator | [verification-devicefarm.md](verification-devicefarm.md) |
| D. Device Farm batch run | `ScheduleRun` runs the APKs' instrumented tests on many devices | [verification-devicefarm.md](verification-devicefarm.md) |

## Comparison

| | A. EKS | B. Runtime Instances | C. Runtime + Device Connect | D. Device Farm batch |
|---|---|---|---|---|
| Device | Emulator from an emu-docker image (API 30 verified; the image is a parameter) | Emulator, API 30 image; the API 34 image hangs | Physical devices (Android 9 and later) or Device Farm emulators (Android 15 to 17) | Same fleet as C |
| Regions | Any EKS region with nested-virtualization instances (us-east-1 and Seoul verified) | Instances regions with nested virtualization (us-east-1 and Seoul verified) | Devices in us-west-2 only; the agent can run anywhere, at the cost of latency | us-west-2 only |
| KVM or cluster needed | KVM node group, device plugin, EKS cluster | Capacity provider with nested virtualization, VPC | None | None |
| Time to a usable device | Boot 54 s with a cached image, 94 s with an image pull | First invoke 94 to 104 s (instance launch and image pull), then boot about 35 s | Session `RUNNING` in 33 to 42 s (emulator) or 64 s (physical), attach 1.3 to 1.6 s | 64 s (3 emulators) or 190 s (3 physical) from schedule to results, including install and tests |
| Install + Espresso (sample app) | Passed | Passed (API 30) | Passed on emulator and physical, Android 16: install 1 to 2 s, tests 3 to 5 s | 12 of 12 per run on 3 emulators and on 3 physical devices |
| Per-action latency for the agent (p50) | Not measured next to the Pod; from a laptop in Korea through port-forward: tap 0.71 s, UI tree 1.83 s, screenshot 3.76 s | Inside the instance: tap 0.70 to 0.76 s, UI tree 1.56 s, screenshot 0.43 to 0.47 s | Inside a us-west-2 Runtime: tap 69 to 79 ms, UI tree 2.0 to 2.4 s, screenshot 0.31 to 0.62 s | Not interactive |
| Screenshot to a caller in Korea | Through port-forward, 3.8 s | Through `InvokeAgentRuntime`: 0.56 s (Seoul), 1.65 s (us-east-1) | Through `InvokeAgentRuntime`: 1.3 to 1.7 s | Screenshots and MP4 after the run |
| Live view | MJPEG viewer with a single-use token | None (no inbound path) | Device Farm console video for the session (documented, not exercised here) | MP4 recording per device |
| Build | Gradle builder sidecar in the same Pod | Co-located builder runtime on the same instance | Elsewhere; the backend runs Gradle on the session's EKS workload Pod and copies the APKs back (the microVM is arm64 with 2 vCPU) | Elsewhere; upload APKs |
| Private backend reachable from the app | Yes, by network policy | Yes, from the capacity provider's VPC | Not tested; Device Farm's VPC connectivity options carry conditions, and virtual devices do not support VPC endpoints | Same as C |
| Isolation unit | Pod on a shared node | EC2 instance per session | Device Farm device per session, cleaned after use | Device per job |
| Operated by you | Cluster, node group, images, device agent, token and network policy | Capacity provider, VPC, images, probe agent | IAM (`GetRemoteAccessSession`), session lifecycle | Project and uploads |
| Billing | EC2 nodes while they run | EC2 instance while the session lives | Device minutes while the session lives, plus the Runtime | Device minutes per job (0.2 to 0.25 per device here) |
| Supported backend in this repo | Yes (`eks`, default) | No | Yes (`devicefarm`, build on the workload Pod) | No |

All figures are single runs on 2026-09-11 (A), 2026-10-14 (A, latency), and 2026-11-26 (B, C, D).

## Which one to use

- **An agent that edits, builds and re-tests an app (the loop this repository is about):** C (`CWE_ANDROID_BACKEND=devicefarm`). It needs no KVM node and no emulator image; it reaches current physical devices and current Android versions; and the per-action latency inside a us-west-2 Runtime is the lowest measured. The backend builds on the session's EKS workload Pod (an ordinary build node, no KVM); APKs from CI can be installed by URL instead.
- **Regression tests across many devices before a release:** D. One call runs the same tests on several physical devices and emulators in parallel and returns logs and video for each.
- **Data must stay in Seoul or another non-Oregon region, or the app must reach a private backend from an emulator:** A or B. B is simpler to operate and gives each session its own EC2 instance, but only older emulator builds boot there today; A runs current emulator images and has a live view.
- **An existing EKS platform team, or a live view for a human today:** A.

## Architectures

### A. EKS device lab (supported)

```mermaid
flowchart LR
    caller[Developer / CI / REST API] --> rt[AgentCore Runtime agent<br/>Claude Agent SDK]
    rt -->|kubectl API, port-forward, bearer token| job
    subgraph eks[EKS cluster, nested-virt node group]
      job[Job Pod: emulator + device agent + Gradle builder]
    end
    rt --> ci[Code Interpreter sandbox]
    rt --> s3[S3 recordings and snapshots]
    viewer[Browser] -->|viewer token, MJPEG| job
```

The agent creates one Job per session; the device agent in the Pod exposes install, input, screenshot, UI tree, instrumentation and recording behind a per-Job token. Details: [architecture.md](architecture.md).

### B. Runtime Instances emulator

```mermaid
flowchart LR
    caller[Developer / CI] -->|InvokeAgentRuntime, session id S| emu
    caller -->|InvokeAgentRuntime, session id S| bld
    subgraph inst[EC2 instance from a capacity provider, nested virtualization]
      emu[Runtime agent: emulator + adb]
      bld[Runtime agent: Gradle builder]
      vol[(capacity-provider volume /mnt/work)]
      bld --> vol --> emu
    end
```

Two runtimes on one capacity provider invoked with the same session id land on one instance and share its volume: the builder writes APKs, the emulator agent installs and tests them. Screenshots travel in invocation responses.

### C. AgentCore Runtime + Device Farm Device Connect

```mermaid
flowchart LR
    caller[Developer / CI / orchestrator] -->|1. CreateRemoteAccessSession| df
    caller -->|2. InvokeAgentRuntime: attach, install, test, act| agent
    subgraph rt[AgentCore Runtime microVM, us-west-2, no KVM]
      agent[Agent + adb] -->|127.0.0.1:5037| bridge[devicefarm-connect bridge]
    end
    bridge -->|GetRemoteAccessSession with the execution role,<br/>then encrypted WebSocket| df
    subgraph df[AWS Device Farm, us-west-2]
      dev[Physical device or emulator]
    end
    agent -->|android_build: sync, Gradle, read APKs| build[EKS workload Pod with the Android SDK]
    human[Human] -.->|console live video| df
```

`CWE_ANDROID_BACKEND=devicefarm` does this inside the agent's own process: `start_android` creates the session, attaches it with `devicefarm-connect device add` and from then on uses plain `adb`; `android_build` runs Gradle on the session's workload Pod and installs the APKs it copies back; closing the session stops the remote access session, which ends billing. The execution role needs `devicefarm:CreateRemoteAccessSession`, `GetRemoteAccessSession` and `StopRemoteAccessSession` on the project ARN and its session ARNs (`infra/terraform/runtime`, `devicefarm_project_arn`).

### D. Device Farm batch run

```mermaid
flowchart LR
    build[Builder / CI] -->|app APK + test APK| up[CreateUpload]
    up --> sched[ScheduleRun INSTRUMENTATION]
    agent[AgentCore Runtime agent] -->|ScheduleRun, GetRun, ListArtifacts| sched
    sched --> pool1[Physical devices]
    sched --> pool2[Emulators, separate run]
    pool1 --> res[Results, logcat, MP4 per device]
    pool2 --> res
    res --> agent
```

Physical and virtual devices need separate runs. The agent can schedule runs and read their results as tools; it cannot interact with the device during the run.

## Combining them

C and D share the Device Farm project, uploads and IAM, so a practical split is C for the agent's inner loop and D as the release gate, with the build on Runtime Instances (B without the emulator) or CI. A remains the option where a region outside us-west-2, a private network for an emulator, or an existing cluster matters more than operating effort.
