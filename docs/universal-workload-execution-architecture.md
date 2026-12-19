# Universal workload execution architecture

Status: proposed architecture decision for DecentralHost. This document records the hybrid hosting direction; it does not claim that the execution backends described below are implemented.

## Product decision

DecentralHost is a general-purpose decentralized compute and hosting platform. It must not define a workload by a short list of product categories such as websites, bots, parsers, or AI jobs. Those are examples, not an allow-list of product types.

The tenant chooses a workload package and the required execution environment. The platform selects only a backend that satisfies the workload's compatibility, resource, privacy, and security requirements.

Chosen strategy:
- Hosting model: hybrid.
- Abuse policy: balanced.
- Default posture: deny dangerous capabilities; grant additional capabilities through explicit requests, policy checks, quotas, and audit records.
- No direct access from tenant workloads to the host operating system or node control plane.

## Execution classes

### 1. Managed services

A curated catalogue of maintained templates and images for common services (for example web servers, databases, caches, game servers, and AI runtimes).

Requirements:
- Templates are versioned and maintained by DecentralHost or trusted publishers.
- Images are pinned by immutable digest; publisher identity and signature are verified where available.
- Resource requirements, exposed ports, persistent storage, and requested network capabilities are declared before deployment.
- Templates are convenience and safer defaults, not a guarantee that the application itself is harmless.
- A managed-service deployment uses the same isolation and policy enforcement as a custom workload with equivalent risk.

### 2. Custom sandboxed workloads

The initial portable custom-code target is WebAssembly executed by Wasmtime.

The current Wasmtime code is a prototype sandbox, not a production hosting runtime. It applies a memory limiter and fuel budget, but currently exposes no WASI filesystem, socket, process, or device interfaces. Its HTTP handler ABI is a small demo interface. It therefore cannot yet host arbitrary Linux/Windows applications or be described as a general-purpose OS environment.

Production WASM runtime work must define:
- A stable, versioned workload ABI (HTTP request/response, worker, scheduled task).
- Per-instance memory, fuel/CPU, wall-clock, concurrency, and output limits.
- Explicit capability-based filesystem and network interfaces; no ambient host access.
- Cancellation, restart, health checks, logs, metrics, and lifecycle management.
- Validation and fuzzing of module parsing, ABI boundaries, and resource exhaustion behavior.

A WASM workload is portable only within the supported WASM ABI and host capabilities. It is not equivalent to a guest OS.

### M2-EXEC process lifetime experiment

`cargo test --locked --offline --bin rust runtime::worker_lab` runs the
test-only supervisor. The ignored helper is invoked by the tests with an exact
filter. It compiles and calls only the built-in demo on a fixed route with a
1 MiB guest memory limit, the normal fuel budget and no host imports.
The parent starts one monotonic budget before spawn, clears the child environment
except for the test selector and Windows SystemRoot, and uses an empty private
working directory. It checks cancellation and elapsed time while polling for
exit. It kills and waits for the direct child on interruption. Only a clean exit,
matching ready and completion records for the child PID, exact bounded reply
and an unexpired budget permit success. The completion record matters even
when the OS reports exit code zero. These files belong to the trusted test
harness and are not an authenticated IPC protocol.

A simulated stall before compilation and a pause after output exercise the
deadline and cancellation paths. These are not hard real-time bounds on OS
spawn, scheduling, filesystem I/O or cleanup. The child runs with the same OS
privileges. The gateway still calls the in-process runtime. Neither a staged
package nor a signed review invokes this test helper.

The test harness waits for a one-byte start signal before compiling the guest.
Failure to configure the limits or a closed pipe prevents guest startup.
Only the test engine changes its initial virtual reservation to 1 MiB with
no extra growth reservation. The Wasm guest memory quota remains separate.

| Platform | Process limits | Supervisor lifetime |
| --- | --- | --- |
| Windows | [Job Object](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information) with 512 MiB committed memory, 3 s user CPU and one active process. Read back the configured limits before assignment. | The trusted child starts before job assignment. Closing the last job handle terminates the assigned worker. |
| Linux | [rlimits](https://man7.org/linux/man-pages/man2/getrlimit.2.html) before exec with at most 512 MiB virtual address space, 3 s CPU and zero core limit. Keep stricter inherited limits and set no_new_privs. | [Parent death signal](https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html) requests SIGKILL on loss of the spawning thread. The thread must stay alive while supervising. |

Tests check a small allocation, refusal above the cap without touching the
large range, a busy native loop, a closed start pipe and loss of the supervisor
after output while the worker still owns its lock. Windows closes the job
handle and Linux ends the spawning thread. Neither test crashes the entire
parent process. These mechanisms do not enforce filesystem or network isolation,
a Linux process-tree limit, equal resident memory budgets or TEE admission.

The [DHEX laboratory](execution-permission-lab.md) models a one-use permission
and simulated host approval. Its proposed scope includes the workload and epoch,
target PeerId, both package digests, privacy profile, resource budget, expiry
and nonce. Keep the caller's signing material outside the worker. This proposal
does not grant execution authority or change admission policy.

### 3. Isolated compute

For software that needs a conventional operating-system environment or native binaries, add stronger isolation backends in stages.

Linux host direction:
- Rootless containers with namespaces, cgroups v2, seccomp, and AppArmor/SELinux policy as a practical first native-runtime backend.
- Never expose the host container-engine socket or privileged host namespaces to tenant workloads.
- For higher-risk or tenant-selected guest OS workloads, use a microVM/VM backend (for example a KVM-based backend) where supported.
- Containers share the host kernel and are not to be presented as equivalent to VMs.

Windows host direction:
- Initially support the portable Wasmtime backend and explicitly supported managed workloads.
- Do not promise arbitrary Linux guest environments on Windows hosts.
- Evaluate Windows-native isolation and Hyper-V-backed options separately; require platform capability checks and security tests before enabling tenant workloads.
- A Windows node must advertise its actual backend capabilities rather than claiming parity with Linux.

Full guest operating systems (Linux distributions initially) belong to the VM backend, not to the WASM sandbox. Windows Server images are out of the initial catalogue until licensing, image provenance, and deployment responsibilities are resolved.

## Placement contract

A workload deployment request must carry a versioned, validated manifest with at least:
- workload kind and runtime/ABI requirement;
- CPU, memory, storage, and optional GPU/VRAM limits;
- inbound ports and protocol requirements;
- outbound network intent (disabled by default);
- persistent-volume requirements;
- required host capabilities and architecture;
- tenant privacy profile (standard, preferred, confidential);
- requested capabilities and deployment policy version.

The scheduler filters candidate hosts by hard requirements first, then ranks eligible hosts by resource fit, price, locality/latency where relevant, reputation, and attestation preference. It must never silently downgrade a hard requirement.

The host independently validates the manifest and enforces local operator policy. A scheduler decision is not itself a security boundary.

## Balanced abuse-prevention policy

Balanced does not mean unrestricted. Baseline controls apply to every tenant and workload:
- verified account/contact and abuse-report handling appropriate to the service's legal and operational requirements;
- per-account and per-workload quotas, rate limits, and staged resource limits;
- deny-by-default access to host files, devices, metadata endpoints, private/link-local networks, node management ports, and other tenants;
- outbound network disabled by default; requests for egress specify protocols and destinations/purpose and are subject to policy;
- ingress only through explicitly published ports and the platform gateway/firewall;
- no raw sockets, privileged containers, host PID/network namespaces, kernel modules, or host-engine socket access for ordinary tenants;
- workload lifecycle audit events, resource telemetry, abuse signals, suspension, appeal, and evidence retention policies;
- signed/versioned templates and image digest verification.

Additional permissions may be granted after account verification, workload review, and/or a period of compliant operation. Verification is not a substitute for sandboxing. Automated detection should trigger proportionate review; it must not be the only enforcement mechanism.

Network enforcement must happen outside the guest runtime as well as in its manifest. In particular, prevent access to host and private infrastructure ranges, cloud metadata endpoints, and node-control services; defend against DNS rebinding and redirect-based bypasses. Exact allow/deny policy and exceptions require a separate threat-model review.

## Privacy and trust are separate dimensions

The tenant's existing privacy profiles remain independent of workload kind:
- standard: broad host compatibility, subject to host policy.
- preferred: prefer verified attested hosts; fallback only where explicitly allowed.
- confidential: require successfully verified hardware-backed attestation and never downgrade.

TEE attestation does not prove that a workload is benign. Account/workload abuse controls do not prove that a host is confidential. CPU TEE does not automatically protect GPU execution or GPU memory.

## Delivery sequence

1. Define and validate a versioned workload manifest and capability model; add negative tests for invalid or excessive requests.
2. Harden the existing Wasmtime prototype into a bounded, versioned WASM runtime; keep filesystem/network unavailable until explicit capability interfaces and OS-level enforcement exist.
3. Build the managed-service catalogue on top of the same manifest, scheduler, quotas, logs, and isolation contracts.
4. Implement Linux rootless container execution with defense-in-depth and integration/security tests.
5. Add a Linux microVM/VM backend for workloads requiring a guest OS or stronger isolation.
6. Implement Windows-specific execution backends only after capability discovery and security validation; maintain honest capability reporting.
7. Add tenant-facing OS/image selection when the VM backend, image lifecycle, networking, storage, and licensing are ready.

## Non-goals for the first implementation stage

- Running arbitrary native executables directly as child processes on the host.
- Treating a container as a security boundary equivalent to a VM.
- Shipping unlicensed proprietary OS images.
- Claiming production-grade sandboxing, TEE, GPU confidentiality, or abuse prevention before corresponding tests and operational controls exist.


## Cross-cutting privacy requirements

Network anonymity, metadata minimization, and censorship resistance are separate from workload isolation and TEE placement. The requirements and current limitations are defined in [Privacy, anonymity, and censorship-resistance architecture](privacy-anonymity-censorship-resistance.md). No runtime or privacy profile may claim network anonymity until address concealment, routing behavior, leak tests, and threat-model review support that claim.


## Independent network privacy architecture

The long-term network-routing direction is the independent DecentralHost Onion Network (DHON), not integration with the public Tor network. See [DecentralHost Onion Network architecture](decentralhost-onion-network-architecture.md). Network privacy remains separate from execution confidentiality, TEE placement, and workload isolation.
