# Cross-platform host and desktop architecture

## Product requirement

DecentralHost is a desktop host product for Windows and Linux. A host operator must be able to install, configure, start, stop, monitor, and troubleshoot a node without using a terminal. The desktop console is the primary local control plane; CLI commands remain available for automation and headless servers.

## Platform support contract

The product has three independent compatibility dimensions:

1. Node runtime support (P2P, workload lifecycle, storage, billing, telemetry).
2. Desktop control-plane support (installer, service lifecycle, permissions, updates, logs, dashboard).
3. Hardware trust support (specific attestation mechanism on specific hardware / guest environment).

A platform may support the runtime and desktop application while reporting hardware attestation as unavailable. Never conflate Windows TPM health measurements with AMD SEV-SNP or Intel TDX CPU TEE evidence.

## Operating-system adapters

The core Rust modules must not contain OS-specific system calls. Use traits and target-specific adapters:

- Linux: configfs TSM report interface for SEV-SNP / TDX guest evidence where the kernel, firmware, and confidential-VM environment expose it.
- Windows confidential guests: use a dedicated Windows guest-attestation adapter. Microsoft's Azure CVM attestation tooling publishes a Windows binary and configs for both AMD SEV-SNP and Intel TDX guests; its flow returns an Azure Attestation JWT. The adapter must validate the JWT signature, issuer, audience, expiry, compliance claims, and challenge payload before accepting it. Windows TPM / Measured Boot on an ordinary PC can be reported as a separate device-health signal, not as proof of SEV-SNP or TDX.
- Unsupported OS / hardware: return a typed Unsupported result. No fake quote, no silent security downgrade when policy is required.

SEV-SNP and TDX are confidential-guest technologies. A Windows bare-metal host without a confidential guest does not become an SNP/TDX TEE merely because it has a TPM or virtualization enabled. Likewise, a provider machine and a confidential guest workload are different trust domains and must be represented separately.

## Attestation evidence contract

Every provider returns opaque, bounded evidence plus an explicit platform and evidence format. The verifier—not the collector—must extract signed report data and validate it against the live challenge. Required checks include vendor trust roots, signature, collateral freshness, revocation, TCB status, platform identity, report-data binding, and approved measurements.

Windows confidential-guest support is not complete until the Azure CVM token adapter validates issuer/JWKS/signature, expiry, expected TEE type, compliance status, and a hardware-bound challenge payload, passes shared negative fixtures, and is exercised on actual supported confidential Windows guests. TPM health attestation is an additional signal and must have a separate type and policy.

## Desktop application

Use Tauri 2 with the existing Rust codebase as the node engine and a local web frontend for the desktop shell. The UI must have these operator areas:

- Overview: node state, uptime, network connectivity, CPU/RAM/disk/GPU, active workloads, earnings.
- Resources: resource limits, reservations, GPU availability and utilization.
- Workloads: running/queued/failed workloads, logs, start/stop/restart, resource allocation.
- Earnings: signed receipts, payout history, tariffs, fee breakdown.
- Security: node identity, key backup, TEE state, attestation history, firewall / exposure warnings.
- Network: peer list, connection quality, bootstrap configuration, bandwidth.
- Logs & diagnostics: searchable logs, exportable support bundle, health checks.
- Settings: startup behavior, service permissions, storage path, update channel, language, telemetry controls.

All displayed metrics must be backed by real backend commands. Unavailable data must be explicitly labelled; do not populate operational dashboards with demo values. Dangerous actions require confirmation and must be auditable.

## Delivery sequence

1. Keep the node engine buildable and testable on Windows and Linux.
2. Define stable control-plane commands and typed status models.
3. Build the Tauri desktop shell and a real host overview dashboard.
4. Connect lifecycle, workload, network, security, and earnings views to backend services one by one.
5. Produce signed Windows installer and Linux packages; add OS-specific integration tests.