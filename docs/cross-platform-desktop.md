# Cross-platform host and desktop architecture

## Product requirement

DecentralHost Desktop is one Windows/Linux application for both tenant and host roles. A host operator must be able to install, configure, start, stop, monitor, and troubleshoot a node without using a terminal. The desktop console is the primary local host control plane. For tenants it is a full optional alternative to the primary browser-extension-backed web panel. CLI commands remain available for automation and headless servers. The accepted product direction is defined in [PROJECT_VISION.md, section 10](../PROJECT_VISION.md#10-интерфейсы-и-локализация).

Users may enable either or both roles at onboarding and change them later. Tenant-only mode must not launch the host service, register a host offer or open host listeners. Host enablement requires explicit consent and resource configuration; disabling it must respect active workload and replica obligations. Shared presentation does not imply shared credentials or authority: node identity and tenant identity, secret stores, signing boundaries and IPC authorization remain separate. The host daemon must not receive tenant recovery secrets or owner signing keys merely because the same user enables both roles. These are acceptance requirements, not implemented isolation guarantees; privileged OS compromise requires its own threat model.

## Platform support contract

The product has three independent compatibility dimensions:

1. Node runtime support (P2P, workload lifecycle, storage, billing, telemetry).
2. Desktop control-plane support (installer, service lifecycle, permissions, updates, logs, dashboard).
3. Hardware trust support (specific attestation mechanism on specific hardware / guest environment).

A platform may support the runtime and desktop application while reporting hardware attestation as unavailable. Never conflate Windows TPM health measurements with AMD SEV-SNP or Intel TDX CPU TEE evidence.

## Operating-system adapters

The core Rust modules must not contain OS-specific system calls. Use traits and target-specific adapters:

- Linux: configfs TSM report interface for SEV-SNP / TDX guest evidence where the kernel, firmware, and confidential-VM environment expose it.
- Windows confidential guests: use the integration described in [windows-tee-attestation.md](windows-tee-attestation.md). Microsoft's Azure CVM tooling publishes a Windows binary for SEV-SNP and TDX guest flows and returns an Azure Attestation JWT; DecentralHost must verify the JWT and challenge claims before accepting it. Windows TPM / Measured Boot on an ordinary PC is a separate device-health signal, not proof of SEV-SNP or TDX.
- Unsupported OS / hardware: return a typed Unsupported result. No fake quote, no silent security downgrade when policy is required.

SEV-SNP and TDX are confidential-guest technologies. A Windows bare-metal host without a confidential guest does not become an SNP/TDX TEE merely because it has a TPM or virtualization enabled. Likewise, a provider machine and a confidential guest workload are different trust domains and must be represented separately.

## Attestation evidence contract

Every provider returns opaque, bounded evidence plus an explicit platform and evidence format. The verifier—not the collector—must extract signed report data and validate it against the live challenge. Required checks include vendor trust roots, signature, collateral freshness, revocation, TCB status, platform identity, report-data binding, and approved measurements.

Windows confidential-guest support is not complete until the Azure CVM token adapter validates issuer/JWKS/signature, expiry, expected TEE type, compliance status, and a hardware-bound challenge payload, passes shared negative fixtures, and is exercised on actual supported confidential Windows guests. TPM health attestation is an additional signal and must have a separate type and policy.

## Desktop application

Use Tauri 2 with the existing Rust codebase and a local web frontend for the unified desktop shell. Role-specific backend services and commands must enforce their own authorization rather than rely on hidden UI controls. The host role must have these operator areas:

- Overview: node state, uptime, network connectivity, CPU/RAM/disk/GPU, active workloads, earnings.
- Resources: resource limits, reservations, GPU availability and utilization.
- Workloads: running/queued/failed workloads, logs, start/stop/restart, resource allocation.
- Earnings: signed receipts, payout history, tariffs, fee breakdown.
- Security: node identity, key backup, TEE state, attestation history, firewall / exposure warnings.
- Network: peer list, connection quality, bootstrap configuration, bandwidth.
- Logs & diagnostics: searchable logs, exportable support bundle, health checks.
- Settings: startup behavior, service permissions, storage path, update channel, language, telemetry controls.

The tenant role must expose project deployment and lifecycle, resource selection, replica status, privacy settings, owner-controlled identity and keys, payments, expenses and activity history. Its security policy and operation formats must be compatible with the web client. Do not expose recovery material to a host process or a general-purpose frontend command. Plan narrow typed commands, explicit confirmations and least-privilege device authorization.

All displayed metrics must be backed by real backend commands. Unavailable data must be explicitly labelled; do not populate operational dashboards with demo values. Dangerous actions require confirmation and must be auditable.

## Delivery sequence

1. Keep the node engine buildable and testable on Windows and Linux.
2. Define stable control-plane commands and typed status models.
3. Build the Tauri desktop shell and a real host overview dashboard.
4. Connect lifecycle, workload, network, security, and earnings views to backend services one by one.
5. Add explicit role selection and separation, then connect tenant views to owner-controlled services. Test that tenant-only startup never launches a host, and that host-role commands cannot access tenant secrets or exercise tenant authority.
6. Produce signed Windows installer and Linux packages; add OS-specific integration tests.

The existing host desktop prototype is the starting point. The unified role shell, tenant backend integration, mobile pairing, and role isolation are not complete. Mobile is a separate optional remote-monitoring client for both roles; its transport and authorization will be designed separately.