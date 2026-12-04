# Windows confidential-guest attestation integration

## Supported environment boundary

Windows 10/11 or Windows Server on ordinary bare-metal hardware can run the DecentralHost node and desktop console. That does not imply the machine is an AMD SEV-SNP or Intel TDX confidential guest. TPM 2.0, Secure Boot, VBS, and Measured Boot are useful device-health signals but are not interchangeable with CPU TEE evidence.

Windows inside a supported confidential VM can produce AMD SEV-SNP or Intel TDX attestation evidence. Azure's current confidential-computing samples document a Windows `attest.exe` binary distributed in `attest-win.zip`, with separate SNP and TDX configurations. The documented guest matrix includes Windows Server and Windows 11 confidential VMs.

## Candidate Windows collection adapter

1. Resolve an explicitly configured, pinned `attest.exe` binary. Do not download an unpinned `latest` release during a production handshake.
2. Select a platform configuration from the guest's configured confidential-VM profile. Do not trust a caller-supplied platform name as evidence.
3. Generate a fresh per-challenge user claim containing the nonce and peer binding. The public sample configuration demonstrates `claims.user-claims.nonce`; the exact TDX config and report-data mapping must be validated against the pinned tool release before implementation.
4. Invoke the tool without a shell, enforce a strict timeout and output-size limit, and capture its signed JWT output.
5. Treat the JWT as untrusted evidence until the DecentralHost verifier validates its signature using the MAA issuer's JWKS, issuer, audience, expiry/not-before, expected TEE type, compliance claims, and the exact challenge payload.
6. The verifier must reject missing, duplicated, stale, malformed, or mismatched claims. A successful child-process exit code alone is never sufficient.

## Trust model

The Azure MAA route is a remote-verifier option, not a fully independent local verifier. If DecentralHost accepts MAA-issued JWTs, the trust policy must explicitly name the MAA issuer and its signing-key trust. Keep the local vendor-quote verification path as a separate option so deployments can choose an independent verifier where the platform exposes raw quotes.

## Required tests before enabling Windows Required policy

- Valid SNP JWT and valid TDX JWT from pinned fixtures.
- Invalid JWT signature, unknown `kid`, untrusted issuer, wrong audience, expired token, future `nbf`.
- Wrong TEE type, non-compliant status, missing report data, wrong nonce, wrong peer binding.
- MAA endpoint timeout, malformed output, oversized output, executable missing, tool timeout.
- Hardware-in-the-loop tests on Windows SNP and Windows TDX confidential guests.

Until these tests and the verifier are implemented, Windows node hosting and the desktop console remain available, but `required` TEE admission must fail closed on Windows.