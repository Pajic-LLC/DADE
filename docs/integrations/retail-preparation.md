# Retail integration preparation (DADE 1 draft)

This is a development interface, not a production security certification.

## Host contract

- Use `dade_verify_retail_v1` for new desktop integrations. The host selects an absolute per-user DADE store path and pins the 16-byte issuer identifier (32 hexadecimal characters) and asset identifier in authenticated shipping metadata. Never derive these from the deed or a mutable sidecar. Treat code 0 as allowed; any other value denies protected operations.
- Hardware-backed signing is required by this strict API; no file-key fallback. The legacy VICE ABI remains available for reference fixtures, not retail enforcement. Existing platform signers require physical Secure Enclave/TPM enrollment and testing.
- Do not ship test roots or signing credentials; keep issuer signing keys in managed non-exportable key storage. Sign installers and updates, verify dependency provenance, and bind the host identity and platform to the shipping build.
- The local verifier rejects deeds which explicitly disallow offline core use; partial offline rights do not authorize service-dependent operations. Permanent offline use needs no periodic server request. Retain the latest authenticated trust snapshot; missing snapshots after a remembered sequence now fail closed. Plain filesystem sequence state is not rollback-resistant against deletion or restoration of the entire store.
- Fixed-time retail use now requires the separate device-bound signed lease API (`dade_verify_temporary_v1`). The reference issuer supports one-time redemption, device limits and renewal/revocation. The native verifier now preserves high-water marks in macOS Keychain or Windows Credential Manager, independently of the DADE filesystem, and serializes cooperating launches using a per-store file lock. Host-supplied protected sequence/time state is still required as an independent checkpoint. These OS stores are not hardware monotonic counters; restoring/deleting all trusted state or freezing the clock cannot be made impossible by local software. Local wall-clock checks cannot guarantee expiry on a hostile OS. A disconnected device cannot learn a remote revocation.
- License keys are one-time redemption credentials in the reference issuer, not ownership keys. Account linking stays optional. The offline two-way pairing reference now supports signed device requests, authenticated controller approval and response binding. The reference now also consumes pending requests transactionally and retains the completed authorization for crash recovery. A real mobile UI, native persistent pairing integration, HTTP activation/admin interfaces, production hardware rollback protection and recovery UI remain unimplemented.

## Release gates

1. Implement platform-protected trust high-water marks and time/lease handling; handle backup rollback and concurrency.
2. Controller/device validity windows now enforced in reference and native launch paths. Complete rights evaluation and trusted time/rollback handling remain open.
3. Validate physical macOS and Windows hardware enrollment and cross-device offline pairing; test reinstall and recovery without the issuer.
4. Implement an independently reviewed issuer/activation service, redemption replay protection and signed lease renewal; test revoked, expired and copied credentials.
5. Freeze an application-neutral SDK contract, package signed libraries, complete independent security and legal/IP review. Transfer/gifting/lending remain behind their existing roadmap gates.

No protocol conformance or production readiness is claimed.
### Protected state and physical validation

Retail verification fails closed on credential-store errors; the development VICE ABI remains separate. Use a canonical per-user store and prevent alternate paths for cooperating launches. The credential-store adapters are subject to real-device validation, including account migration, Keychain access controls, TPM enrollment, lock contention, missing snapshots and restoring stale DADE state. An offline temporary lease is a bounded authorization, not an immediate revocation guarantee. Do not market it as tamper-proof.
