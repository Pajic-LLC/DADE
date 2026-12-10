# DADE retail readiness: release gate record

This checklist applies to Chomp or another first-party pilot. It does not freeze the DADE 1 protocol or authorize third-party commercial distribution.

| Gate | Evidence / status |
| --- | --- |
| Permanent offline deed and controller/device verification | Reference and native implementation; existing conformance fixtures |
| Retail issuer pin and hardware-backed signer policy | Implemented in the retail verifier; physical hardware validation outstanding |
| Temporary access | Reference transactional issuer, signed lease and native verifier; no deployed issuer or activation endpoint |
| One-time QR approval | Reference signed request, controller approval, response binding and transactional pending request consumption; no shipped mobile app |
| Protected state | Native Keychain/Credential Manager implementation; physical device tests and full-state rollback policy outstanding |
| Mobile Face ID | Requires installed app, controller enrollment, secure key access controls and real-device tests |
| Recovery | Existing encrypted recovery bundle reference; user-facing backup/import and restore test outstanding |
| Release artifacts | Native API/header; signed SDK installers, provenance and distribution pipeline outstanding |
| Independent review | Not completed |
| Legal/IP | Existing Stage B release gate remains open |

## Mandatory verification before a tester-facing rollout

- Mac and Windows physical enrollment, offline launch, key mismatch, missing credentials, revoked controller, signed trust update, archived reinstall.
- Test one-time invitation redemption, renewal, device-limit races, revocation, outage and expired lease without damaging users' documents.
- Reject mismatched QR request/response, unknown controller, old challenge, duplicate completion and biometric cancellation.
- Restore a stale DADE data directory with OS credential state intact and verify denial. Full credential-store rollback and clock freezing are outside the guarantee of software-only persistence. If reliable protected time cannot be established, use online renewal/verification for temporary access.
- Configure authenticated administration, rate limiting, database backup, managed production signing keys, rotation and audit logs. Never use fixture keys.
- Establish explicit first-party beta terms and independent security review.

Permanent offline ownership must remain independent of temporary lease renewal.
Transfer, gifting, resale and lending remain subject to their existing roadmap and intellectual-property gates.
