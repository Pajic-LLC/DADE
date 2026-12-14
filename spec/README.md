# DADE 1 specification

This directory holds the technical DADE 1 specification work.

DADE 1 is a working draft. The core ownership verification path now exists in both the Python reference implementation and the native VICE provider, but the protocol is not frozen and some implementation details may stay private until Pajic finishes intellectual property review.

## Current drafts

- [Identifiers](identifiers.md)
- [Digital deed model](deed-model.md)
- [Rights model](rights.md)
- [Local verifier contract](verifier-contract.md)
- [Encoding and signature profile](encoding-profile.md)
- [DADE 1 deed wire format](wire-format.md)
- [DADE 1 CDDL schema](dade1.cddl)
- [DADE identity model](identity-model.md)
- [Identity credential formats](identity-credentials.md)
- [Personal device authorization](device-authorization.md)
- [Device proof](device-proof.md)
- [Issuer trust](issuer-trust.md)
- [Issuer signing credential](issuer-credential.md)
- [Recovery](recovery.md)
- [Recovery bundle schema](recovery.cddl)
- [Trust updates](trust-updates.md)
- [Trust update schema](trust-updates.cddl)
- [Application verification](application-verification.md)
- [Temporary access verification boundary](temporary-access.md)
- [Independently updatable DADE runtime (draft)](runtime-distribution.md)
- [Historical issuance evidence (experimental)](historical-issuance-evidence.md)
- [Security conformance and release gates](../docs/security-conformance.md)

The logical deed model and signed wire format have a working reference verifier.

The identity drafts define a separate owner anchor, controller keys, and personal device keys so a device can use owned content without becoming the owner or receiving the owner's main private key.

The issuer trust drafts separate a stable issuer root from routine deed signing keys. That allows signing-key rotation without changing the issuer identity or invalidating old deeds.

The recovery draft restores the same owner anchor from an encrypted portable backup. A successful recovery keeps the same owner ID and does not require deeds to be reissued.

The trust update draft adds signed owner and issuer trust snapshots. These let a verifier remember controller revocations and signing-key compromise cutoffs without requiring a live DADE service during normal use.

The application verification draft composes those layers into one local decision so a game can ask whether a device may use an asset without understanding the protocol internals.

The first technical profile uses deterministic CBOR, COSE_Sign1, and ES256. The wire-format draft proposes `.ddc` as the three-character portable deed extension. The recovery draft proposes `.drb` for an exported recovery bundle.

The reference work includes a complete offline test chain from issuer root to signing key to deed, then from deed to owner anchor to controller to personal device to a fresh launch proof. Recovery adds a separate path for restoring the same owner anchor when every normal controller is unavailable. Trust snapshots add portable signed updates for later compromise information. The application verifier turns those checks into one stable result for application code.

The native VICE provider implements the same decision boundary in Rust and uses Python-generated cross-language fixtures as a conformance oracle. Native CI currently covers macOS ARM64 and Windows x64.

The next hardening step is a retail-style VICE vertical slice. That work must bind the DADE asset ID into protected shipping metadata and move device signing to hardware-backed storage where the platform supports it.

These choices are still draft until broader implementation and security review prove them.

## Planned sections

The first complete draft is expected to define:

1. versioning
2. identifiers
3. digital deed structure
4. issuer identity and trust
5. owner identity
6. device authorization
7. ownership proof
8. offline verification
9. transfer
10. gifting
11. lending
12. recovery
13. rights and policy representation
14. key rotation
15. error handling
16. compatibility rules
17. security requirements
18. privacy requirements
19. test vectors
20. conformance requirements

## Design rule

A technical choice does not belong in the standard just because it is convenient for Pajic's first implementation.

DADE should separate the protocol from Pajic's hosted services so an existing deed can still be verified without needing a live Pajic API.

## Current status

No protocol version has been frozen.

The first encoding, signature, wire-format, identity, device, issuer-trust, recovery, trust-update, application-verification, and native VICE integration models are proposed, not final.

No production implementation should claim DADE 1 conformance yet.
