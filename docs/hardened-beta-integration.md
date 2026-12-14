# Hardened provider beta integration

This document describes an integration candidate, not a published production release or DADE 1 certification.

## Candidate selection

Use the exact commit and corresponding successful Verify and Security checks. A candidate built from a pull request must not be treated as a signed runtime release. Artifact names identify the target and GitHub checkout commit; retain the source commit, run ID, SHA-256 binary hash and resolved lockfile. Do not fetch a moving branch in a product release pipeline.

## Product integration

- Bundle the correct platform provider and required platform-specific supporting components. Preserve the existing ABI and platform trust policy. The standalone provider does not implement independent installation or updates.
- Test with copies of the existing application state and previously issued deeds. Confirm offline launch, issuer pinning, hardware device proof, temporary lease expiration, protected state migration, and failure behavior. Never silently fall back to an older verifier or erase ownership state.
- A legacy state that has not recorded a payload digest has a limited migration guarantee. Once an authenticated digest is recorded, an older runtime that cannot read the new state must fail closed.
- Use the product's authenticated signed updater for this beta. Sign and notarize the product on macOS and sign Windows artifacts as appropriate. Do not disable library validation or alter platform security settings.

## Promotion gates

Before distributing a candidate to users: commit verified Cargo and platform Python dependency locks, rebuild with those locks, pass the updated advisory checks and all cross-language verification and fuzzing jobs, verify the packaged binary, and complete the host integration checks above. A successful CI artifact is not proof of release signing, physical hardware behavior, or independent security review.

Permanent purchase issuance, owner migration and independent runtime distribution remain separate release projects. The hardened verifier must not make permanent ownership depend on a live network service.
