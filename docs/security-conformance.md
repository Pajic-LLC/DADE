# DADE security conformance and release gates

DADE 1 remains a working draft. A test passing on a synthetic key or emulator does not certify a shipping application or production issuer. Release owners must retain a commit-bound evidence record for each gate below.

## Automated gates

- Python reference, native macOS ARM64 and Windows x64 must pass on the same integrated commit.
- Cross-language positive and negative vectors must agree. Deterministic mutation corpus, authenticated payload mutation and truncation must run on every verifier change. Extend the corpus to coverage-guided fuzzing with sanitizer instrumentation and a persisted regression corpus; record actual execution duration and input count, never claim exhaustive coverage.
- Concurrent verification, monotonic sequence writes, same-sequence payload identity, cumulative revocations, clock rollback and migration from legacy protected records must be tested.
- Issuer transaction tests must cover rejected writes, signing errors, duplicate claims, concurrent claims, committed-but-lost replies and retry with fresh authenticated proof. The local reference and simulated DynamoDB tests do not substitute for live staging evidence. Production permanent purchase issuance has its own payment/claim idempotency gate.
- Audit dependencies and CI actions; commit resolved lockfiles, pin actions by reviewed full commit SHA, scan for known vulnerabilities, record build toolchain versions, verify dependency integrity, generate SBOM and sign release artifacts. Existing version pins alone do not establish reproducibility. No production secrets in fixtures or build logs.
- Review cryptographic object domain separation, strict type and length validation, and downgrade rejection. New signed profiles must have unambiguous object-type binding and independently authenticated key role. Do not silently change the signature input of already issued deeds.

## Platform and service gates

- Physical Secure Enclave and TPM key creation, use, non-exportability and failure modes; no silent file-key fallback in retail.
- Kill/restart and power-loss tests at each publication boundary (archive write, sync, credential-store update, sequence update, lease installation). Verify both old and new states remain recoverable or fail closed; verify missing/corrupted history can be restored offline. Test OS account, application upgrade and backup restoration. OS credential stores are not hardware monotonic counters.
- Temporary access needs independently trustworthy time or a bounded renewal policy. Clock high-water values alone cannot establish elapsed offline time. Permanent offline ownership must never inherit temporary access expiry.
- Archived permanent deed and installation must remain usable without Pajic, issuer or store network access; verify clean offline reinstall, second device and migration using retained authenticated materials.
- Production issuer signing-key custody, isolation, rotation and compromise drills. Partial compromise cutoffs require independently authenticated historical evidence. The experimental evidence module is not enabled in default decisions.
- Owner anchor loss and compromise are different. Recovery restores the same key and cannot invalidate stolen anchor copies. A separately reviewed, authorized identity migration/reissuance design and tests are required before claiming compromise recovery. Do not publish sensitive transfer/ownership migration IP without legal review.
- Independent implementation conformance and external cryptographic review; address findings before claiming final DADE 1 conformance.

## Cryptographic evolution

DADE must not silently reinterpret existing signatures or treat an unsupported algorithm as a supported one. Future profiles require explicit version/algorithm policy, authenticated migration, downgrade rejection and test vectors covering old/new interoperability. Post-quantum or hybrid signatures should be evaluated against reviewed standards and platform capabilities; no custom algorithms and no implication that the current ES256 profile is post-quantum secure. Archived deeds need a reviewed long-term preservation and migration policy before any algorithm retirement.

## Evidence reporting

Record exact commit, build artifact digest, environment and test results. Distinguish implementation, automated tests, physical tests, live staging tests and external review. Failed or missing required evidence blocks release certification, even when a subset of tests passes. Keep sensitive findings in the private reporting channel described in SECURITY.md.
