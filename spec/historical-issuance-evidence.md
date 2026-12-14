# Historical issuance evidence — experimental profile

This proposal addresses the inability of a compromised routine signing key to prove historical issuance using its own timestamp. It does not change the default revocation path and is not a production conformance profile.

## Trust model

An independently authenticated witness observes a verified, committed deed and signs evidence using a key separate from the routine deed signer. The relying policy independently authenticates the witness key, its issuer scope, operating time source and compromise policy. A witness must not certify an arbitrary backdated timestamp supplied by the routine signer or its client. Independent administrative/key custody and a durable observation record are necessary. Witness keys and trust policies may be operated by independent issuers or other trusted parties; no Pajic service is mandatory.

The reference profile signs one bounded deterministic COSE_Sign1 object. Its payload labels are:

| Label | Meaning |
|---|---|
| 1 | Domain: DADE1-ISSUANCE-EVIDENCE |
| 2 | Authenticated issuer ID (16 bytes) |
| 3 | SHA-256 of the canonical routine signing public COSE_Key (32 bytes) |
| 4 | Deed ID (16 bytes) |
| 5 | SHA-256 of the exact signed deed bytes (32 bytes) |
| 6 | Independently observed UTC timestamp (uint64) |

A verifier must validate the ordinary issuer and deed signature chain and the independent witness signature, all bindings, and the interval deed.issued_at <= witnessed_at < authenticated reject_from. A zero cutoff means full key rejection and is never overridden by this profile. Exact signed deed bytes and evidence must be archived together; re-signing or modifying the wrapper requires new evidence. A later observation cannot prove earlier existence. An old deed with no independent historical evidence may need explicit quarantine or reissuance after compromise.

The profile is offline-verifiable once the relying policy, proof material and authenticated revocation state are available. It cannot learn about new events while disconnected, cannot prove the witness's clock/custody from a signature alone, and is not a substitute for ordinary owner/device/rights verification. The current prototype is isolated from default launch decisions. Before activation: independent cryptographic review, authenticated witness credential and revocation profile, trusted issuance observation and durable logging, cross-language implementation, compromise drills and migration policy.
