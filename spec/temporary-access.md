# Temporary access verification boundary

Draft security requirements for the existing temporary beta lease mechanism; not a frozen profile and not a transfer or lending protocol.

Temporary access is not permanent digital ownership. A verifier MUST NOT apply a lease expiry, renewal requirement or clock high-water mark to a valid permanent offline deed.

A temporary lease is an ES256 signed object with domain DADE1-TEMPORARY-LEASE. A relying application MUST verify the issuer root and authorized signing credential, fixed-time deed, owner and device authorization, and fresh proof of device possession. The lease MUST bind the authenticated issuer, deed, owner, device and asset. Its issue time MUST be no earlier than the deed's issue time, and within the lease signing credential validity window. Its expiration MUST be no later than the deed expiry and the lease signing credential expiry. The interval is half-open: issuance <= now < expiry. The duration MUST NOT exceed fourteen days. Identifiers are 16-byte strings, sequence and timestamps are uint64, and sequence is nonzero. A lease ID is a 16-byte string.

Known signing-key revocations MUST apply to both the deed and the lease. A temporary lease cannot add rights absent from the deed. A relying verifier MUST reject decreasing sequence or time values relative to authenticated protected state. It MUST reject conflicting authenticated payloads at an already accepted sequence (re-signing identical payloads is permitted). The latter requirement still needs native protected-state enforcement and cross-language regression coverage.

A clock high-water mark is not a trusted clock: it cannot prove time advanced during an offline interval. A user with full control over the platform can potentially freeze or restore local clock/state. Retail temporary access must disclose these limitations; stronger enforcement requires an independently trustworthy time source or appropriately bounded online renewal. This must never change the permanent ownership profile.

The Python verify_lease function verifies the lease signature and the supplied authenticated bindings and time bounds. It does not itself establish issuer trust or persist high-water state. The native retail verifier composes additional trust and device checks. No implementation may claim conformance to this draft until its remaining state, time, and physical-device requirements have been validated.
