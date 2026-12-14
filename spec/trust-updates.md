# Trust updates

DADE does not require a permanent online revocation service.

A verifier works with the newest signed trust state it has actually received.

If a machine stays offline forever, it cannot learn about a later compromise or lost device. DADE does not pretend otherwise.

## Snapshot model

DADE 1 uses signed trust snapshots instead of unsigned blocklists or mandatory online checks.

A snapshot describes the current trust state for one authority domain and carries a monotonically increasing sequence number.

There are two public trust domains in this draft:

- owner trust, signed by the owner anchor
- issuer trust, signed by the issuer root

A verifier that has securely remembered sequence 12 must reject a snapshot with sequence 11.

A sequence identifies exactly one authenticated snapshot payload within its authority domain. A verifier that persists a high-water mark MUST persist the SHA-256 digest of the deterministic signed payload with that sequence, atomically. It MUST reject a different payload at the same sequence and MUST NOT replace the remembered state. Re-signing identical payload bytes is permitted; the signature bytes themselves are not the snapshot identity. Domain identity and sequence are verified before advancing the mark. A legacy sequence-only mark may be upgraded by accepting a valid snapshot at or above that sequence; this cannot retrospectively establish which payload was originally accepted.

The owner and issuer MUST publish cumulative revocation information, never reuse sequence numbers for different payloads, and never relax an existing compromise cutoff through an ordinary snapshot update. A verifier with the preceding authenticated payload MUST reject such regressions. A high-water digest alone detects same-sequence equivocation, not a higher-sequence revocation regression. The verifier MUST retain the previously accepted authenticated payload or equivalent authenticated cumulative state. It MUST persist the replacement before advancing the protected high-water mark and verify the retained payload against that mark before accepting a newer sequence. If retained history is missing or altered, the update fails closed until the matching signed history is restored. An identical current payload may reconstruct its own missing archive. This repair may occur entirely offline; no central service is required. The native retail provider uses a digest-addressed local archive and OS credential-store mark; the reference API accepts the prior signed snapshot from its trusted persistence caller. These are not hardware monotonic counters. Complete platform-state deletion or rollback remains outside the guarantee. Legacy sequence-only records have no authenticated prior payload and must be migrated with this limitation disclosed. Older providers unable to read the new protected-state record fail closed; release migrations must be tested.

A verifier that has never seen sequence 12 cannot know that it exists while offline.

## Owner trust snapshot

An owner trust snapshot is signed by the owner anchor.

It contains:

1. snapshot version
2. owner ID
3. sequence number
4. issued time
5. revoked controller entries

Each revoked controller entry contains:

1. controller ID
2. revoked time

Once a verifier accepts a snapshot that lists a controller as revoked, any ownership chain through that controller must fail.

This is deliberately strong revocation. Devices that were authorized through that controller must be authorized again through a controller that is still trusted.

Revoking a controller does not change the owner ID and does not rewrite any deeds.

## Issuer trust snapshot

An issuer trust snapshot is signed by the issuer root.

It contains:

1. snapshot version
2. issuer ID
3. sequence number
4. issued time
5. signing-key revocation entries

Each signing-key revocation entry contains:

1. signing key ID
2. reject-from time

A deed signed by that key is rejected when its `issued_at` value is equal to or later than the reject-from time.

This cutoff supports preservation of historical deeds only if their issuance time is independently established. A compromised signing key can sign arbitrary issuance timestamps; the deed's own signed timestamp is not independent evidence of pre-compromise issuance. A production policy MUST NOT claim that a partial cutoff alone prevents forgery. If no independently authenticated issuance evidence is available, a confirmed compromise MUST use a zero cutoff (or explicitly quarantine the affected key pending recovery). A future profile may define independently authenticated issuance receipts or checkpoints; it must not require permanent owners to contact a live service on every launch. The current cutoff verifier is a draft mechanism, not a complete compromise-recovery design.

If the whole signing key must be treated as untrusted, the reject-from value can be zero.

Routine key rotation is not revocation. A normally retired signing key can continue to verify old deeds that were issued inside its signing credential window.

## Sequence numbers

Sequence numbers start at zero or greater and increase whenever a new trust snapshot replaces an older one.

A verifier should securely remember the highest accepted sequence number for each trust domain where the platform makes that possible.

Examples include hardware-backed secure storage, TPM state, Secure Enclave related application state, or another rollback-resistant local mechanism.

The DADE protocol does not require one specific hardware feature.

Without rollback-resistant storage, a verifier can still validate signatures but cannot always tell whether local trust state was rolled back to an older signed snapshot.

## Distribution

Trust snapshots are portable signed objects.

They can arrive through:

- a game or application update
- a store update
- an operating system update
- a DADE-compatible wallet
- direct device-to-device sync
- removable media
- a publisher or issuer download
- a Pajic service

Pajic is not required to be the only distributor.

The signature, not the transport, establishes authenticity.

## Offline behavior

No trust snapshot has an expiry time that forces a permanent owner back online just to keep using owned content.

A verifier uses the newest valid snapshot it knows about.

If no newer snapshot is available, normal offline use continues under the last known trusted state.

This is a deliberate ownership property, not a networking bug.

## Recovery

After recovery, the same owner anchor can publish a newer owner trust snapshot that revokes a lost controller.

Devices that receive that newer snapshot will reject the lost controller.

Devices that remain permanently offline with older trust state may continue accepting it until they receive a newer snapshot.

## Not ownership transfer

Trust updates are not the sale, gift, lending, or transfer mechanism.

They deal with compromised trust relationships inside the existing ownership state.

The transfer design remains separate and behind the DADE IP review gate.
