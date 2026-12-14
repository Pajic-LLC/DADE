# Independently updatable DADE runtime — draft

Applications SHOULD be able to consume independently versioned DADE providers, but the trusted updater and loader must remain part of the authenticated host or platform installation. A provider update is never an online prerequisite for using a valid permanent deed.

## Trust boundary

Runtime release-signing authority is distinct from deed issuer, owner, controller and device authorities. A product pins its approved runtime publisher keys and channels using authenticated configuration. An arbitrary third-party issuer cannot update the runtime. Release-key rotation and revocation must be independently authenticated, with an offline recovery path; they are not defined by the initial manifest prototype.

Use platform-authenticated code distribution as well as the signed DADE manifest. Host products must verify the manifest and artifact before installation or loading, enforce target, architecture, ABI, approved publisher and channel, and never accept library paths from untrusted release metadata. The installer must stream into bounded private staging, avoid symbolic links and reparse points, verify exact bytes after staging, and prevent replacement between verification and loading. A compromised local administrator is outside the guarantees of ordinary OS-protected local state.

## Initial manifest

The portable deterministic COSE_Sign1 manifest is limited to 4096 bytes. Its ES256 payload uses integer labels:

| Label | Meaning |
|---|---|
| 1 | DADE1-RUNTIME-RELEASE |
| 2 | Positive monotonically increasing uint64 release sequence |
| 3 | Display version |
| 4 | Runtime target (macos-arm64 or windows-x64) |
| 5 | Approved stable, beta or alpha channel |
| 6 | Positive uint64 host ABI version |
| 7 | Exact artifact size, at most 128 MiB |
| 8 | SHA-256 of exact artifact bytes |
| 9 | SHA-256 of deterministic release public COSE_Key |

The initial artifact is a single provider binary. Multi-file packages and platform signing/installer metadata require a separately reviewed profile. The reference verifier does not load or install binaries, or authenticate the supplied publisher key by itself. Sequence is the security ordering; display version is not.

## Update and crash behavior

The authenticated updater MUST keep sequence and canonical payload digest together in protected state, scoped to its approved publisher, target and channel. Reject a lower sequence or conflicting manifest at the accepted sequence; permit identical re-signing. A missing previously established floor must enter explicit recovery, not silently reset. Channel switching requires an authenticated policy transition preserving a global security floor; per-channel counters alone do not prevent downgrades.

Stage side by side, check the ABI and all required symbols without activating untrusted code, verify the platform signature, and coordinate host shutdown/restart. Publish the verified artifact before advancing the durable floor; maintain a crash-consistent transaction journal. On interruption, resume only a verified candidate, or retain a previously permitted build if no floor was advanced. Never roll back below the protected floor. An explicit recovery package may restore functionality at a permitted sequence. Test real process death and physical power loss before rollout.

On macOS, a product must respect code signing, hardened runtime, library validation and notarization; if independent replacement cannot comply, use a signed product update or a separately signed service. On Windows, require Authenticode and secure installation ACLs and library search paths. Do not weaken platform protections to enable independent updates.

## Offline ownership and host compatibility

Preserve existing deed and owner formats, trust-state continuity and local device authorization. Optional update checks and portable signed offline update bundles are independent of the permanent ownership decision. A disconnected valid installation can continue to verify permanent deeds; temporary access remains governed by its separate time and renewal profile. A runtime updater must never delete ownership artifacts or reissue ownership as a side effect of installation. ABI incompatibility must be handled by a product update, not an unsafe fallback.

Before deployment, require independently reviewed release-key management, manifest format, downgrade policy, native loader and installer implementation, platform signing, crash-safe protected state, and Chomp/VICE integration tests. The Python prototype is an isolated conformance reference, not a production updater.
