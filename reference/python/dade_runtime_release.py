"""Experimental signed runtime release contract; not an installer.

The updater's trusted release key and protected high-water state must be
supplied by the host, not by the untrusted release or its download source.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import hmac
import re

import cbor2

from dade_identity import verify_signed_map, public_key_to_cose
from dade_lease import sign_map, require, uint
from dade_wire import integer_labels

DOMAIN = "DADE1-RUNTIME-RELEASE"
MAX_MANIFEST = 4096
MAX_ARTIFACT = 128 * 1024 * 1024
TARGETS = {"macos-arm64", "windows-x64"}
CHANNELS = {"stable", "beta", "alpha"}
VERSION = re.compile(r"[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}(?:-(?:alpha|beta)\.[0-9]{1,8})?\Z")


@dataclass(frozen=True)
class Release:
    sequence: int
    version: str
    target: str
    channel: str
    abi: int
    artifact_size: int
    artifact_digest: bytes
    payload_digest: bytes


def _parse(payload):
    require(integer_labels(payload) and set(payload) == set(range(1, 10)), "invalid runtime manifest fields")
    require(payload[1] == DOMAIN, "wrong runtime release domain")
    seq, version, target, channel, abi, size, digest = (payload[i] for i in range(2, 9))
    require(uint(seq) and seq > 0 and uint(abi) and abi > 0, "invalid release sequence or ABI")
    require(isinstance(version, str) and VERSION.fullmatch(version) is not None, "invalid display version")
    require(isinstance(target, str) and target in TARGETS, "unsupported runtime target")
    require(isinstance(channel, str) and channel in CHANNELS, "unsupported runtime channel")
    require((channel == "stable" and "-" not in version) or
            (channel != "stable" and f"-{channel}." in version), "version/channel mismatch")
    require(uint(size) and 0 < size <= MAX_ARTIFACT, "invalid runtime artifact size")
    require(isinstance(digest, bytes) and len(digest) == 32, "invalid artifact digest")
    require(isinstance(payload[9], bytes) and len(payload[9]) == 32, "invalid release key binding")
    return Release(seq, version, target, channel, abi, size, digest,
                   sha256(cbor2.dumps(dict(payload), canonical=True)).digest())


def release_key_digest(public_key):
    return sha256(cbor2.dumps(public_key_to_cose(public_key), canonical=True)).digest()


def sign_release(artifact, public_key, sign_release_key, *, sequence, version, target, channel, abi):
    require(isinstance(artifact, bytes) and 0 < len(artifact) <= MAX_ARTIFACT, "invalid runtime artifact size")
    payload = {1: DOMAIN, 2: sequence, 3: version, 4: target, 5: channel, 6: abi,
               7: len(artifact), 8: sha256(artifact).digest(), 9: release_key_digest(public_key)}
    _parse(payload)
    return sign_map(payload, public_key, sign_release_key)


def verify_release(manifest, artifact, pinned_release_key, *, target, channel, supported_abis,
                   minimum_sequence=0, minimum_digest=None):
    require(isinstance(manifest, bytes) and 0 < len(manifest) <= MAX_MANIFEST, "invalid runtime manifest size")
    require(isinstance(artifact, bytes) and 0 < len(artifact) <= MAX_ARTIFACT, "invalid runtime artifact size")
    require(uint(minimum_sequence), "invalid protected release floor")
    require((minimum_sequence == 0 and minimum_digest is None) or
            (minimum_sequence > 0 and isinstance(minimum_digest, bytes) and len(minimum_digest) == 32),
            "incomplete protected release floor")
    payload = verify_signed_map(manifest, pinned_release_key)
    release = _parse(payload)
    require(hmac.compare_digest(payload[9], release_key_digest(pinned_release_key)), "wrong release key binding")
    require(release.target == target and release.channel == channel, "runtime target or channel mismatch")
    require(release.abi in supported_abis, "incompatible runtime ABI")
    require(release.sequence >= minimum_sequence, "runtime downgrade denied")
    if release.sequence == minimum_sequence:
        require(hmac.compare_digest(release.payload_digest, minimum_digest), "conflicting release at same sequence")
    require(len(artifact) == release.artifact_size and
            hmac.compare_digest(sha256(artifact).digest(), release.artifact_digest), "runtime artifact integrity failure")
    return release
