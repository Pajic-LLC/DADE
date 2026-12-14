"""Draft device-bound temporary access lease. Not a permanent ownership deed."""
from __future__ import annotations

import cbor2
from hashlib import sha256
from cryptography.hazmat.primitives.asymmetric import ec

from dade_identity import key_id, verify_signed_map
from dade_wire import integer_labels
from dade_verify import VerificationError

LEASE_DOMAIN = "DADE1-TEMPORARY-LEASE"
MAX_LEASE_SECONDS = 14 * 86400


def require(condition, message):
    if not condition:
        raise VerificationError(message)


def uint(value):
    return type(value) is int and 0 <= value < 2**64


def sign_map(payload, public_key, sign_es256):
    """sign_es256 accepts the canonical COSE Sig_structure and returns raw r||s.

    The caller can use a remote HSM/KMS; no private issuer key is required here.
    Verify the result before returning it to catch signer/configuration failures.
    """
    header = cbor2.dumps({1: -7, 4: key_id(public_key)}, canonical=True)
    body = cbor2.dumps(payload, canonical=True)
    message = cbor2.dumps(["Signature1", header, b"", body], canonical=True)
    signature = sign_es256(message)
    require(isinstance(signature, bytes) and len(signature) == 64, "invalid signer result")
    raw = cbor2.dumps(cbor2.CBORTag(18, [header, {}, body, signature]), canonical=True)
    verify_signed_map(raw, public_key)
    return raw


def verify_lease(raw, signing_key, *, issuer, deed, owner, device, asset,
                 now, minimum_sequence=0, last_seen_time=0, deed_issued_at, deed_until,
                 valid_from, valid_until, minimum_digest=None):
    require(isinstance(raw, bytes) and len(raw) <= 4096, "invalid lease size")
    payload = verify_signed_map(raw, signing_key)
    require(integer_labels(payload) and set(payload) == set(range(1, 11)), "invalid lease fields")
    require(payload[1] == LEASE_DOMAIN, "wrong lease domain")
    require(all(isinstance(x, bytes) and len(x) == 16 for x in (issuer, deed, owner, device)), "invalid lease identity")
    require(isinstance(asset, str) and 0 < len(asset.encode("utf-8")) <= 255, "invalid lease asset")
    require(payload[2] == issuer and payload[3] == deed and payload[4] == owner
            and payload[5] == device and payload[6] == asset, "lease binding mismatch")
    issued, expires, sequence = payload[7], payload[8], payload[9]
    require(all(uint(x) for x in (issued, expires, sequence, now, minimum_sequence,
                                  last_seen_time, deed_issued_at, deed_until, valid_from, valid_until)),
            "invalid lease time or sequence")
    require(isinstance(payload[10], bytes) and len(payload[10]) == 16, "invalid lease ID")
    require(0 < sequence and sequence >= minimum_sequence, "lease sequence rollback")
    require(now >= last_seen_time, "local clock rollback")
    if minimum_digest is not None:
        require(isinstance(minimum_digest, bytes) and len(minimum_digest) == 32 and minimum_sequence > 0,
                "invalid remembered lease digest")
        if sequence == minimum_sequence:
            require(lease_payload_digest(payload) == minimum_digest, "conflicting authenticated lease")
    require(valid_from <= issued <= valid_until, "lease signing credential not valid at issuance")
    require(deed_issued_at <= issued, "lease precedes deed issuance")
    require(issued <= now < expires <= min(deed_until, valid_until), "lease expired or not active")
    require(0 < expires - issued <= MAX_LEASE_SECONDS, "lease duration invalid")
    return payload


def lease_payload_digest(payload):
    return sha256(cbor2.dumps(dict(payload), canonical=True)).digest()
