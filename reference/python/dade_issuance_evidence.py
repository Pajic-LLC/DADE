"""Experimental offline evidence for historical deed issuance.

The witness key must be independently authenticated by the relying policy.
This is not integrated into the default compromise decision.
"""
from __future__ import annotations

from hashlib import sha256
import cbor2

from dade_identity import load_p256_public_key, public_key_to_cose, verify_signed_map
from dade_issuer import issuer_id, verify_signing_credential
from dade_verify import verify_deed
from dade_lease import require, uint, sign_map
from dade_wire import integer_labels

DOMAIN = "DADE1-ISSUANCE-EVIDENCE"


def key_digest(public_key):
    return sha256(cbor2.dumps(public_key_to_cose(public_key), canonical=True)).digest()


def _deed_context(raw, root_pem, credential_raw, witness_key, expected_issuer):
    from cryptography.hazmat.primitives import serialization
    root = load_p256_public_key(root_pem)
    require(isinstance(expected_issuer, bytes) and len(expected_issuer) == 16
            and issuer_id(root) == expected_issuer, "issuer policy mismatch")
    credential = verify_signing_credential(credential_raw, root, expected_issuer)
    signer = credential.signing_public_key
    require(key_digest(witness_key) != key_digest(signer), "witness must be independent of deed signing key")
    pem = signer.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    deed = verify_deed(raw, pem)
    require(deed.issuer_id == expected_issuer and credential.valid_from <= deed.issued_at <= credential.valid_until,
            "deed issuer or issuance window invalid")
    return deed, credential


def issue_evidence(raw, root_pem, credential_raw, witness_key, sign_witness,
                   *, expected_issuer, witnessed_at):
    """Witness only after independently checking committed issuance and trusted time.

    This helper validates the cryptographic input; its operator must implement
    durable observation and must never accept caller-asserted historical time.
    """
    deed, credential = _deed_context(raw, root_pem, credential_raw, witness_key, expected_issuer)
    require(uint(witnessed_at) and deed.issued_at <= witnessed_at, "invalid observation time")
    return sign_map({1: DOMAIN, 2: expected_issuer, 3: key_digest(credential.signing_public_key),
                     4: deed.deed_id, 5: sha256(raw).digest(), 6: witnessed_at},
                    witness_key, sign_witness)


def verify_historical_evidence(receipt, raw, root_pem, credential_raw, witness_key,
                               *, expected_issuer, reject_from):
    """Prove the exact deed existed before a cutoff supplied by trusted policy.

    Caller authenticates the witness key, its scope, its own compromise status,
    and the issuer cutoff independently. The deed still requires all ordinary
    owner/device/right checks.
    """
    require(isinstance(receipt, bytes) and 0 < len(receipt) <= 4096, "invalid evidence size")
    require(uint(reject_from) and reject_from > 0, "full revocation cannot be overridden")
    deed, credential = _deed_context(raw, root_pem, credential_raw, witness_key, expected_issuer)
    payload = verify_signed_map(receipt, witness_key)
    require(integer_labels(payload) and set(payload) == set(range(1, 7)), "invalid evidence fields")
    require(payload[1] == DOMAIN and payload[2] == expected_issuer
            and payload[3] == key_digest(credential.signing_public_key)
            and payload[4] == deed.deed_id and payload[5] == sha256(raw).digest(),
            "evidence binding mismatch")
    observed = payload[6]
    require(uint(observed) and deed.issued_at <= observed < reject_from, "evidence not established before cutoff")
    return observed
