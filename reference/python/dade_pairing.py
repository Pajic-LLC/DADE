"""Reference two-way offline pairing; transport may be QR or local channel.

The phone app must authenticate the human before invoking approve; this module
does not claim biometric authentication or supply a mobile UI. Pairing requests
must be held in pending state on the requesting device and consumed exactly once.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
from collections.abc import Mapping
import cbor2

from dade_identity import (public_key_to_cose, cose_to_public_key, device_id,
    owner_id, verify_signed_map, verify_controller_credential, verify_device_authorization)
from dade_lease import require, uint, sign_map
from dade_wire import decode_deterministic

REQUEST = "DADE1-PAIR-REQUEST"
RESPONSE = "DADE1-PAIR-RESPONSE"
MAX_QR_BYTES = 2800
MAX_WINDOW = 300

def encode_qr(raw, kind):
    require(kind in ("request","response") and isinstance(raw,bytes), "invalid pairing QR")
    text = "dade1:" + kind + ":" + base64.urlsafe_b64encode(raw).decode().rstrip("=")
    require(len(text) <= MAX_QR_BYTES, "pairing QR exceeds size limit")
    return text

def decode_qr(text, kind):
    prefix = "dade1:" + kind + ":"
    require(kind in ("request","response") and isinstance(text,str)
            and len(text) <= MAX_QR_BYTES and text.startswith(prefix), "invalid pairing QR")
    encoded=text[len(prefix):]
    try:
        raw=base64.b64decode(encoded+"="*(-len(encoded)%4),altchars=b"-_",validate=True)
    except (ValueError,TypeError) as exc:
        from dade_verify import VerificationError
        raise VerificationError("invalid pairing QR encoding") from exc
    require(encode_qr(raw,kind)==text,"noncanonical pairing QR")
    return raw

def make_request(device_key, sign_device, expected_owner, now, label):
    require(isinstance(expected_owner,bytes) and len(expected_owner)==16,"invalid owner ID")
    require(uint(now) and now <= 2**64-1-MAX_WINDOW,"invalid request time")
    require(isinstance(label,str) and 0 < len(label.encode()) <= 64 and label.isprintable(),"invalid device label")
    payload={1:REQUEST,2:expected_owner,3:public_key_to_cose(device_key),4:secrets.token_bytes(32),
             5:now,6:now+MAX_WINDOW,7:label}
    return sign_map(payload,device_key,sign_device)

def read_request(raw, now):
    require(isinstance(raw,bytes) and len(raw)<=2048,"invalid request size")
    # Extract only the candidate public key. Trust nothing until signature verification.
    try:
        outer=decode_deterministic(raw, signed_wrapper=True)
        payload=decode_deterministic(outer.value[2])
        public=cose_to_public_key(payload[3])
    except Exception as exc:
        from dade_verify import VerificationError
        raise VerificationError("invalid pairing request") from exc
    p=verify_signed_map(raw,public)
    require(set(p)==set(range(1,8)) and p[1]==REQUEST,"invalid request fields")
    require(isinstance(p[2],bytes) and len(p[2])==16 and isinstance(p[4],bytes) and len(p[4])==32,
            "invalid owner or challenge")
    require(all(uint(x) for x in (p[5],p[6],now)) and p[5]<=now<p[6]
            and 0<p[6]-p[5]<=MAX_WINDOW,"pairing request expired")
    require(isinstance(p[7],str) and 0<len(p[7].encode())<=64 and p[7].isprintable(),"invalid device label")
    return p,public

def approve(raw, anchor_key, controller_credential, sign_controller, now, *, authenticated):
    require(authenticated is True,"local owner approval required")
    request,device_key=read_request(raw,now)
    owner=owner_id(anchor_key)
    require(request[2]==owner,"pairing owner mismatch")
    controller,key=verify_controller_credential(controller_credential,anchor_key,owner)
    require(1 in controller[6] and controller[7]<=now<=controller.get(8,now),"controller cannot approve")
    authorization=sign_map({1:1,2:secrets.token_bytes(16),3:owner,4:controller[4],
        5:device_id(device_key),6:public_key_to_cose(device_key),7:[1],8:now},
        key,sign_controller)
    return sign_map({1:RESPONSE,2:hashlib.sha256(raw).digest(),3:authorization,4:now},key,sign_controller)

def accept(raw_request, raw_response, anchor_key, controller_credential, now):
    request,device_key=read_request(raw_request,now)
    owner=owner_id(anchor_key)
    require(request[2]==owner,"pairing owner mismatch")
    controller,key=verify_controller_credential(controller_credential,anchor_key,owner)
    require(1 in controller[6] and controller[7]<=now<=controller.get(8,now),"controller cannot approve")
    p=verify_signed_map(raw_response,key)
    require(set(p)=={1,2,3,4} and p[1]==RESPONSE and p[2]==hashlib.sha256(raw_request).digest(),
            "pairing response does not match pending request")
    require(uint(p[4]) and request[5]<=p[4]<=now<request[6],"response expired")
    authorization,key2=verify_device_authorization(p[3],key,owner,controller[4])
    require(device_id(key2)==device_id(device_key) and authorization[7]==[1]
            and authorization[8]==p[4],"pairing authorization mismatch")
    require(authorization[8] >= controller[7] and now <= authorization.get(9,now),
            "pairing authorization outside validity window")
    return p[3]


class PendingPairings:
    """Transactional one-use request inbox on the requesting device.

    Transport/GUI code must use this instead of accepting an arbitrary request
    supplied by a QR response. Its database belongs in the protected local
    profile, and completed authorizations can be recovered after a UI crash.
    """
    def __init__(self, database):
        import sqlite3
        self.db = sqlite3.connect(database, isolation_level=None, timeout=10)
        self.db.execute("CREATE TABLE IF NOT EXISTS pending_pairings (id BLOB PRIMARY KEY, request BLOB NOT NULL, expires INTEGER NOT NULL, authorization BLOB)")

    def remember(self, request, now):
        p,_=read_request(request,now)
        identifier=hashlib.sha256(request).digest()
        self.db.execute("INSERT INTO pending_pairings(id,request,expires) VALUES(?,?,?)",
                        (identifier,request,p[6]))
        return identifier

    def complete(self, identifier, response, anchor_key, controller_credential, now):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row=self.db.execute("SELECT request,expires,authorization FROM pending_pairings WHERE id=?",
                                (identifier,)).fetchone()
            require(row is not None and row[2] is None and now<row[1],"no active pending pairing")
            authorization=accept(row[0],response,anchor_key,controller_credential,now)
            self.db.execute("UPDATE pending_pairings SET authorization=? WHERE id=?",
                            (authorization,identifier))
            self.db.execute("COMMIT")
            return authorization
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def completed_authorization(self, identifier):
        row=self.db.execute("SELECT authorization FROM pending_pairings WHERE id=?",(identifier,)).fetchone()
        return None if row is None else row[0]

    def purge_expired(self, now):
        self.db.execute("DELETE FROM pending_pairings WHERE expires<=? AND authorization IS NULL",(now,))
