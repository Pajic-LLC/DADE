"""Transactional reference issuer for temporary beta access.

This is an internal service core, not a public HTTP server. Host must authenticate
administrative calls, rate-limit public endpoints, protect the database and use a
managed signing key. No test or development key may be used for production.
"""
from __future__ import annotations

import hashlib
import secrets
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass

from dade_identity import (load_p256_public_key, owner_id, verify_controller_credential,
    verify_device_authorization, verify_device_proof)
from dade_issuer import issuer_id, verify_signing_credential
from dade_lease import LEASE_DOMAIN, MAX_LEASE_SECONDS, require, sign_map

SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS grants (
 id BLOB PRIMARY KEY, code_hash BLOB UNIQUE NOT NULL, asset TEXT NOT NULL,
 platforms TEXT NOT NULL, ends INTEGER NOT NULL, max_devices INTEGER NOT NULL,
 terms BLOB NOT NULL, owner BLOB, revoked INTEGER NOT NULL DEFAULT 0,
 deed BLOB, deed_id BLOB, deed_credential BLOB, code_ends INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS account_grants (
 grant_id BLOB PRIMARY KEY REFERENCES grants(id), subject TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS account_grants_subject ON account_grants(subject);
CREATE TABLE IF NOT EXISTS devices (
 grant_id BLOB NOT NULL REFERENCES grants(id), device BLOB NOT NULL,
 sequence INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(grant_id, device)
);
CREATE TABLE IF NOT EXISTS account_device_deeds (
 grant_id BLOB NOT NULL, device BLOB NOT NULL, owner BLOB NOT NULL,
 deed BLOB NOT NULL, deed_id BLOB NOT NULL, deed_credential BLOB NOT NULL,
 PRIMARY KEY(grant_id,device), FOREIGN KEY(grant_id,device) REFERENCES devices(grant_id,device)
);
CREATE TABLE IF NOT EXISTS challenges (
 nonce BLOB PRIMARY KEY, grant_id BLOB NOT NULL REFERENCES grants(id),
 expires INTEGER NOT NULL
);
"""

@dataclass(frozen=True)
class Activation:
    grant_id: bytes
    deed: bytes
    signing_credential: bytes
    lease: bytes
    lease_signing_credential: bytes


class BetaIssuer:
    def __init__(self, database, root_pem, signing_credential, sign_es256, clock=time.time):
        self.db = sqlite3.connect(database, isolation_level=None, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.root = load_p256_public_key(root_pem)
        self.issuer = issuer_id(self.root)
        self.credential_raw = signing_credential
        self.credential = verify_signing_credential(signing_credential, self.root, self.issuer)
        self.signer = sign_es256
        self.clock = clock

    @contextmanager
    def transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def now(self):
        return int(self.clock())

    def sign(self, payload):
        return sign_map(payload, self.credential.signing_public_key, self.signer)

    def issue_invite(self, asset, platforms, ends, max_devices, terms_sha256,
                     redemption_seconds=7*86400, *, account_subject=None):
        now = self.now()
        require(isinstance(asset, str) and 0 < len(asset) <= 255 and asset.isascii()
                and asset[0].isalnum() and all(c.isalnum() or c in ".-_" for c in asset),
                "invalid asset ID")
        require(isinstance(platforms, (list, tuple)) and 0 < len(platforms) <= 2
                and set(platforms) <= {"macos", "windows"}
                and len(set(platforms)) == len(platforms), "invalid platforms")
        require(type(ends) is int and now < ends <= now+366*86400, "invalid grant expiry")
        require(type(max_devices) is int and 1 <= max_devices <= 10, "invalid device limit")
        require(isinstance(terms_sha256, bytes) and len(terms_sha256) == 32, "invalid terms hash")
        require(type(redemption_seconds) is int and 0 < redemption_seconds <= 30*86400,
                "invalid redemption duration")
        require(account_subject is None or (isinstance(account_subject,str) and 1<=len(account_subject)<=160 and account_subject.isascii()), "invalid account reference")
        code = secrets.token_urlsafe(32)
        grant = secrets.token_bytes(16)
        with self.transaction():
            if account_subject is not None:
                require(self.db.execute("SELECT 1 FROM account_grants a JOIN grants g ON g.id=a.grant_id WHERE a.subject=? AND g.asset=? AND g.revoked=0 AND g.ends>?",(account_subject,asset,now)).fetchone() is None,"account already has active access")
            self.db.execute("INSERT INTO grants(id,code_hash,asset,platforms,ends,max_devices,terms,code_ends) VALUES(?,?,?,?,?,?,?,?)",
                (grant, hashlib.sha256(code.encode()).digest(), asset, ",".join(platforms),
                 ends, max_devices, terms_sha256, min(ends,now+redemption_seconds)))
            if account_subject is not None:
                self.db.execute("INSERT INTO account_grants VALUES(?,?)",(grant,account_subject))
        return grant, code

    def challenge(self, grant_id):
        now = self.now()
        nonce = secrets.token_bytes(32)
        with self.transaction():
            row = self.db.execute("SELECT ends,revoked FROM grants WHERE id=?", (grant_id,)).fetchone()
            require(row is not None and not row["revoked"] and now < row["ends"], "grant unavailable")
            self.db.execute("DELETE FROM challenges WHERE expires<=?", (now,))
            self.db.execute("INSERT INTO challenges VALUES(?,?,?)", (nonce, grant_id, now+120))
        return nonce

    def activate(self, grant_id, nonce, anchor_pem, controller_raw, device_raw, proof,
                 *, code=None, platform, account_subject=None):
        """First activation consumes the code; later devices require the same owner
        chain and fresh proof. Each nonce is usable only for its original grant.
        """
        now = self.now()
        require(all(isinstance(x, bytes) and 0 < len(x) <= 65536
                    for x in (anchor_pem, controller_raw, device_raw, proof)), "oversized credentials")
        with self.transaction():
            row = self.db.execute("SELECT * FROM grants WHERE id=?", (grant_id,)).fetchone()
            require(row is not None and not row["revoked"] and now < row["ends"], "grant unavailable")
            require(platform in row["platforms"].split(","), "platform denied")
            challenge = self.db.execute("SELECT * FROM challenges WHERE nonce=? AND grant_id=?",
                                        (nonce,grant_id)).fetchone()
            require(challenge is not None and now < challenge["expires"], "challenge unavailable")
            require(self.credential.valid_from <= now < self.credential.valid_until, "issuer signing unavailable")
            anchor = load_p256_public_key(anchor_pem)
            owner = owner_id(anchor)
            controller, controller_key = verify_controller_credential(controller_raw,anchor,owner)
            require(1 in controller[6] and controller[7] <= now <= controller.get(8,now), "controller not active")
            device, device_key = verify_device_authorization(device_raw,controller_key,owner,controller[4])
            require(1 in device[7] and controller[7] <= device[8] <= now <= device.get(9,now),
                    "device not active")
            verify_device_proof(proof,device_key,nonce,row["asset"],1,owner,device[5])

            binding=self.db.execute("SELECT subject FROM account_grants WHERE grant_id=?",(grant_id,)).fetchone()
            enrolled=self.db.execute("SELECT * FROM devices WHERE grant_id=? AND device=?",(grant_id,device[5])).fetchone()
            if account_subject is not None:
                require(binding is not None and binding["subject"]==account_subject and code is None,"account grant mismatch")
            if enrolled is None:
                count=self.db.execute("SELECT COUNT(*) FROM devices WHERE grant_id=? AND revoked=0",(grant_id,)).fetchone()[0]
                require(count<row["max_devices"],"device limit reached")
                if binding is not None:
                    require(account_subject is not None,"account authentication required for a new device")
                self.db.execute("INSERT INTO devices(grant_id,device) VALUES(?,?)",(grant_id,device[5]))
                sequence=1
            else:
                require(not enrolled["revoked"],"device revoked")
                sequence=enrolled["sequence"]+1

            def new_deed():
                deed_id=secrets.token_bytes(16)
                rights={1:1,2:1,3:True,4:False,5:False,6:False,7:row["platforms"].split(","),8:row["ends"]}
                deed=self.sign({1:1,2:deed_id,3:row["asset"],4:self.issuer,5:owner,6:rights,7:now,8:row["terms"]})
                return deed,deed_id,self.credential_raw

            if binding is not None:
                require(code is None,"account grants do not accept invitation keys")
                existing=self.db.execute("SELECT * FROM account_device_deeds WHERE grant_id=? AND device=?",(grant_id,device[5])).fetchone()
                if existing is None:
                    require(account_subject is not None and enrolled is None,"account device authorization required")
                    deed,deed_id,deed_credential=new_deed()
                    self.db.execute("INSERT INTO account_device_deeds VALUES(?,?,?,?,?,?)",(grant_id,device[5],owner,deed,deed_id,deed_credential))
                    # For older admin clients, owner is only an activated-status marker.
                    self.db.execute("UPDATE grants SET owner=COALESCE(owner,?) WHERE id=?",(owner,grant_id))
                else:
                    require(existing["owner"]==owner,"account device owner mismatch")
                    deed,deed_id,deed_credential=existing["deed"],existing["deed_id"],existing["deed_credential"]
            elif row["owner"] is None:
                require(account_subject is None and now<row["code_ends"] and isinstance(code,str) and len(code)<=128
                        and secrets.compare_digest(hashlib.sha256(code.encode()).digest(),row["code_hash"]),"invalid redemption code")
                deed,deed_id,deed_credential=new_deed()
                self.db.execute("UPDATE grants SET owner=?,deed=?,deed_id=?,deed_credential=? WHERE id=?",(owner,deed,deed_id,deed_credential,grant_id))
            else:
                require(code is None and row["owner"]==owner,"grant belongs to another owner or code already redeemed")
                deed,deed_id,deed_credential=row["deed"],row["deed_id"],row["deed_credential"]

            expires = min(now+MAX_LEASE_SECONDS,row["ends"],self.credential.valid_until)
            require(expires > now,"no usable lease duration")
            lease = self.sign({1:LEASE_DOMAIN,2:self.issuer,3:deed_id,4:owner,5:device[5],
                               6:row["asset"],7:now,8:expires,9:sequence,10:secrets.token_bytes(16)})
            self.db.execute("UPDATE devices SET sequence=? WHERE grant_id=? AND device=?",
                            (sequence,grant_id,device[5]))
            self.db.execute("DELETE FROM challenges WHERE nonce=?", (nonce,))
            return Activation(grant_id,deed,deed_credential,lease,self.credential_raw)

    def revoke_grant(self, grant_id):
        with self.transaction():
            self.db.execute("UPDATE grants SET revoked=1 WHERE id=?", (grant_id,))
            self.db.execute("DELETE FROM challenges WHERE grant_id=?", (grant_id,))

    def revoke_device(self, grant_id, device):
        with self.transaction():
            self.db.execute("UPDATE devices SET revoked=1 WHERE grant_id=? AND device=?", (grant_id,device))

    def list_grants(self):
        return [dict(row) for row in self.db.execute(
            "SELECT id,asset,ends,max_devices,owner,revoked FROM grants ORDER BY ends")]

    def prepare_http(self):
        self.db.executescript("""
          CREATE TABLE IF NOT EXISTS http_limits(bucket TEXT NOT NULL, window INTEGER NOT NULL, hits INTEGER NOT NULL, PRIMARY KEY(bucket,window));
          CREATE TABLE IF NOT EXISTS issuer_audit(at INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, grant_id BLOB NOT NULL);
        """)

    def get_grant(self,grant,asset=None):
        if asset is None:
            return self.db.execute("SELECT * FROM grants WHERE id=?",(grant,)).fetchone()
        return self.db.execute("SELECT * FROM grants WHERE id=? AND asset=?",(grant,asset)).fetchone()

    def lookup_code(self,digest,asset):
        return self.db.execute("SELECT id,owner,code_ends FROM grants WHERE code_hash=? AND asset=? AND NOT EXISTS(SELECT 1 FROM account_grants WHERE grant_id=grants.id)",(digest,asset)).fetchone()

    def lookup_account(self,subject,asset,now):
        rows=self.db.execute("SELECT g.id FROM grants g JOIN account_grants a ON a.grant_id=g.id WHERE a.subject=? AND g.asset=? AND g.revoked=0 AND g.ends>? ORDER BY g.ends DESC LIMIT 2",(subject,asset,now)).fetchall()
        return rows[0] if len(rows)==1 else None

    def admin_grants(self):
        return self.db.execute("SELECT g.id,g.asset,g.platforms,g.ends,g.max_devices,g.owner,g.revoked,g.code_ends,a.subject AS account_subject FROM grants g LEFT JOIN account_grants a ON a.grant_id=g.id ORDER BY g.ends DESC LIMIT 500").fetchall()

    def admin_devices(self,grant):
        return self.db.execute("SELECT device,sequence,revoked FROM devices WHERE grant_id=?",(grant,)).fetchall()

    def http_rate(self,key,limit,window):
        with self.transaction():
            self.db.execute("DELETE FROM http_limits WHERE window<?",(window-2,))
            self.db.execute("INSERT INTO http_limits VALUES(?,?,1) ON CONFLICT(bucket,window) DO UPDATE SET hits=hits+1",(key,window))
            hits=self.db.execute("SELECT hits FROM http_limits WHERE bucket=? AND window=?",(key,window)).fetchone()[0]
        return hits<=limit

    def http_audit(self,actor,action,grant,now):
        self.db.execute("INSERT INTO issuer_audit VALUES(?,?,?,?)",(now,actor,action,grant))

    def close(self):
        self.db.close()
