import unittest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from dade_beta_issuer import BetaIssuer
from dade_lease import verify_lease, lease_payload_digest
from dataclasses import replace
from dade_verify import VerificationError, verify_deed
from dade_identity import device_id, owner_id
from test_dade_app import (ASSET_ID, ISSUER_ROOT, SIGNING_KEY, OWNER_ANCHOR, DEVICE,
    pem, signing_credential, controller_credential, device_authorization, sign_payload)

def sign(message):
    r,s=decode_dss_signature(SIGNING_KEY.sign(message,ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32,"big")+s.to_bytes(32,"big")

class BetaIssuerTests(unittest.TestCase):
    def setUp(self):
        self.clock=1700
        self.issuer=BetaIssuer(":memory:",pem(ISSUER_ROOT),signing_credential(),sign,lambda:self.clock)
        self.grant,self.code=self.issuer.issue_invite(ASSET_ID,["windows"],2500,1,b"a"*32)

    def tearDown(self):
        self.issuer.db.close()

    def proof(self,nonce):
        return sign_payload({1:1,2:nonce,3:ASSET_ID,4:1,
            5:owner_id(OWNER_ANCHOR.public_key()),6:device_id(DEVICE.public_key())},DEVICE)

    def activate(self,nonce,code=None,platform="windows"):
        return self.issuer.activate(self.grant,nonce,pem(OWNER_ANCHOR),controller_credential(),
            device_authorization(),self.proof(nonce),code=code,platform=platform)

    def verify(self,activation,**overrides):
        deed=verify_deed(activation.deed,pem(SIGNING_KEY))
        args=dict(issuer=deed.issuer_id,deed=deed.deed_id,owner=deed.owner_id,
            device=device_id(DEVICE.public_key()),asset=ASSET_ID,now=self.clock,
            deed_issued_at=deed.issued_at,deed_until=2500,valid_from=1000,valid_until=3000)
        args.update(overrides)
        return verify_lease(activation.lease,SIGNING_KEY.public_key(),**args)

    def test_same_sequence_lease_conflict(self):
        first=self.activate(self.issuer.challenge(self.grant),self.code)
        payload=self.verify(first)
        digest=lease_payload_digest(payload)
        self.verify(first,minimum_sequence=1,minimum_digest=digest)
        conflicting=replace(first,lease=sign_payload({**payload,10:b"x"*16},SIGNING_KEY))
        with self.assertRaisesRegex(VerificationError,"conflicting authenticated"):
            self.verify(conflicting,minimum_sequence=1,minimum_digest=digest)

    def test_signing_failure_rolls_back_activation_and_challenge(self):
        nonce=self.issuer.challenge(self.grant)
        calls=0
        def fault(message):
            nonlocal calls
            calls+=1
            if calls==2:
                raise RuntimeError("synthetic signing failure")
            return sign(message)
        self.issuer.signer=fault
        with self.assertRaisesRegex(RuntimeError,"synthetic signing failure"):
            self.activate(nonce,self.code)
        self.assertEqual(self.issuer.db.execute("SELECT COUNT(*) FROM devices").fetchone()[0],0)
        self.assertIsNone(self.issuer.db.execute("SELECT deed FROM grants WHERE id=?",(self.grant,)).fetchone()[0])
        self.assertEqual(self.issuer.db.execute("SELECT COUNT(*) FROM challenges WHERE nonce=?",(nonce,)).fetchone()[0],1)
        self.issuer.signer=sign
        self.assertEqual(self.verify(self.activate(nonce,self.code))[9],1)

    def test_redeem_renew_replay_and_revoke(self):
        nonce=self.issuer.challenge(self.grant)
        with self.assertRaises(VerificationError):
            self.activate(nonce,"invalid")
        first=self.activate(nonce,self.code)
        self.assertEqual(self.verify(first)[9],1)
        with self.assertRaises(VerificationError):
            self.activate(nonce,self.code)
        fresh=self.issuer.challenge(self.grant)
        with self.assertRaises(VerificationError):
            self.activate(fresh,self.code)
        second=self.activate(fresh)
        self.assertEqual(self.verify(second)[9],2)
        self.assertEqual(first.deed,second.deed)
        with self.assertRaises(VerificationError):
            self.verify(first,minimum_sequence=2)
        self.issuer.revoke_grant(self.grant)
        with self.assertRaises(VerificationError):
            self.issuer.challenge(self.grant)

    def test_binding_expiry_clock_and_platform(self):
        nonce=self.issuer.challenge(self.grant)
        with self.assertRaises(VerificationError):
            self.activate(nonce,self.code,"macos")
        first=self.activate(nonce,self.code)
        for kwargs in ({"now":2500},{"last_seen_time":1701},{"device":b"x"*16},{"asset":"wrong"},
                       {"deed_issued_at":1701},{"minimum_sequence":True},{"now":True},
                       {"owner":b"x"},{"valid_until":1699}):
            with self.subTest(kwargs=kwargs),self.assertRaises(VerificationError):
                self.verify(first,**kwargs)
        self.issuer.revoke_device(self.grant,device_id(DEVICE.public_key()))
        with self.assertRaises(VerificationError):
            self.activate(self.issuer.challenge(self.grant))
