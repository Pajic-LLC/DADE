import unittest
from copy import deepcopy
from dade_purchase_sandbox import SandboxPurchaseIssuer, ASSET, PURCHASE_RIGHTS, TERMS
from dade_verify import VerificationError
from dade_lease import sign_map
from dade_issuer import verify_deed_with_issuer_trust
from dade_identity import owner_id, device_id
from test_dade_app import ISSUER_ROOT, OWNER_ANCHOR, DEVICE, pem, signing_credential, controller_credential, device_authorization, sign_payload
from test_dade_beta_issuer import sign

class Store:
    def __init__(self):self.rows={}
    def get(self,key):return deepcopy(self.rows.get(key))
    def commit(self,writes):
        for row,v in writes:
            old=self.rows.get(row["pk"])
            if (old is None and v is not None) or (old is not None and old["version"]!=v):raise VerificationError("conflict")
        for row,v in writes:self.rows[row["pk"]]=deepcopy(row)

class PurchaseTests(unittest.TestCase):
    def setUp(self):
        self.store=Store();self.clock=1700
        self.i=SandboxPurchaseIssuer(self.store,pem(ISSUER_ROOT),signing_credential(),sign,lambda:self.clock)
        self.order="12345678-1234-1234-1234-123456789abc";self.subject="id:ABCDEFGH"
        self.args=(self.order,self.subject,"cs_test_abc","pi_test","US",1299)
    def proof(self,nonce):return sign_payload({1:1,2:nonce,3:ASSET,4:1,5:owner_id(OWNER_ANCHOR.public_key()),6:device_id(DEVICE.public_key())},DEVICE)
    def claim(self,nonce):return self.i.claim(self.subject,nonce,pem(OWNER_ANCHOR),controller_credential(),device_authorization(),self.proof(nonce))
    def test_permanent_purchase_replay_and_refund(self):
        self.assertEqual(self.i.register_paid(*self.args),self.i.register_paid(*self.args))
        with self.assertRaises(VerificationError):self.i.register_paid(*self.args[:-1],1300)
        with self.assertRaises(VerificationError):self.i.challenge("id:ZZZZZZZZ")
        nonce=self.i.challenge(self.subject);first=self.claim(nonce)
        deed=verify_deed_with_issuer_trust(first["deed"],pem(ISSUER_ROOT),first["signing_credential"],ASSET).deed
        self.assertEqual(deed.rights[1],0);self.assertEqual(deed.rights[2],1);self.assertNotIn(8,deed.rights)
        with self.assertRaises(VerificationError):self.claim(nonce)
        self.assertEqual(first,self.claim(self.i.challenge(self.subject)))
        nonce=self.i.challenge(self.subject);self.i.block(self.order,self.subject)
        with self.assertRaises(VerificationError):self.claim(nonce)
        with self.assertRaises(VerificationError):self.i.challenge(self.subject)
        self.assertEqual(self.i.register_paid(*self.args),"SP#"+self.order)
        with self.assertRaises(VerificationError):self.i.challenge(self.subject)
    def test_repair_existing_signed_legacy_deed_without_changing_order_or_owner(self):
        self.i.register_paid(*self.args)
        first=self.claim(self.i.challenge(self.subject))
        row=self.store.rows["SP#"+self.order]
        old_rights={**PURCHASE_RIGHTS,2:0}
        row["deed"]=sign_map({1:1,2:first["deed_id"],3:ASSET,4:self.i.issuer,5:first["owner"],6:old_rights,7:self.clock,8:TERMS},self.i.credential.signing_public_key,self.i.signer)
        old=row["deed"]
        self.clock+=1
        fixed=self.claim(self.i.challenge(self.subject))
        verified=verify_deed_with_issuer_trust(fixed["deed"],pem(ISSUER_ROOT),fixed["signing_credential"],ASSET).deed
        self.assertEqual(verified.rights,PURCHASE_RIGHTS)
        self.assertEqual(fixed["deed_id"],first["deed_id"])
        self.assertEqual(fixed["owner"],first["owner"])
        self.assertNotEqual(fixed["deed"],old)
        stored=self.store.rows["SP#"+self.order]
        self.assertEqual(stored["offline_rights_repaired_at"],self.clock)
        self.assertEqual(stored["session"],self.args[2])
        self.assertEqual(fixed,self.claim(self.i.challenge(self.subject)))
    def test_corrupted_existing_deed_cannot_be_repaired(self):
        self.i.register_paid(*self.args)
        self.claim(self.i.challenge(self.subject))
        self.store.rows["SP#"+self.order]["deed"]=b"invalid deed"
        with self.assertRaises(VerificationError):self.claim(self.i.challenge(self.subject))
    def test_no_live_session_and_duplicate_intent(self):
        with self.assertRaises(VerificationError):self.i.register_paid(self.order,self.subject,"cs_live_abc","pi_test","US",1299)
        self.i.register_paid(*self.args)
        with self.assertRaises(VerificationError):self.i.register_paid("22345678-1234-1234-1234-123456789abc","id:ZZZZZZZZ","cs_test_new","pi_test","US",1299)
    def test_expired_challenge(self):
        self.i.register_paid(*self.args);nonce=self.i.challenge(self.subject);self.clock+=121
        with self.assertRaises(VerificationError):self.claim(nonce)
