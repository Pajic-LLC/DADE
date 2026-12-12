import unittest
from copy import deepcopy
from dade_purchase_retail import RetailPurchaseIssuer, ASSET, PURCHASE_RIGHTS
from dade_verify import VerificationError
from dade_lease import sign_map
from dade_issuer import verify_deed_with_issuer_trust, issuer_id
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
        self.i=RetailPurchaseIssuer(self.store,pem(ISSUER_ROOT),signing_credential(),sign,lambda:self.clock,expected_issuer=issuer_id(ISSUER_ROOT.public_key()),terms_sha256=b"t"*32)
        self.order="12345678-1234-1234-1234-123456789abc";self.subject="id:ABCDEFGH"
        self.args=(self.order,self.subject,"cs_live_abc","pi_test","US",1299)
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
        self.assertEqual(self.i.register_paid(*self.args),"RP#"+self.order)
        with self.assertRaises(VerificationError):self.i.challenge(self.subject)
    def test_corrupted_existing_deed_cannot_be_returned(self):
        self.i.register_paid(*self.args)
        self.claim(self.i.challenge(self.subject))
        self.store.rows["RP#"+self.order]["deed"]=b"invalid deed"
        with self.assertRaises(VerificationError):self.claim(self.i.challenge(self.subject))
    def test_no_test_session_and_duplicate_intent(self):
        with self.assertRaises(VerificationError):self.i.register_paid(self.order,self.subject,"cs_test_abc","pi_test","US",1299)
        self.i.register_paid(*self.args)
        with self.assertRaises(VerificationError):self.i.register_paid("22345678-1234-1234-1234-123456789abc","id:ZZZZZZZZ","cs_live_new","pi_test","US",1299)
    def test_expired_challenge(self):
        self.i.register_paid(*self.args);nonce=self.i.challenge(self.subject);self.clock+=121
        with self.assertRaises(VerificationError):self.claim(nonce)
