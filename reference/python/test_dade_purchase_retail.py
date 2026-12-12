import unittest
from copy import deepcopy
from dade_purchase_retail import RetailPurchaseIssuer, ASSET, ACCOUNT_LEASE_SECONDS
from dade_verify import VerificationError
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
    def args_for(self,nonce):return (self.subject,nonce,pem(OWNER_ANCHOR),controller_credential(),device_authorization(),self.proof(nonce))
    def test_account_access_is_temporary_and_never_title(self):
        self.i.register_paid(*self.args)
        n=self.i.challenge(self.subject);r=self.i.activate(*self.args_for(n))
        deed=verify_deed_with_issuer_trust(r["deed"],pem(ISSUER_ROOT),r["deed_credential"],ASSET).deed
        self.assertEqual(deed.rights[1],1);self.assertEqual(deed.rights[8],r["expires"]);self.assertEqual(r["kind"],"account-access")
        self.assertIsNone(self.i.order_status(self.order,self.subject)["deed_id"])
        with self.assertRaises(VerificationError):self.i.activate(*self.args_for(n))
        self.i.revoke_device(self.subject,device_id(DEVICE.public_key()).hex())
        with self.assertRaises(VerificationError):self.i.activate(*self.args_for(self.i.challenge(self.subject)))
    def test_exchange_requires_destination_and_approval_then_recovers_identical_deed(self):
        self.i.register_paid(*self.args)
        n=self.i.challenge(self.subject)
        with self.assertRaises(VerificationError):self.i.prepare_exchange(*self.args_for(n))
        self.i.exchange_authorizer=lambda *args:True
        e=self.i.prepare_exchange(*self.args_for(n));eid=e["exchange_id"]
        with self.assertRaises(VerificationError):self.i.exchange_challenge(self.subject,eid)
        with self.assertRaises(VerificationError):self.i.approve_exchange(self.subject,eid,self.order,b"wrong",e["device"])
        self.i.approve_exchange(self.subject,eid,self.order,e["owner"],e["device"])
        with self.assertRaises(VerificationError):self.i.challenge(self.subject)
        n=self.i.exchange_challenge(self.subject,eid)
        r=self.i.finish_exchange(self.subject,eid,*self.args_for(n)[1:])
        deed=verify_deed_with_issuer_trust(r["deed"],pem(ISSUER_ROOT),r["signing_credential"],ASSET).deed
        self.assertEqual(deed.rights[1],0)
        self.assertEqual(self.i.order_status(self.order,self.subject)["access_mode"],"detached")
        n=self.i.exchange_challenge(self.subject,eid)
        self.assertEqual(r,self.i.finish_exchange(self.subject,eid,*self.args_for(n)[1:]))
        with self.assertRaises(VerificationError):self.i.challenge(self.subject)
        with self.assertRaises(VerificationError):self.i.cancel_exchange(self.subject,eid)
    def test_freeze_drain_and_cancel(self):
        self.i.register_paid(*self.args);lease=self.i.activate(*self.args_for(self.i.challenge(self.subject)))
        self.i.exchange_authorizer=lambda *args:True
        e=self.i.prepare_exchange(*self.args_for(self.i.challenge(self.subject)));eid=e["exchange_id"]
        approved=self.i.approve_exchange(self.subject,eid,self.order,e["owner"],e["device"])
        self.assertEqual(approved["ready_at"],lease["expires"])
        self.assertLessEqual(lease["expires"],self.clock+ACCOUNT_LEASE_SECONDS)
        self.assertLessEqual(lease["expires"],self.i.credential.valid_until)
        with self.assertRaises(VerificationError):self.i.exchange_challenge(self.subject,eid)
        with self.assertRaises(VerificationError):self.i.challenge(self.subject)
        self.i.cancel_exchange(self.subject,eid)
        self.i.challenge(self.subject)
    def test_no_test_session_and_duplicate_intent(self):
        with self.assertRaises(VerificationError):self.i.register_paid(self.order,self.subject,"cs_test_abc","pi_test","US",1299)
        self.i.register_paid(*self.args)
        with self.assertRaises(VerificationError):self.i.register_paid("22345678-1234-1234-1234-123456789abc","id:ZZZZZZZZ","cs_live_new","pi_test","US",1299)
        self.i.block(self.order,self.subject)
        with self.assertRaises(VerificationError):self.i.challenge(self.subject)
