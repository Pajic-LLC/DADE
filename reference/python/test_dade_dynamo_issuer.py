import unittest
from copy import deepcopy
from dade_dynamo_issuer import DynamoIssuer,grant_key
from test_dade_app import ISSUER_ROOT,OWNER_ANCHOR,DEVICE,pem,signing_credential,controller_credential,device_authorization,sign_payload
from dade_identity import owner_id,device_id
from dade_verify import verify_deed
from test_dade_app import SIGNING_KEY
from test_dade_beta_issuer import sign
from dade_verify import VerificationError

class MemoryStore:
    def __init__(self):self.rows={};self.conflict=False;self.lose_response=False
    def get(self,key):return deepcopy(self.rows.get(key))
    def commit(self,writes):
        if self.conflict:
            self.conflict=False
            raise RuntimeError("conditional write conflict")
        for item,version in writes:
            prior=self.rows.get(item["pk"])
            if (prior["version"] if prior else None)!=version:raise RuntimeError("conditional write conflict")
        for item,_ in writes:self.rows[item["pk"]]=deepcopy(item)
        if self.lose_response:
            self.lose_response=False
            raise TimeoutError("synthetic commit response loss")
    def rate(self,key,limit,window):
        k=(key,window);n=self.rows.get(k,0)
        if n>=limit:return False
        self.rows[k]=n+1;return True
    def grants(self):return [deepcopy(x) for x in self.rows.values() if isinstance(x,dict) and x.get("kind")=="grant"]

class DynamoIssuerTests(unittest.TestCase):
    def setUp(self):
        self.store=MemoryStore();self.clock=lambda:1700
        self.issuer=DynamoIssuer(self.store,pem(ISSUER_ROOT),signing_credential(),sign,self.clock)
    def issue(self,**kwargs):return self.issuer.issue_invite("org.example.editor",["windows"],2500,2,b"t"*32,**kwargs)
    def test_conditional_commit_and_recovery(self):
        grant,code=self.issue()
        import hashlib
        self.assertEqual(self.issuer.lookup_code(hashlib.sha256(code.encode()).digest(),"org.example.editor")["id"],grant)
        initial=self.store.get(grant_key(grant))
        self.store.conflict=True
        with self.assertRaises(RuntimeError):self.issuer.challenge(grant)
        self.assertEqual(self.store.get(grant_key(grant)),initial)
        nonce=self.issuer.challenge(grant)
        self.assertEqual(self.store.get(grant_key(grant))["state"]["challenges"][0]["nonce"],nonce)
        self.issuer.revoke_grant(grant)
        with self.assertRaises(VerificationError):self.issuer.challenge(grant)
        self.assertNotIn("code_hash",self.issuer.admin_grants()[0])
        self.assertEqual(len([k for k in self.store.rows if isinstance(k,str) and k.startswith("E#")]),2)
    def activate(self, grant, nonce, code=None):
        asset="org.example.editor"
        proof=sign_payload({1:1,2:nonce,3:asset,4:1,5:owner_id(OWNER_ANCHOR.public_key()),
            6:device_id(DEVICE.public_key())},DEVICE)
        return self.issuer.activate(grant,nonce,pem(OWNER_ANCHOR),controller_credential(),
            device_authorization(),proof,code=code,platform="windows")

    def test_activation_commit_conflict_returns_no_credential(self):
        grant,code=self.issue()
        nonce=self.issuer.challenge(grant)
        initial=self.store.get(grant_key(grant))
        self.store.conflict=True
        with self.assertRaises(RuntimeError):
            self.activate(grant,nonce,code)
        self.assertEqual(self.store.get(grant_key(grant)),initial)
        first=self.activate(grant,nonce,code)
        self.assertIsNotNone(first.deed)
        self.assertEqual(self.store.get(grant_key(grant))["state"]["devices"][0]["sequence"],1)

    def test_committed_activation_response_loss_preserves_deed_identity(self):
        grant,code=self.issue()
        nonce=self.issuer.challenge(grant)
        self.store.lose_response=True
        with self.assertRaises(TimeoutError):
            self.activate(grant,nonce,code)
        committed=self.store.get(grant_key(grant))["state"]["grants"][0]["deed"]
        self.assertIsNotNone(committed)
        with self.assertRaises(VerificationError):
            self.activate(grant,nonce,code)
        renewed=self.activate(grant,self.issuer.challenge(grant))
        self.assertEqual(renewed.deed,committed)
        self.assertEqual(verify_deed(renewed.deed,pem(SIGNING_KEY)).owner_id,owner_id(OWNER_ANCHOR.public_key()))
        self.assertEqual(self.store.get(grant_key(grant))["state"]["devices"][0]["sequence"],2)

    def test_account_uniqueness_and_replacement(self):
        grant,_=self.issue(account_subject="id:owner")
        with self.assertRaises(VerificationError):self.issue(account_subject="id:owner")
        self.assertEqual(self.issuer.lookup_account("id:owner","org.example.editor",1700)["id"],grant)
        self.issuer.revoke_grant(grant)
        next_grant,_=self.issue(account_subject="id:owner")
        self.assertNotEqual(grant,next_grant)
        self.assertEqual(self.issuer.lookup_account("id:owner","org.example.editor",1700)["id"],next_grant)
