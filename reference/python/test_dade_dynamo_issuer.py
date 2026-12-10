import unittest
from copy import deepcopy
from dade_dynamo_issuer import DynamoIssuer,grant_key
from test_dade_app import ISSUER_ROOT,pem,signing_credential
from test_dade_beta_issuer import sign
from dade_verify import VerificationError

class MemoryStore:
    def __init__(self):self.rows={};self.conflict=False
    def get(self,key):return deepcopy(self.rows.get(key))
    def commit(self,writes):
        if self.conflict:
            self.conflict=False
            raise RuntimeError("conditional write conflict")
        for item,version in writes:
            prior=self.rows.get(item["pk"])
            if (prior["version"] if prior else None)!=version:raise RuntimeError("conditional write conflict")
        for item,_ in writes:self.rows[item["pk"]]=deepcopy(item)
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
    def test_account_uniqueness_and_replacement(self):
        grant,_=self.issue(account_subject="id:owner")
        with self.assertRaises(VerificationError):self.issue(account_subject="id:owner")
        self.assertEqual(self.issuer.lookup_account("id:owner","org.example.editor",1700)["id"],grant)
        self.issuer.revoke_grant(grant)
        next_grant,_=self.issue(account_subject="id:owner")
        self.assertNotEqual(grant,next_grant)
        self.assertEqual(self.issuer.lookup_account("id:owner","org.example.editor",1700)["id"],next_grant)
