import unittest
from dade_lambda import handle,MAX_BODY
from test_dade_http import HttpTests
from test_dade_dynamo_issuer import MemoryStore
from dade_dynamo_issuer import DynamoIssuer
from dade_http import Service
from test_dade_app import ISSUER_ROOT,pem,signing_credential
from test_dade_beta_issuer import sign

class DynamoHttpContractTests(HttpTests):
    def setUp(self):
        self.store=MemoryStore();self.token="x"*64
        self.service=Service(lambda:DynamoIssuer(self.store,pem(ISSUER_ROOT),signing_credential(),sign,lambda:1700),
            self.token,clock=lambda:1700,terms_sha256=b"t"*32,assets=["org.example.editor","org.example.game"],
            account_auth=lambda h:{"Bearer owner":"id:owner","Bearer other":"id:other"}.get(h))
    def tearDown(self):pass
    def test_gateway_adapter(self):
        event={"version":"2.0","rawPath":"/health","requestContext":{"http":{"method":"GET"}},"headers":{}}
        self.assertEqual(handle(event,self.service)["statusCode"],200)
        self.assertEqual(handle({**event,"body":"x"*(MAX_BODY+1)},self.service)["statusCode"],413)
        self.assertEqual(handle({**event,"body":"!","isBase64Encoded":True},self.service)["statusCode"],400)
        self.assertEqual(handle({**event,"rawPath":"/v1/admin/grants"},self.service)["statusCode"],401)
