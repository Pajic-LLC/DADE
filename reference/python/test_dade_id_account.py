import base64,json,unittest
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.hazmat.primitives import hashes
from dade_id_account import IDAccountAuth,ORIGIN

def enc(raw): return base64.urlsafe_b64encode(raw).decode().rstrip("=")
def num(i): return enc(i.to_bytes((i.bit_length()+7)//8,"big"))
class IDAccountTests(unittest.TestCase):
    def test_signature_issuer_audience_live_subject(self):
        k=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        pub=k.public_key().public_numbers()
        jwks={"keys":[{"kid":"test","kty":"RSA","alg":"RS256","n":num(pub.n),"e":num(pub.e)}]}
        live={"sub":"ABCD2345","subject_type":"natural_person"}
        auth=IDAccountAuth("chomp-public",get=lambda p,t=None:jwks if p.endswith("jwks.json") else live,clock=lambda:1700)
        def token(**change):
            head=enc(json.dumps({"alg":"RS256","kid":"test"}).encode())
            claims={"iss":ORIGIN,"aud":"chomp-public","sub":"ABCD2345","subject_type":"natural_person","token_type":"access","iat":1600,"exp":2000,**change}
            body=enc(json.dumps(claims).encode())
            sig=k.sign((head+"."+body).encode(),padding.PKCS1v15(),hashes.SHA256())
            return "Bearer "+head+"."+body+"."+enc(sig)
        self.assertEqual(auth(token()),"id:ABCD2345")
        for bad in ({"aud":"other"},{"iss":"https://example.org"},{"exp":1700},{"token_type":"id"},{"subject_type":"legal_entity"}):
            self.assertIsNone(auth(token(**bad)))
        good=token();head,body,sig=good.split(".")
        self.assertIsNone(auth(head+"."+body+"."+enc(b"invalid")))
        live["sub"]="OTHER"
        self.assertIsNone(auth(good))

    def test_diagnostics_do_not_expose_bearer_or_http_response(self):
        auth=IDAccountAuth("chomp-public")
        with self.assertLogs("dade_id_account",level="WARNING") as logs:
            self.assertIsNone(auth("Bearer secret-value-not-a-jwt"))
        self.assertIn("ID_AUTH header-failed"," ".join(logs.output))
        self.assertNotIn("secret-value"," ".join(logs.output))
