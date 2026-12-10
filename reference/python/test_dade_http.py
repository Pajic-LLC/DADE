import io,json,tempfile,unittest
from pathlib import Path
from dade_http import Service
from dade_beta_issuer import BetaIssuer
from test_dade_beta_issuer import sign
from test_dade_app import ISSUER_ROOT,pem,signing_credential

class HttpTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.token="x"*64
        path=str(Path(self.tmp.name)/"issuer.db")
        self.service=Service(lambda:BetaIssuer(path,pem(ISSUER_ROOT),signing_credential(),sign,lambda:1700),
                             self.token,clock=lambda:1700,terms_sha256=b"t"*32,assets=["org.example.editor","org.example.game"])
    def tearDown(self): self.tmp.cleanup()
    def call(self,path,body=None,auth=False):
        raw=json.dumps(body).encode() if body is not None else b""
        env={"REQUEST_METHOD":"POST" if body is not None else "GET","PATH_INFO":path,"CONTENT_TYPE":"application/json",
            "CONTENT_LENGTH":str(len(raw)),"wsgi.input":io.BytesIO(raw),"HTTP_X_DEEDS_ACTOR":"tester"}
        if auth: env["HTTP_AUTHORIZATION"]="Bearer "+self.token
        statuses=[]
        result=b"".join(self.service(env,lambda status,headers:statuses.append(status)))
        return statuses[0],json.loads(result)
    def test_issue_list_and_revoke(self):
        status,_=self.call("/v1/admin/grants")
        self.assertTrue(status.startswith("401"))
        status,row=self.call("/v1/admin/grants",{"asset":"org.example.editor","days":1,"max_devices":2,"platforms":["windows","macos"]},True)
        self.assertTrue(status.startswith("201"))
        key=row["key"]
        grant=row["id"]
        code=key
        self.assertEqual(len(code),43)
        self.assertRegex(code,r"^[A-Za-z0-9_-]{43}$")
        self.assertTrue(self.call("/v1/challenge",{"asset":"org.example.editor","code":"bad"})[0].startswith("400"))
        self.assertTrue(self.call("/v1/challenge",{"asset":"org.example.editor","code":code})[0].startswith("200"))
        self.assertTrue(self.call("/v1/challenge",{"asset":"org.example.game","code":code})[0].startswith("400"))
        self.assertEqual(self.call("/v1/challenge",{"asset":"org.example.editor","code":code})[1]["grant"],grant)
        self.assertTrue(self.call("/v1/challenge",{"asset":"org.example.editor","grant":grant})[0].startswith("400"))
        status,listed=self.call("/v1/admin/grants",auth=True)
        self.assertTrue(status.startswith("200"))
        self.assertNotIn(code,json.dumps(listed))
        self.assertTrue(self.call("/v1/admin/revoke",{"grant":grant},True)[0].startswith("200"))
        self.assertTrue(self.call("/v1/challenge",{"asset":"org.example.editor","code":code})[0].startswith("400"))
