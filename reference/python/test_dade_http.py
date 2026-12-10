import io,json,tempfile,unittest
from pathlib import Path
from dade_http import Service
from dade_beta_issuer import BetaIssuer
from test_dade_beta_issuer import sign
from test_dade_app import ISSUER_ROOT,pem,signing_credential, OWNER_ANCHOR, DEVICE, controller_credential, device_authorization, sign_payload
from dade_identity import owner_id, device_id, controller_id, public_key_to_cose
from test_dade_app import private_key

class HttpTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.token="x"*64
        path=str(Path(self.tmp.name)/"issuer.db")
        self.service=Service(lambda:BetaIssuer(path,pem(ISSUER_ROOT),signing_credential(),sign,lambda:1700),
                             self.token,clock=lambda:1700,terms_sha256=b"t"*32,assets=["org.example.editor","org.example.game"],account_auth=lambda h: {"Bearer owner":"id:owner","Bearer other":"id:other"}.get(h))
    def tearDown(self): self.tmp.cleanup()
    def call(self,path,body=None,auth=False,bearer=None):
        raw=json.dumps(body).encode() if body is not None else b""
        env={"REQUEST_METHOD":"POST" if body is not None else "GET","PATH_INFO":path,"CONTENT_TYPE":"application/json",
            "CONTENT_LENGTH":str(len(raw)),"wsgi.input":io.BytesIO(raw),"HTTP_X_DEEDS_ACTOR":"tester"}
        if auth: env["HTTP_AUTHORIZATION"]="Bearer "+self.token
        if bearer: env["HTTP_AUTHORIZATION"]="Bearer "+bearer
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

    def test_independent_product_full_redemption_and_renewal(self):
        asset="org.example.game"
        status,issued=self.call("/v1/admin/grants",{"asset":asset,"days":1,"max_devices":1,"platforms":["windows"]},True)
        self.assertTrue(status.startswith("201"))
        code=issued["key"]
        grant=issued["id"]
        def activate(challenge, include_code):
            proof=sign_payload({1:1,2:bytes.fromhex(challenge),3:asset,4:1,
                5:owner_id(OWNER_ANCHOR.public_key()),6:device_id(DEVICE.public_key())},DEVICE)
            body={"asset":asset,"grant":grant,"challenge":challenge,"anchor":pem(OWNER_ANCHOR).hex(),
                "controller":controller_credential().hex(),"device":device_authorization().hex(),"proof":proof.hex(),"platform":"windows"}
            if include_code: body["code"]=code
            return self.call("/v1/activate",body)
        status,challenge=self.call("/v1/challenge",{"asset":asset,"code":code})
        self.assertTrue(status.startswith("200"))
        status,first=activate(challenge["challenge"],True)
        self.assertTrue(status.startswith("200"),status)
        self.assertEqual(first["grant"],grant)
        self.assertTrue(activate(challenge["challenge"],True)[0].startswith("400"))
        status,challenge=self.call("/v1/challenge",{"asset":asset,"grant":grant})
        self.assertTrue(status.startswith("200"))
        status,second=activate(challenge["challenge"],False)
        self.assertTrue(status.startswith("200"),status)
        self.assertEqual(first["deed"],second["deed"])
        self.assertNotEqual(first["lease"],second["lease"])

    def test_account_grant_is_not_a_bearer_invitation(self):
        asset="org.example.game"
        status,issued=self.call("/v1/admin/grants",{"asset":asset,"days":1,"max_devices":1,"platforms":["windows"],"account_subject":"id:owner"},True)
        self.assertTrue(status.startswith("201"))
        self.assertNotIn("key",issued)
        grant=issued["id"]
        self.assertTrue(self.call("/v1/account/challenge",{"asset":asset})[0].startswith("401"))
        self.assertTrue(self.call("/v1/account/challenge",{"asset":asset},bearer="other")[0].startswith("400"))
        self.assertTrue(self.call("/v1/challenge",{"asset":asset,"grant":grant})[0].startswith("400"))
        status,c=self.call("/v1/account/challenge",{"asset":asset},bearer="owner")
        self.assertTrue(status.startswith("200"))
        proof=sign_payload({1:1,2:bytes.fromhex(c["challenge"]),3:asset,4:1,
            5:owner_id(OWNER_ANCHOR.public_key()),6:device_id(DEVICE.public_key())},DEVICE)
        body={"asset":asset,"grant":grant,"challenge":c["challenge"],"anchor":pem(OWNER_ANCHOR).hex(),
            "controller":controller_credential().hex(),"device":device_authorization().hex(),"proof":proof.hex(),"platform":"windows"}
        self.assertTrue(self.call("/v1/activate",body)[0].startswith("400"))
        self.assertTrue(self.call("/v1/account/activate",body,bearer="other")[0].startswith("400"))
        self.assertTrue(self.call("/v1/account/activate",body,bearer="owner")[0].startswith("200"))
        self.assertTrue(self.call("/v1/account/activate",body,bearer="owner")[0].startswith("400"))
        self.assertTrue(self.call("/v1/challenge",{"asset":asset,"grant":grant})[0].startswith("200"))

    def test_account_sign_in_on_two_independent_devices_and_limit(self):
        asset="org.example.game"
        status,issued=self.call("/v1/admin/grants",{"asset":asset,"days":1,"max_devices":2,"platforms":["windows"],"account_subject":"id:owner"},True)
        self.assertTrue(status.startswith("201"))
        grant=issued["id"]
        def activation_for(index,bearer="owner",renew=False):
            anchor,controller,device=(private_key(index*10+j) for j in (1,2,3))
            owner=owner_id(anchor.public_key()); cid=controller_id(controller.public_key()); did=device_id(device.public_key())
            cr=sign_payload({1:1,2:b"c"*16,3:owner,4:cid,5:public_key_to_cose(controller.public_key()),6:[1],7:1200},anchor)
            dr=sign_payload({1:1,2:b"d"*16,3:owner,4:cid,5:did,6:public_key_to_cose(device.public_key()),7:[1],8:1300},controller)
            status,c=self.call("/v1/challenge" if renew else "/v1/account/challenge",{"asset":asset,**({"grant":grant} if renew else {})},bearer=None if renew else bearer)
            self.assertTrue(status.startswith("200"))
            proof=sign_payload({1:1,2:bytes.fromhex(c["challenge"]),3:asset,4:1,5:owner,6:did},device)
            body={"asset":asset,"grant":grant,"challenge":c["challenge"],"anchor":pem(anchor).hex(),"controller":cr.hex(),"device":dr.hex(),"proof":proof.hex(),"platform":"windows"}
            return self.call("/v1/activate" if renew else "/v1/account/activate",body,bearer=None if renew else bearer)
        s,a=activation_for(1);self.assertTrue(s.startswith("200"))
        s,b=activation_for(2);self.assertTrue(s.startswith("200"))
        self.assertNotEqual(a["deed"],b["deed"])
        self.assertTrue(activation_for(3)[0].startswith("400"))
        s,c=activation_for(1,renew=True);self.assertTrue(s.startswith("200"))
        self.assertEqual(a["deed"],c["deed"])
        self.assertTrue(activation_for(3,renew=True)[0].startswith("400"))
