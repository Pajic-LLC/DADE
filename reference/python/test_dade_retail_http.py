import io,json,unittest
from dade_retail_http import PurchaseService
from dade_purchase_retail import ASSET
from test_dade_purchase_retail import PurchaseTests,Store

class RateStore(Store):
    def rate(self,*args):return True

class PurchaseHTTPTests(unittest.TestCase):
    def setUp(self):
        fixture=PurchaseTests();fixture.setUp()
        fixture.i.store=RateStore()
        self.fixture=fixture;self.token="x"*43
        self.service=PurchaseService(fixture.i,self.token,lambda auth:fixture.subject if auth=="Bearer ID" else None,lambda:fixture.clock)
        self.body=dict(mode="live",asset=ASSET,order_id=fixture.order,subject=fixture.subject,session="cs_live_abc",intent="pi_test",region="US",amount=1299,action="issue")
    def request(self,path,body,token):
        raw=json.dumps(body).encode();meta=[]
        result=self.service({"PATH_INFO":"/v1/retail/"+path,"REQUEST_METHOD":"POST","CONTENT_TYPE":"application/json","CONTENT_LENGTH":str(len(raw)),"wsgi.input":io.BytesIO(raw),"HTTP_AUTHORIZATION":token},lambda status,headers:meta.append(status))
        return int(meta[0].split()[0]),json.loads(b"".join(result))
    def test_authenticated_reconcile_and_block_before_issue(self):
        p="commerce/reconcile";b=self.body;t="Bearer "+self.token
        self.assertEqual(self.request(p,b,"Bearer ID")[0],401)
        self.assertEqual(self.request(p,{**b,"mode":"test"},t)[0],400)
        self.assertEqual(self.request(p,{**b,"action":"block"},t)[0],200)
        self.assertEqual(self.request(p,b,t)[0],200)
        self.assertEqual(self.request("account/challenge",{"asset":ASSET},"Bearer ID")[0],400)
    def test_claim_identity_and_replay(self):
        self.assertEqual(self.request("commerce/reconcile",self.body,"Bearer "+self.token)[0],200)
        self.assertEqual(self.request("account/challenge",{"asset":ASSET},"Bearer "+self.token)[0],401)
        self.assertEqual(self.request("account/challenge",{"asset":"us.pajic.chomp.sandbox"},"Bearer ID")[0],400)
        self.assertEqual(self.request("account/challenge",{"asset":ASSET},"Bearer ID")[0],200)
        self.assertEqual(self.request("account/claim",{"asset":ASSET},"Bearer ID")[0],404)
        self.assertEqual(self.request("account/exchange",{"asset":ASSET},"Bearer ID")[0],404)
    def test_read_only_status_separates_entitlement_and_issued_deed(self):
        t="Bearer "+self.token
        self.assertEqual(self.request("commerce/reconcile",self.body,t)[0],200)
        body={k:self.body[k] for k in ("mode","asset","order_id","subject")}
        self.assertEqual(self.request("commerce/status",body,"Bearer ID")[0],401)
        self.assertEqual(self.request("commerce/status",{**body,"mode":"test"},t)[0],400)
        self.assertEqual(self.request("commerce/status",{**body,"subject":"id:ZZZZZZZZ"},t)[0],400)
        status,data=self.request("commerce/status",body,t)
        self.assertEqual(status,200)
        self.assertEqual(data["status"],"paid")
        self.assertIsNone(data["deed_id"])
        self.assertNotIn("deed",data)
        self.assertNotIn("signing_credential",data)
        self.assertEqual(self.request("commerce/reconcile",{**self.body,"action":"block"},t)[0],200)
        self.assertEqual(self.request("commerce/status",body,t)[1]["status"],"blocked")

    def test_device_management_is_bound_to_live_order_and_service(self):
        t="Bearer "+self.token
        self.assertEqual(self.request("commerce/reconcile",self.body,t)[0],200)
        body={k:self.body[k] for k in ("mode","asset","order_id","subject")}
        self.assertEqual(self.request("commerce/devices",body,"Bearer ID")[0],401)
        self.assertEqual(self.request("commerce/devices",{**body,"subject":"id:ZZZZZZZZ"},t)[0],400)
        self.assertEqual(self.request("commerce/devices",{**body,"order_id":"12345678-1234-1234-1234-123456789abd"},t)[0],400)
        self.assertEqual(self.request("commerce/devices",body,t)[1]["devices"],[])
        i=self.fixture.i
        i.activate(*self.fixture.args_for(i.challenge(self.fixture.subject)))
        device=self.request("commerce/devices",body,t)[1]["devices"][0]
        self.assertEqual(self.request("commerce/revoke-device",{**body,"device":device["device"]},t)[0],200)
        self.assertTrue(self.request("commerce/devices",body,t)[1]["devices"][0]["revoked"])
        self.assertEqual(self.request("commerce/revoke-device",{**body,"device":"0"*32},t)[0],400)
