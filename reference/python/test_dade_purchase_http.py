import io,json,unittest
from dade_purchase_http import PurchaseService
from dade_purchase_sandbox import ASSET
from test_dade_purchase_sandbox import PurchaseTests,Store

class RateStore(Store):
    def rate(self,*args):return True

class PurchaseHTTPTests(unittest.TestCase):
    def setUp(self):
        fixture=PurchaseTests();fixture.setUp()
        fixture.i.store=RateStore()
        self.fixture=fixture;self.token="x"*43
        self.service=PurchaseService(fixture.i,self.token,lambda auth:fixture.subject if auth=="Bearer ID" else None,lambda:fixture.clock)
        self.body=dict(mode="test",asset=ASSET,order_id=fixture.order,subject=fixture.subject,session="cs_test_abc",intent="pi_test",region="US",amount=1299,action="issue")
    def request(self,path,body,token):
        raw=json.dumps(body).encode();meta=[]
        result=self.service({"PATH_INFO":"/v1/sandbox/"+path,"REQUEST_METHOD":"POST","CONTENT_TYPE":"application/json","CONTENT_LENGTH":str(len(raw)),"wsgi.input":io.BytesIO(raw),"HTTP_AUTHORIZATION":token},lambda status,headers:meta.append(status))
        return int(meta[0].split()[0]),json.loads(b"".join(result))
    def test_authenticated_reconcile_and_block_before_issue(self):
        p="commerce/reconcile";b=self.body;t="Bearer "+self.token
        self.assertEqual(self.request(p,b,"Bearer ID")[0],401)
        self.assertEqual(self.request(p,{**b,"mode":"live"},t)[0],400)
        self.assertEqual(self.request(p,{**b,"action":"block"},t)[0],200)
        self.assertEqual(self.request(p,b,t)[0],200)
        self.assertEqual(self.request("account/challenge",{"asset":ASSET},"Bearer ID")[0],400)
    def test_claim_identity_and_replay(self):
        self.assertEqual(self.request("commerce/reconcile",self.body,"Bearer "+self.token)[0],200)
        self.assertEqual(self.request("account/challenge",{"asset":ASSET},"Bearer "+self.token)[0],401)
        self.assertEqual(self.request("account/challenge",{"asset":"us.pajic.chomp"},"Bearer ID")[0],400)
        self.assertEqual(self.request("account/challenge",{"asset":ASSET},"Bearer ID")[0],200)
