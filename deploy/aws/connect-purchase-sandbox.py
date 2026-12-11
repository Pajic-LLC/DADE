#!/usr/bin/env python3
"""Configure the existing ID-hosted, single-account test checkout; no live payments."""
import getpass,json,os,re,subprocess,sys,urllib.request,urllib.error,urllib.parse,uuid
from pathlib import Path
PROJECT="pjic"
LIVE_DB="d4070a3d-347c-4b09-a7b2-7c937f587974"
DB_NAME="chomp-purchase-sandbox"
WEBHOOK="https://id.pajic.it/api/chomp/webhook"
PRICE_IDS={"price_1UlGrZAUuWw5hv6WU3Ib4qD4":(1299,"exclusive"),"price_1UlGrgAUuWw5hv6WRycC3s2s":(1299,"exclusive"),"price_1UlGrnAUuWw5hv6Wyu6LyBJc":(1499,"inclusive"),"price_1UlGrpAUuWw5hv6WUd4W9Vom":(1499,"inclusive")}
EVENTS=["checkout.session.completed","checkout.session.async_payment_succeeded","checkout.session.expired","charge.refunded","charge.dispute.created"]
class Stop(Exception):pass
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
opener=urllib.request.build_opener(NoRedirect)
def request(url,method="GET",headers=None,data=None):
    req=urllib.request.Request(url,method=method,headers=headers or {},data=data)
    try:
        with opener.open(req,timeout=45) as response:
            raw=response.read(4_000_001)
            if len(raw)>4_000_000:raise Stop("Oversized provider response")
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        raise Stop("Provider request failed: HTTP "+str(exc.code)+" at "+urllib.parse.urlsplit(url).hostname+urllib.parse.urlsplit(url).path) from None
def main():
    os.umask(0o077)
    home=Path.home()/".pajic-deeds-purchase-sandbox"
    public=json.loads((home/"public.json").read_text())
    if public.get("mode")!="test" or public.get("asset")!="us.pajic.chomp.sandbox" or public["issuer"]=="659ce993679e40805862d60d961f6ed8" or not re.fullmatch(r"https://[a-z0-9]+\.execute-api\.us-east-1\.amazonaws\.com",public["endpoint"]) or public["endpoint"]=="https://07q3644csk.execute-api.us-east-1.amazonaws.com":raise Stop("Invalid sandbox public configuration")
    health=request(public["endpoint"]+"/health")
    if health.get("issuer")!=public["issuer"] or health.get("mode")!="test" or health.get("asset")!=public["asset"]:raise Stop("Sandbox health mismatch")
    config=json.loads(subprocess.check_output(["aws","ssm","get-parameter","--name","/pajic/deeds/purchase-sandbox/config","--with-decryption","--query","Parameter.Value","--output","text","--region","us-east-1"],text=True))
    commerce=config["commerce_token"]
    if len(commerce)<43:raise Stop("Invalid isolated commerce credential")
    # Use the exact successful operator diagnostic HTTP client and user agent.
    # No redirects, no credentials; preserve a fail-closed response check.
    probe=subprocess.run(["curl","-sS","--max-time","15","-A","Pajic-Deeds/1.0","-w","\\n%{http_code}","https://id.pajic.it/api/chomp/sandbox-checkout"],capture_output=True,text=True,timeout=20)
    if probe.returncode!=0:raise Stop("Sandbox endpoint probe failed; no changes made")
    raw,sep,code=probe.stdout.rpartition("\n")
    try:
        data=json.loads(raw)
        status=int(code)
    except (ValueError,TypeError):
        raise Stop("Sandbox endpoint returned non-JSON (HTTP "+code[:3]+"); no changes made") from None
    if not isinstance(data,dict) or status not in (401,503) or data.get("error") not in ("Checkout is not available.","Sandbox database unavailable","Sign in with your personal ID."):
        raise Stop("Unexpected sandbox response (HTTP "+str(status)+"); no changes made")
    print("PASS: deployed sandbox endpoint verified.")
    # Never ask for or accept a live Stripe key.
    stripe_key=getpass.getpass("Paste your Stripe TEST secret key (hidden, sk_test_ or rk_test_): ").strip()
    if not re.fullmatch(r"(sk|rk)_test_[A-Za-z0-9_]+",stripe_key):raise Stop("Test key required. Live keys are rejected.")
    cf_token=getpass.getpass("Paste temporary Cloudflare API token (hidden): ").strip()
    if not cf_token:raise Stop("Cloudflare token required")
    def stripe(path,method="GET",payload=None):
        return request("https://api.stripe.com/v1"+path,method,{"Authorization":"Bearer "+stripe_key,"Stripe-Version":"2026-04-22.dahlia","Content-Type":"application/x-www-form-urlencoded"},None if payload is None else urllib.parse.urlencode(payload).encode())
    def cf(path,method="GET",payload=None,ctype="application/json"):
        data=None if payload is None else payload if isinstance(payload,bytes) else json.dumps(payload).encode()
        result=request("https://api.cloudflare.com/client/v4"+path,method,{"Authorization":"Bearer "+cf_token,"Content-Type":ctype},data)
        if not result.get("success"):raise Stop("Cloudflare rejected "+path)
        return result.get("result")
    for pid,(amount,tax) in PRICE_IDS.items():
        p=stripe("/prices/"+pid)
        if p.get("id")!=pid or p.get("livemode") is not False or p.get("currency")!="usd" or p.get("unit_amount")!=amount or p.get("tax_behavior")!=tax or p.get("type")!="one_time" or not p.get("active"):raise Stop("Stripe test catalog mismatch")
    accounts=cf("/accounts?per_page=50")
    matches=[]
    for account in accounts:
        aid=account.get("id","")
        if not re.fullmatch(r"[a-f0-9]{32}",aid):continue
        try:
            project=cf("/accounts/"+aid+"/pages/projects/"+PROJECT)
            db=cf("/accounts/"+aid+"/d1/database/"+LIVE_DB)
        except Stop:continue
        if project.get("name")==PROJECT and db.get("uuid")==LIVE_DB and db.get("name")=="pajic-content":matches.append((aid,project))
    if len(matches)!=1:raise Stop("Cannot uniquely identify existing Pages project")
    aid,project=matches[0];prefix="/accounts/"+aid
    page=prefix+"/pages/projects/"+PROJECT
    prod=project.get("deployment_configs",{}).get("production",{})
    existing_dbs=prod.get("d1_databases") or {}
    if existing_dbs.get("PAJIC_DB",{}).get("id")!=LIVE_DB or project.get("production_branch")!="main":raise Stop("Production configuration mismatch")
    source=(project.get("source") or {}).get("config") or {}
    if str(source.get("owner","")).lower()!="leonpajicc" or str(source.get("repo_name","")).lower()!="pjic":raise Stop("Unexpected Pages repository")
    def sql(db,statement,params=None):
        data={"sql":statement}
        if params is not None:data["params"]=params
        result=cf(prefix+"/d1/database/"+db+"/query","POST",data)
        if not isinstance(result,list) or not result or not all(r.get("success") for r in result):raise Stop("D1 operation failed")
        return result[-1].get("results",[])
    # Read only from the existing identity database.
    owners=sql(LIVE_DB,"SELECT DISTINCT u.ucid FROM id_users u JOIN pajic_admin_users a ON a.ucid=u.ucid JOIN pajic_admin_user_roles ur ON ur.ucid=a.ucid JOIN pajic_roles r ON r.id=ur.role_id WHERE a.added_by_ucid='system:bootstrap' AND u.status='active' AND r.key='super_admin'")
    if len(owners)!=1 or not re.fullmatch(r"[A-HJ-NP-Z2-9]{8}",owners[0]["ucid"]):raise Stop("Could not identify unique active bootstrap admin")
    ucid=owners[0]["ucid"]
    print("PASS: sandbox trust, test Stripe catalog and existing website verified.")
    print("Test checkout will be limited to the bootstrap administrator ID ending "+ucid[-4:]+".")
    print("Creates one isolated D1 database and a Stripe TEST webhook, adds only Chomp sandbox bindings, and requests a Pages redeploy. No live sales enabled.")
    if input("Proceed? Type CONNECT: ").strip()!="CONNECT":return
    # Do not bind to an existing unrelated database, or initialize any live DB.
    dbs=cf(prefix+"/d1/database?name="+DB_NAME+"&per_page=100")
    found=[d for d in dbs if d.get("name")==DB_NAME]
    if len(found)>1:raise Stop("Ambiguous sandbox database")
    if not found:found=[cf(prefix+"/d1/database","POST",{"name":DB_NAME})]
    dbid=found[0]["uuid"]
    if dbid==LIVE_DB or not re.fullmatch(r"[a-f0-9-]{36}",dbid):raise Stop("Unsafe sandbox database ID")
    if existing_dbs.get("CHOMP_ORDER_DB",{}).get("id") not in (None,dbid):raise Stop("Existing sandbox binding mismatch")
    if any(v.get("id")==dbid for k,v in existing_dbs.items() if k!="CHOMP_ORDER_DB"):raise Stop("Database already used by another binding")
    schema=(Path(__file__).resolve().parent/"purchase-sandbox-orders.sql").read_text()
    sql(dbid,schema)
    names=sql(dbid,"SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'chomp_%'")
    if {r["name"] for r in names}!={"chomp_orders","chomp_payment_events","chomp_fulfillment"}:raise Stop("Sandbox schema mismatch")
    # Reuse an existing webhook only if its secret is supplied or was saved privately.
    endpoints=stripe("/webhook_endpoints?limit=100")
    if endpoints.get("has_more"):raise Stop("Too many webhooks to safely identify the sandbox endpoint")
    matching=[w for w in endpoints.get("data",[]) if w.get("url")==WEBHOOK]
    if len(matching)>1:raise Stop("Duplicate sandbox webhooks; reconcile first")
    secret_file=home/"stripe-webhook.json"
    if matching:
        w=matching[0]
        if w.get("livemode") is not False or set(w.get("enabled_events",[]))!=set(EVENTS) or w.get("status")!="enabled":raise Stop("Existing webhook configuration differs")
        saved=json.loads(secret_file.read_text()) if secret_file.is_file() else {}
        secret=saved.get("secret") if saved.get("id")==w["id"] else None
        if not secret:secret=getpass.getpass("Paste existing TEST webhook signing secret (hidden): ").strip()
    else:
        payload=[("url",WEBHOOK),("api_version","2026-04-22.dahlia"),("description","Chomp isolated purchase sandbox")]+[("enabled_events[]",e) for e in EVENTS]
        w=stripe("/webhook_endpoints","POST",payload)
        if w.get("livemode") is not False or w.get("url")!=WEBHOOK:raise Stop("Unexpected webhook response")
        secret=w.get("secret")
    if not isinstance(secret,str) or not secret.startswith("whsec_"):raise Stop("Webhook signing secret missing")
    fd=os.open(secret_file,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as f:json.dump({"id":w["id"],"secret":secret},f)
    # Keep production sales flags and unrelated settings unchanged.
    variables={k:{"type":"secret_text","value":v} for k,v in {"CHOMP_SANDBOX_STRIPE_SECRET":stripe_key,"CHOMP_SANDBOX_STRIPE_WEBHOOK_SECRET":secret,"CHOMP_SANDBOX_COMMERCE_TOKEN":commerce,"CHOMP_TEST_UCID":ucid,"CHOMP_SANDBOX_ISSUER_URL":public["endpoint"],"CHOMP_SANDBOX_ISSUER":public["issuer"],"CHOMP_SANDBOX_FULFILLMENT":"enabled","CHOMP_CHECKOUT_MODE":"test"}.items()}
    old_vars=prod.get("env_vars") or {}
    bindings={**existing_dbs,"CHOMP_ORDER_DB":{"id":dbid}}
    cf(page,"PATCH",{"deployment_configs":{"production":{"d1_databases":bindings,"env_vars":variables}}})
    updated=cf(page).get("deployment_configs",{}).get("production",{})
    if updated.get("d1_databases",{}).get("CHOMP_ORDER_DB",{}).get("id")!=dbid or updated.get("d1_databases",{}).get("PAJIC_DB",{}).get("id")!=LIVE_DB:raise Stop("Database bindings did not verify")
    newvars=updated.get("env_vars") or {}
    if not set(old_vars)<=set(newvars) or not all(newvars.get(k,{}).get("type")=="secret_text" for k in variables):raise Stop("Environment bindings did not verify")
    boundary=uuid.uuid4().hex
    data=("--"+boundary+"\r\nContent-Disposition: form-data; name=\"branch\"\r\n\r\nmain\r\n--"+boundary+"--\r\n").encode()
    cf(page+"/deployments","POST",data,"multipart/form-data; boundary="+boundary)
    print("PASS: dedicated database, sandbox webhook and credentials configured. Pages redeployment requested, not yet verified.")
    print("No live payments enabled. No credentials printed. Revoke temporary Cloudflare token after verification.")
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("Setup stopped:",str(e) if isinstance(e,Stop) else type(e).__name__,file=sys.stderr);sys.exit(1)
