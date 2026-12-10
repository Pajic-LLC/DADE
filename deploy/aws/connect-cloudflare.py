#!/usr/bin/env python3
"""One-time Pajic Pages / ID integration. Run privately in AWS CloudShell."""
import getpass,json,re,sys,urllib.request,urllib.error,uuid
from pathlib import Path
DB="d4070a3d-347c-4b09-a7b2-7c937f587974"
PROJECT="pjic"
BASE="https://api.cloudflare.com/client/v4"
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
def main():
    home=Path.home()/".pajic-deeds-beta"
    cfg=json.loads((home/"chomp-public-config.json").read_text())
    admin=(home/"cloudflare-admin-token.txt").read_text().strip()
    if not re.fullmatch(r"https://[a-z0-9]+\.execute-api\.us-east-1\.amazonaws\.com",cfg["endpoint"]) or len(admin)<43:
        raise RuntimeError("Invalid local issuer configuration")
    token=getpass.getpass("Paste your temporary Cloudflare API token (hidden): ").strip()
    if not token:raise RuntimeError("No token provided")
    opener=urllib.request.build_opener(NoRedirect)
    def api(path,method="GET",payload=None,content_type="application/json"):
        data=None if payload is None else (payload if isinstance(payload,bytes) else json.dumps(payload).encode())
        req=urllib.request.Request(BASE+path,data=data,method=method,headers={"Authorization":"Bearer "+token,"Content-Type":content_type})
        try:
            with opener.open(req,timeout=45) as response: result=json.loads(response.read())
        except urllib.error.HTTPError as e:
            raise RuntimeError("Cloudflare API returned HTTP "+str(e.code)+"; check token permissions and project") from None
        if not result.get("success"):raise RuntimeError("Cloudflare rejected an API operation")
        return result.get("result")
    accounts=api("/accounts?per_page=50")
    if not isinstance(accounts,list):raise RuntimeError("Could not list Cloudflare accounts")
    matches=[]
    for account in accounts:
        aid=account.get("id","")
        if not re.fullmatch(r"[a-f0-9]{32}",aid):continue
        try:
            project=api("/accounts/"+aid+"/pages/projects/"+PROJECT)
            db=api("/accounts/"+aid+"/d1/database/"+DB)
        except RuntimeError:continue
        if project.get("name")==PROJECT and db.get("uuid")==DB and db.get("name")=="pajic-content":
            matches.append((aid,project))
    if len(matches)!=1:raise RuntimeError("Could not uniquely locate the existing pjic project and database")
    aid,project=matches[0]
    page="/accounts/"+aid+"/pages/projects/"+PROJECT
    query="/accounts/"+aid+"/d1/database/"+DB+"/query"
    production=project.get("deployment_configs",{}).get("production",{})
    binding=(production.get("d1_databases") or {}).get("PAJIC_DB")
    if not isinstance(binding,dict) or binding.get("id")!=DB:raise RuntimeError("Production PAJIC_DB binding mismatch; no writes made")
    if project.get("production_branch")!="main":raise RuntimeError("Unexpected production branch; no writes made")
    def sql(statement,params=None):
        body={"sql":statement}
        if params is not None:body["params"]=params
        rows=api(query,"POST",body)
        if not isinstance(rows,list) or not all(r.get("success") for r in rows):raise RuntimeError("D1 operation failed")
        return rows[-1].get("results",[])
    existing=sql("SELECT client_id,redirect_uris,allowed_scopes,is_confidential,status FROM id_developer_apps WHERE client_id=?",[cfg["id_client_id"]])
    def verify_client(rows):
        if len(rows)!=1:return False
        c=rows[0]
        return (json.loads(c["redirect_uris"])==["http://127.0.0.1:49231/id/callback"] and json.loads(c["allowed_scopes"])==["openid"] and c["is_confidential"]==0 and c["status"]=="active")
    if existing and not verify_client(existing):raise RuntimeError("Existing Chomp ID client conflicts; no writes made")
    owners=sql("SELECT DISTINCT u.id FROM id_users u JOIN pajic_admin_users a ON a.ucid=u.ucid JOIN pajic_admin_user_roles ur ON ur.ucid=u.ucid JOIN pajic_roles r ON r.id=ur.role_id WHERE a.added_by_ucid='system:bootstrap' AND u.status='active' AND r.key='super_admin'")
    if not existing and len(owners)!=1:raise RuntimeError("Cannot identify a unique active bootstrap administrator; no writes made")
    print("PASS: correct production Pages project, D1 database and ID configuration found")
    if input("Apply only the Deeds/ID changes and connect the issuer? Type CONNECT: ").strip()!="CONNECT":
        print("Canceled; no changes made.");return
    sql("""CREATE TABLE IF NOT EXISTS id_registration_codes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT NOT NULL,code_hash TEXT NOT NULL,
      legal_name TEXT NOT NULL,display_name TEXT NOT NULL,dob TEXT,country TEXT,
      attempts INTEGER NOT NULL DEFAULT 0,used INTEGER NOT NULL DEFAULT 0,ip TEXT,
      expires_at TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT (datetime('now')));
      CREATE INDEX IF NOT EXISTS idx_id_registration_codes_email ON id_registration_codes(email,created_at);""")
    sql("""INSERT OR IGNORE INTO pajic_permissions(key,label) VALUES('deeds:manage','Issue and revoke software access through Deeds');
      INSERT OR IGNORE INTO pajic_role_permissions(role_id,permission_id)
      SELECT r.id,p.id FROM pajic_roles r,pajic_permissions p WHERE r.key='super_admin' AND p.key='deeds:manage';""")
    if not existing:
        sql("""INSERT INTO id_developer_apps(client_id,client_secret,user_id,name,description,website,redirect_uris,allowed_scopes,min_verification_level,is_confidential,status)
          SELECT ?,NULL,?,'Chomp','First-party Chomp desktop activation','https://pajic.us',?, ?,0,0,'active'
          WHERE NOT EXISTS(SELECT 1 FROM id_developer_apps WHERE client_id=?)""",[cfg["id_client_id"],owners[0]["id"],'["http://127.0.0.1:49231/id/callback"]','["openid"]',cfg["id_client_id"]])
    if not verify_client(sql("SELECT client_id,redirect_uris,allowed_scopes,is_confidential,status FROM id_developer_apps WHERE client_id=?",[cfg["id_client_id"]])):
        raise RuntimeError("ID client did not verify; no Cloudflare secret changes made")
    print("PASS: required database changes and Chomp ID client")
    # Patch only these two settings; never return or print the secret values.
    api(page,"PATCH",{"deployment_configs":{"production":{"env_vars":{
      "DEEDS_SERVICE_URL":{"type":"secret_text","value":cfg["endpoint"]},
      "DEEDS_ADMIN_TOKEN":{"type":"secret_text","value":admin}
    }}}})
    updated=api(page)
    variables=updated.get("deployment_configs",{}).get("production",{}).get("env_vars",{})
    if not all(variables.get(k,{}).get("type")=="secret_text" for k in ("DEEDS_SERVICE_URL","DEEDS_ADMIN_TOKEN")):
        raise RuntimeError("Secret bindings could not be verified")
    print("PASS: issuer connected to production Pages; secret values were not displayed")
    source=updated.get("source") or {}
    sc=source.get("config") or {}
    if source.get("type")=="github" and str(sc.get("owner","")).lower()=="leonpajicc" and str(sc.get("repo_name","")).lower()=="pjic":
        boundary=uuid.uuid4().hex
        form=("--"+boundary+"\r\nContent-Disposition: form-data; name=\"branch\"\r\n\r\nmain\r\n--"+boundary+"--\r\n").encode()
        api(page+"/deployments","POST",form,"multipart/form-data; boundary="+boundary)
        print("PASS: production deployment requested; final status still needs verification")
    else:
        print("Pages settings saved; existing project requires its normal production redeployment")
    print("CLOUDFLARE CONNECTION CONFIGURED. No tokens printed. Revoke the temporary Cloudflare API token when finished.")
if __name__=="__main__":
    try:main()
    except Exception as exc:
        print("Connection stopped: "+(str(exc) if isinstance(exc,RuntimeError) else type(exc).__name__),file=sys.stderr)
        sys.exit(1)
