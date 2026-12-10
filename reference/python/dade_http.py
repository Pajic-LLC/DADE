"""First-party beta issuance HTTP boundary. No production private key in this process.

Run behind TLS and a trusted edge with request size limits. The service needs
a persistent database and an independently provisioned signing service.
"""
from __future__ import annotations
import base64
import hashlib
import hmac
import json
import os
import re
import time
import urllib.request
from pathlib import Path

from dade_beta_issuer import BetaIssuer
from dade_verify import VerificationError

MAX_BODY = 560_000
HEX = re.compile(r"[0-9a-f]+\Z")
CODE = re.compile(r"[A-Za-z0-9_-]{43}\Z")
ASSET = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}\Z")

def valid_asset(value):
    return isinstance(value,str) and ASSET.fullmatch(value) is not None and value not in (".","..")

def valid_code(value):
    return isinstance(value,str) and CODE.fullmatch(value) is not None and base64.urlsafe_b64encode(base64.urlsafe_b64decode(value+"=")).decode().rstrip("=")==value

def unhex(value, size=None, maximum=65536):
    if not isinstance(value,str) or not 0<len(value)<=2*maximum or len(value)%2 or not HEX.fullmatch(value):
        raise ValueError("invalid encoded credential")
    result=bytes.fromhex(value)
    if size is not None and len(result)!=size:
        raise ValueError("invalid encoded credential length")
    return result

def wire(value):
    if isinstance(value,bytes): return value.hex()
    if isinstance(value,dict): return {k:wire(v) for k,v in value.items()}
    if isinstance(value,(list,tuple)): return [wire(x) for x in value]
    return value

def fields(body,required,optional=()):
    if not isinstance(body,dict) or not set(required)<=set(body) or not set(body)<=set(required)|set(optional):
        raise ValueError("invalid request fields")

def read_json(environ):
    if environ.get("CONTENT_TYPE","").split(";")[0].strip().lower()!="application/json":
        raise ValueError("JSON required")
    length=int(environ.get("CONTENT_LENGTH") or "0")
    if not 0<length<=MAX_BODY: raise ValueError("invalid request length")
    raw=environ["wsgi.input"].read(length)
    if len(raw)!=length: raise ValueError("incomplete request")
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result: raise ValueError("duplicate field")
            result[k]=v
        return result
    return json.loads(raw,object_pairs_hook=unique)

class Service:
    def __init__(self, factory, admin_token, clock=time.time, terms_sha256=None, *, assets, account_auth=None):
        if not isinstance(admin_token,str) or len(admin_token)<43: raise ValueError("strong admin token required")
        if not isinstance(terms_sha256,bytes) or len(terms_sha256)!=32: raise ValueError("approved terms hash required")
        self.factory=factory
        self.token=admin_token
        self.clock=clock
        self.terms=terms_sha256
        if not assets or not all(valid_asset(a) for a in assets): raise ValueError("configured asset allowlist required")
        self.assets=frozenset(assets)
        self.account_auth=account_auth

    def respond(self,start,status,payload):
        body=json.dumps(wire(payload),separators=(",",":")).encode()
        start(status,[("Content-Type","application/json"),("Cache-Control","no-store"),
                      ("X-Content-Type-Options","nosniff"),("Content-Length",str(len(body)))])
        return [body]

    def __call__(self,env,start):
        path=env.get("PATH_INFO","")
        method=env.get("REQUEST_METHOD","")
        if path=="/health" and method=="GET":
            return self.respond(start,"200 OK",{"status":"available"})
        admin=path.startswith("/v1/admin/")
        if admin and not hmac.compare_digest(env.get("HTTP_AUTHORIZATION",""),"Bearer "+self.token):
            return self.respond(start,"401 Unauthorized",{"error":"Unauthorized"})
        if path not in {"/v1/admin/grants","/v1/admin/revoke","/v1/admin/devices","/v1/challenge","/v1/activate","/v1/account/challenge","/v1/account/activate"}:
            return self.respond(start,"404 Not Found",{"error":"Unknown endpoint"})
        issuer=None
        try:
            issuer=self.factory()
            issuer.db.executescript("""
              CREATE TABLE IF NOT EXISTS http_limits(bucket TEXT NOT NULL, window INTEGER NOT NULL, hits INTEGER NOT NULL, PRIMARY KEY(bucket,window));
              CREATE TABLE IF NOT EXISTS issuer_audit(at INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, grant_id BLOB NOT NULL);
            """)
            if not admin and not self.rate(issuer,"global",300):
                return self.respond(start,"429 Too Many Requests",{"error":"Try again later"})
            if path=="/v1/admin/grants" and method=="GET":
                rows=issuer.db.execute("SELECT g.id,g.asset,g.platforms,g.ends,g.max_devices,g.owner,g.revoked,g.code_ends,a.subject AS account_subject FROM grants g LEFT JOIN account_grants a ON a.grant_id=g.id ORDER BY g.ends DESC LIMIT 500").fetchall()
                return self.respond(start,"200 OK",{"grants":[dict(row) for row in rows]})
            if method!="POST":
                return self.respond(start,"405 Method Not Allowed",{"error":"Method not allowed"})
            body=read_json(env)
            if admin:
                actor=env.get("HTTP_X_DEEDS_ACTOR","")
                if not re.fullmatch(r"[A-Za-z0-9:_-]{1,80}",actor): raise ValueError("invalid administrator identity")
                if path=="/v1/admin/grants":
                    fields(body,("asset","days","max_devices","platforms"),("account_subject",))
                    subject=body.get("account_subject")
                    if "account_subject" in body and (self.account_auth is None or not isinstance(subject,str) or not re.fullmatch(r"[A-Za-z0-9:_-]{1,160}",subject)): raise ValueError("invalid account assignment")
                    if not valid_asset(body["asset"]) or body["asset"] not in self.assets: raise ValueError("asset not configured")
                    days=body["days"]
                    if type(days) is not int or not 1<=days<=90: raise ValueError("invalid beta duration")
                    grant,code=issuer.issue_invite(body["asset"],body["platforms"],int(self.clock())+days*86400,
                                                   body["max_devices"],self.terms,account_subject=subject)
                    self.audit(issuer,actor,"issue",grant)
                    return self.respond(start,"201 Created",{"id":grant,**({"key":code} if subject is None else {"account_subject":subject})})
                if path=="/v1/admin/revoke":
                    fields(body,("grant",),("device",))
                    grant=unhex(body["grant"],16)
                    if issuer.db.execute("SELECT 1 FROM grants WHERE id=?",(grant,)).fetchone() is None: raise ValueError("unknown grant")
                    if "device" in body:
                        issuer.revoke_device(grant,unhex(body["device"],16))
                        self.audit(issuer,actor,"revoke_device",grant)
                    else:
                        issuer.revoke_grant(grant)
                        self.audit(issuer,actor,"revoke_grant",grant)
                    return self.respond(start,"200 OK",{"ok":True})
                if path=="/v1/admin/devices":
                    fields(body,("grant",))
                    rows=issuer.db.execute("SELECT device,sequence,revoked FROM devices WHERE grant_id=?",(unhex(body["grant"],16),))
                    return self.respond(start,"200 OK",{"devices":[dict(row) for row in rows]})
            account=None
            if path.startswith("/v1/account/"):
                if self.account_auth is None: return self.respond(start,"503 Service Unavailable",{"error":"Account activation unavailable"})
                account=self.account_auth(env.get("HTTP_AUTHORIZATION",""))
                if not isinstance(account,str) or not re.fullmatch(r"[A-Za-z0-9:_-]{1,160}",account):
                    return self.respond(start,"401 Unauthorized",{"error":"Sign in required"})
                if not self.rate(issuer,"account:"+hashlib.sha256(account.encode()).hexdigest(),12):
                    return self.respond(start,"429 Too Many Requests",{"error":"Try again later"})
            if path=="/v1/account/challenge":
                fields(body,("asset",))
                asset=body["asset"]
                if not valid_asset(asset) or asset not in self.assets: raise VerificationError("activation denied")
                rows=issuer.db.execute("SELECT g.id FROM grants g JOIN account_grants a ON a.grant_id=g.id WHERE a.subject=? AND g.asset=? AND g.revoked=0 AND g.ends>? ORDER BY g.ends DESC LIMIT 2",(account,asset,int(self.clock()))).fetchall()
                if len(rows)!=1: raise VerificationError("activation denied")
                grant=rows[0]["id"]
                return self.respond(start,"200 OK",{"grant":grant,"challenge":issuer.challenge(grant)})
            if path=="/v1/challenge":
                fields(body,("asset",),("grant","code"))
                asset=body["asset"]
                if not valid_asset(asset) or asset not in self.assets or ("grant" in body)==("code" in body):
                    raise VerificationError("activation denied")
                if "code" in body:
                    code=body["code"]
                    if not valid_code(code): raise VerificationError("activation denied")
                    digest=hashlib.sha256(code.encode()).digest()
                    row=issuer.db.execute("SELECT id,owner,code_ends FROM grants WHERE code_hash=? AND asset=? AND NOT EXISTS(SELECT 1 FROM account_grants WHERE grant_id=grants.id)",(digest,asset)).fetchone()
                    if row is None or (row["owner"] is None and int(self.clock())>=row["code_ends"]):
                        raise VerificationError("activation denied")
                    grant=row["id"]
                else:
                    grant=unhex(body["grant"],16)
                    row=issuer.db.execute("SELECT owner FROM grants WHERE id=? AND asset=?",(grant,asset)).fetchone()
                    if row is None or row["owner"] is None: raise VerificationError("activation denied")
                if not self.rate(issuer,"grant:"+grant.hex(),12):
                    return self.respond(start,"429 Too Many Requests",{"error":"Try again later"})
                return self.respond(start,"200 OK",{"grant":grant,"challenge":issuer.challenge(grant)})
            if path in ("/v1/activate","/v1/account/activate"):
                fields(body,("asset","grant","challenge","anchor","controller","device","proof","platform"),("code",))
                if not valid_asset(body["asset"]) or body["asset"] not in self.assets: raise VerificationError("activation denied")
                grant=unhex(body["grant"],16)
                if not self.rate(issuer,"activate:"+grant.hex(),10):
                    return self.respond(start,"429 Too Many Requests",{"error":"Try again later"})
                if issuer.db.execute("SELECT 1 FROM grants WHERE id=? AND asset=?",(grant,body["asset"])).fetchone() is None: raise VerificationError("activation denied")
                result=issuer.activate(grant,unhex(body["challenge"],32),unhex(body["anchor"]),
                    unhex(body["controller"]),unhex(body["device"]),unhex(body["proof"]),
                    code=body.get("code"),platform=body["platform"],account_subject=account)
                return self.respond(start,"200 OK",{"grant":result.grant_id,"deed":result.deed,
                    "signing_credential":result.signing_credential,"lease":result.lease,
                    "lease_signing_credential":result.lease_signing_credential})
            return self.respond(start,"405 Method Not Allowed",{"error":"Method not allowed"})
        except (ValueError,TypeError,KeyError,VerificationError,UnicodeError):
            return self.respond(start,"400 Bad Request",{"error":"Request rejected" if admin else "Activation denied"})
        except Exception:
            # Never expose exception text, key material, proofs or codes.
            return self.respond(start,"503 Service Unavailable",{"error":"Service temporarily unavailable"})
        finally:
            if issuer is not None: issuer.db.close()

    def rate(self,issuer,key,limit):
        window=int(self.clock())//60
        with issuer.transaction():
            issuer.db.execute("DELETE FROM http_limits WHERE window<?",(window-2,))
            issuer.db.execute("INSERT INTO http_limits VALUES(?,?,1) ON CONFLICT(bucket,window) DO UPDATE SET hits=hits+1",(key,window))
            hits=issuer.db.execute("SELECT hits FROM http_limits WHERE bucket=? AND window=?",(key,window)).fetchone()[0]
        return hits<=limit

    def audit(self,issuer,actor,action,grant):
        issuer.db.execute("INSERT INTO issuer_audit VALUES(?,?,?,?)",(int(self.clock()),actor,action,grant))

def public_material(name):
    path=os.environ.get(name)
    encoded=os.environ.get(name+"_B64")
    if bool(path)==bool(encoded):
        raise ValueError("configure exactly one public material source")
    if encoded:
        if len(encoded)>90000: raise ValueError("oversized public material")
        data=base64.b64decode(encoded,validate=True)
    else:
        with Path(path).open("rb") as f:
            data=f.read(65537)
    if not 0<len(data)<=65536: raise ValueError("invalid public material length")
    return data

def from_environment():
    database=os.environ["DEEDS_DATABASE"]
    if not Path(database).is_absolute() or database==":memory:":
        raise ValueError("persistent absolute database path required")
    root=public_material("DEEDS_ROOT_PEM")
    credential=public_material("DEEDS_SIGNING_CREDENTIAL")
    account_auth=None
    if os.environ.get("DEEDS_ID_CLIENT_ID"):
        from dade_id_account import IDAccountAuth
        account_auth=IDAccountAuth(os.environ["DEEDS_ID_CLIENT_ID"])
    if os.environ.get("DEEDS_KMS_SIGNING_KEY"):
        from dade_kms import KmsSigner
        import boto3
        from botocore.config import Config
        kms=boto3.client("kms",config=Config(connect_timeout=3,read_timeout=5,retries={"max_attempts":2,"mode":"standard"}))
        signer=KmsSigner(kms,os.environ["DEEDS_KMS_SIGNING_KEY"])
        from dade_issuer import verify_signing_credential
        from dade_identity import load_p256_public_key
        verified=verify_signing_credential(credential,load_p256_public_key(root))
        if signer.public_key.public_numbers()!=verified.signing_public_key.public_numbers():
            raise ValueError("KMS key does not match issuer signing credential")
        return Service(lambda:BetaIssuer(database,root,credential,signer.sign),
                       os.environ["DEEDS_ADMIN_TOKEN"],terms_sha256=unhex(os.environ["DEEDS_TERMS_SHA256"],32),assets=os.environ["DEEDS_ASSETS"].split(","),account_auth=account_auth)
    endpoint=os.environ["DEEDS_SIGNER_URL"]
    from urllib.parse import urlsplit
    parsed=urlsplit(endpoint)
    if parsed.scheme!="https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("HTTPS signing endpoint required")
    token=os.environ["DEEDS_SIGNER_TOKEN"]
    if len(token)<43: raise ValueError("strong signer token required")
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs): return None
    opener=urllib.request.build_opener(NoRedirect)
    def sign(message):
        request=urllib.request.Request(endpoint,data=json.dumps({"message":base64.b64encode(message).decode()}).encode(),
            headers={"Content-Type":"application/json","Authorization":"Bearer "+token},method="POST")
        with opener.open(request,timeout=5) as response:
            raw=response.read(4097)
            if len(raw)>4096: raise ValueError("oversized signer response")
            value=json.loads(raw)
            signature=base64.b64decode(value["signature"],validate=True)
            if len(signature)!=64: raise ValueError("invalid signer response")
            return signature
    return Service(lambda:BetaIssuer(database,root,credential,sign),
                   os.environ["DEEDS_ADMIN_TOKEN"],terms_sha256=unhex(os.environ["DEEDS_TERMS_SHA256"],32),assets=os.environ["DEEDS_ASSETS"].split(","),account_auth=account_auth)
