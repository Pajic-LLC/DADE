"""API Gateway HTTP API v2 adapter. Secrets are loaded from SSM, not source."""
from __future__ import annotations
import base64,io,json,os,time
from dade_http import Service,MAX_BODY,unhex
from dade_dynamo_issuer import DynamoIssuer,DynamoStore
from dade_kms import KmsSigner
from dade_identity import load_p256_public_key
from dade_issuer import verify_signing_credential,issuer_id
from dade_id_account import IDAccountAuth

_cached=None
def config_service():
    global _cached
    now=time.monotonic()
    if _cached and now<_cached[0]:return _cached[1]
    import boto3
    from botocore.config import Config
    config=Config(connect_timeout=3,read_timeout=5,retries={"max_attempts":2,"mode":"standard"})
    ssm=boto3.client("ssm",config=config)
    value=ssm.get_parameter(Name=os.environ["DEEDS_CONFIG_PARAMETER"],WithDecryption=True)["Parameter"]["Value"]
    settings=json.loads(value)
    root=base64.b64decode(settings["root"],validate=True)
    credential=base64.b64decode(settings["credential"],validate=True)
    if not 0<len(root)<=65536 or not 0<len(credential)<=65536:raise ValueError("invalid trust material")
    public=load_p256_public_key(root)
    verified=verify_signing_credential(credential,public,issuer_id(public))
    if not verified.valid_from<=int(time.time())<verified.valid_until:raise ValueError("signing credential expired")
    signer=KmsSigner(boto3.client("kms",config=config),os.environ["DEEDS_OPERATIONAL_KEY_ARN"])
    if signer.public_key.public_numbers()!=verified.signing_public_key.public_numbers():raise ValueError("signing key mismatch")
    store=DynamoStore(boto3.client("dynamodb",config=config),os.environ["DEEDS_TABLE"])
    store.get("health-probe")
    auth=IDAccountAuth(os.environ["DEEDS_ID_CLIENT_ID"]) if os.environ.get("DEEDS_ID_CLIENT_ID") else None
    assets=os.environ["DEEDS_ASSETS"].split(",")
    service=Service(lambda:DynamoIssuer(store,root,credential,signer.sign),settings["admin_token"],
                    terms_sha256=unhex(settings["terms_sha256"],32),assets=assets,account_auth=auth)
    _cached=(now+60,service)
    return service

def answer(status,message):
    return {"statusCode":status,"headers":{"content-type":"application/json","cache-control":"no-store","x-content-type-options":"nosniff"},
            "body":json.dumps({"error":message}),"isBase64Encoded":False}
def handle(event,service):
    if not isinstance(event,dict) or event.get("version")!="2.0":return answer(400,"Invalid request")
    try:
        path=event["rawPath"];method=event["requestContext"]["http"]["method"]
        if not isinstance(path,str) or len(path)>128 or not isinstance(method,str):return answer(400,"Invalid request")
        headers={k.lower():v for k,v in (event.get("headers") or {}).items()}
        raw=event.get("body") or ""
        if not isinstance(raw,str) or len(raw)>MAX_BODY*2:return answer(413,"Request too large")
        body=base64.b64decode(raw,validate=True) if event.get("isBase64Encoded") else raw.encode("utf-8")
        if len(body)>MAX_BODY:return answer(413,"Request too large")
        env={"PATH_INFO":path,"REQUEST_METHOD":method,"CONTENT_TYPE":headers.get("content-type",""),
             "CONTENT_LENGTH":str(len(body)),"wsgi.input":io.BytesIO(body),
             "HTTP_AUTHORIZATION":headers.get("authorization",""),"HTTP_X_DEEDS_ACTOR":headers.get("x-deeds-actor","")}
        meta=[]
        result=b"".join(service(env,lambda status,headers:meta.append((status,headers))))
        status,response_headers=meta[0]
        return {"statusCode":int(status.split()[0]),"headers":dict(response_headers),"body":result.decode("utf-8"),"isBase64Encoded":False}
    except (ValueError,TypeError,KeyError,UnicodeError,AttributeError):return answer(400,"Invalid request")

def lambda_handler(event,context):
    try:return handle(event,config_service())
    except Exception:return answer(503,"Issuance service unavailable")
