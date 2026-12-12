"""Dedicated retail entry point, separate from beta and sandbox."""
import base64,json,os,time
from dade_lambda import handle,answer
from dade_dynamo_issuer import DynamoStore
from dade_kms import KmsSigner
from dade_id_account import IDAccountAuth
from dade_purchase_retail import RetailPurchaseIssuer, PRODUCTION_ISSUER
from dade_retail_http import PurchaseService

_cached=None
def config_service():
    global _cached
    if _cached and time.monotonic()<_cached[0]:return _cached[1]
    if os.environ.get("DEEDS_RETAIL_MODE")!="live":raise ValueError("retail only")
    import boto3
    from botocore.config import Config
    cfg=Config(connect_timeout=3,read_timeout=5,retries={"max_attempts":2,"mode":"standard"})
    parameter=os.environ["DEEDS_RETAIL_CONFIG_PARAMETER"]
    if not parameter.startswith("/pajic/deeds/purchase-retail/"):raise ValueError("separate retail configuration required")
    settings=json.loads(boto3.client("ssm",config=cfg).get_parameter(Name=parameter,WithDecryption=True)["Parameter"]["Value"])
    root=base64.b64decode(settings["root"],validate=True)
    credential=base64.b64decode(settings["credential"],validate=True)
    signer=KmsSigner(boto3.client("kms",config=cfg),os.environ["DEEDS_RETAIL_SIGNING_KEY_ARN"])
    store=DynamoStore(boto3.client("dynamodb",config=cfg),os.environ["DEEDS_RETAIL_TABLE"])
    store.get("health-probe")
    issuer=RetailPurchaseIssuer(store,root,credential,signer.sign,expected_issuer=PRODUCTION_ISSUER,terms_sha256=bytes.fromhex(settings["terms_sha256"]))
    if signer.public_key.public_numbers()!=issuer.credential.signing_public_key.public_numbers():raise ValueError("signing key mismatch")
    # Do not enable exchange until a trusted hardware destination verifier is provisioned.
    service=PurchaseService(issuer,settings["commerce_token"],IDAccountAuth(os.environ["DEEDS_RETAIL_ID_CLIENT_ID"]))
    _cached=(time.monotonic()+60,service)
    return service

def lambda_handler(event,context):
    try:return handle(event,config_service())
    except Exception:return answer(503,"Retail service unavailable")
