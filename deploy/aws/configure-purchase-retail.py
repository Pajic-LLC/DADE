#!/usr/bin/env python3
"""Provision only the separately named retail SSM configuration."""
import argparse,base64,json,os,secrets,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"reference"/"python"))
import boto3
from dade_kms import KmsSigner,provision
from dade_issuer import issuer_id
from dade_identity import load_p256_public_key
from dade_purchase_retail import PRODUCTION_ISSUER,ASSET
PARAM="/pajic/deeds/purchase-retail/config"
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--terms-sha256",required=True);p.add_argument("--root",required=True);p.add_argument("--operational",required=True);p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    if len(a.terms_sha256)!=64 or not any(bytes.fromhex(a.terms_sha256)):raise ValueError("approved terms digest required")
    kms=boto3.client("kms");ssm=boto3.client("ssm")
    root=KmsSigner(kms,a.root);op=KmsSigner(kms,a.operational)
    if issuer_id(root.public_key)!=PRODUCTION_ISSUER:raise ValueError("approved production root required")
    if a.root==a.operational:raise ValueError("separate operational signer required")
    try:
        config=json.loads(ssm.get_parameter(Name=PARAM,WithDecryption=True)["Parameter"]["Value"])
    except ssm.exceptions.ParameterNotFound:
        now=int(time.time());pem,credential=provision(root,op,now,now+180*86400)
        config={"root":base64.b64encode(pem).decode(),"credential":base64.b64encode(credential).decode(),"commerce_token":secrets.token_urlsafe(48),"terms_sha256":a.terms_sha256}
        ssm.put_parameter(Name=PARAM,Type="SecureString",Value=json.dumps(config,separators=(",",":")),Overwrite=False)
    from dade_issuer import verify_signing_credential
    pem=base64.b64decode(config["root"],validate=True);credential=base64.b64decode(config["credential"],validate=True)
    public=load_p256_public_key(pem)
    verified=verify_signing_credential(credential,public)
    if public.public_numbers()!=root.public_key.public_numbers() or verified.signing_public_key.public_numbers()!=op.public_key.public_numbers() or not verified.valid_from<=int(time.time())<verified.valid_until:raise ValueError("existing retail configuration mismatch or expired")
    if config.get("terms_sha256")!=a.terms_sha256:raise ValueError("existing terms digest differs; explicit rotation required")
    if not isinstance(config["commerce_token"],str) or len(config["commerce_token"])<43:raise ValueError("invalid commerce credential")
    a.out.mkdir(mode=0o700,exist_ok=True)
    if a.out.is_symlink() or a.out.stat().st_uid!=os.getuid() or a.out.stat().st_mode&0o077:raise ValueError("unsafe retail output directory")
    public_config={"asset":ASSET,"issuer":issuer_id(public).hex(),"root":pem.hex(),"mode":"live"}
    # Token remains in SSM; only public trust configuration is written.
    (a.out/"public.json").write_text(json.dumps(public_config,indent=2)+"\n")
    print("Sandbox trust provisioned. Commerce token retained in SSM.")
if __name__=="__main__":main()
