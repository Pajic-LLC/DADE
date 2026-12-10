#!/usr/bin/env python3
"""Run under an authenticated root-provisioning operator, not the Lambda role."""
import argparse,base64,hashlib,json,os,secrets,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"reference"/"python"))
import boto3
from dade_kms import KmsSigner,provision
from dade_identity import load_p256_public_key
from dade_issuer import issuer_id

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--region",default="us-east-1")
    p.add_argument("--root-key",required=True);p.add_argument("--operational-key",required=True)
    p.add_argument("--terms",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--parameter",default="/pajic/deeds/beta/config")
    args=p.parse_args()
    if args.out.exists():p.error("output directory must not exist")
    terms=args.terms.read_bytes()
    if not terms.strip():p.error("approved beta terms required")
    session=boto3.Session(region_name=args.region)
    kms=session.client("kms");ssm=session.client("ssm")
    try:
        ssm.get_parameter(Name=args.parameter)
    except ssm.exceptions.ParameterNotFound:pass
    else:p.error("configuration already exists; use the reviewed rotation procedure")
    root=KmsSigner(kms,args.root_key);operational=KmsSigner(kms,args.operational_key)
    now=int(time.time());pem,credential=provision(root,operational,now,now+180*86400)
    token=secrets.token_urlsafe(48)
    settings={"root":base64.b64encode(pem).decode(),"credential":base64.b64encode(credential).decode(),
              "admin_token":token,"terms_sha256":hashlib.sha256(terms).hexdigest()}
    args.out.mkdir(mode=0o700,parents=False)
    # Preserve the token before making the AWS call so an ambiguous response
    # does not leave an unrecoverable operator token. Never print it.
    with os.fdopen(os.open(args.out/"cloudflare-admin-token.txt",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"w") as f:f.write(token)
    (args.out/"issuer-root.pem").write_bytes(pem)
    (args.out/"signing-credential.cbor").write_bytes(credential)
    (args.out/"issuer-pin.txt").write_text(issuer_id(load_p256_public_key(pem)).hex()+"\n")
    ssm.put_parameter(Name=args.parameter,Type="SecureString",Value=json.dumps(settings,separators=(",",":")),Overwrite=False)
    print("Configured SSM parameter and wrote public trust materials. Store the admin token securely and configure Cloudflare separately.")
if __name__=="__main__":main()
