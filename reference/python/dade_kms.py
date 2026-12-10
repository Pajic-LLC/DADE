"""Non-exportable AWS KMS ES256 signer and issuer credential provisioning.

Use distinct root and operational keys. Runtime must not have root signing
permission. This code never creates keys or requests private key material.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import secrets
import time
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
from dade_identity import key_id,public_key_to_cose
from dade_issuer import issuer_id,verify_signing_credential
from dade_lease import sign_map

KEY_ARN=re.compile(r"arn:aws(?:-us-gov|-cn)?:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+\Z")
class KmsSigner:
    def __init__(self,client,key):
        if not isinstance(key,str) or not KEY_ARN.fullmatch(key):
            raise ValueError("immutable KMS key ARN required; aliases are not accepted")
        self.client=client
        self.key=key
        data=client.get_public_key(KeyId=key)
        if data.get("KeyId")!=key or data.get("KeySpec")!="ECC_NIST_P256" or data.get("KeyUsage")!="SIGN_VERIFY" or "ECDSA_SHA_256" not in data.get("SigningAlgorithms",[]):
            raise ValueError("KMS key must be a P-256 signing key")
        self.public_key=serialization.load_der_public_key(data["PublicKey"])
        if not isinstance(self.public_key,ec.EllipticCurvePublicKey) or not isinstance(self.public_key.curve,ec.SECP256R1):
            raise ValueError("unexpected KMS public key")
    def sign(self,message):
        if not isinstance(message,bytes) or not 0<len(message)<=65536:
            raise ValueError("invalid signature input")
        digest=hashlib.sha256(message).digest()
        reply=self.client.sign(KeyId=self.key,Message=digest,MessageType="DIGEST",SigningAlgorithm="ECDSA_SHA_256")
        if reply.get("KeyId")!=self.key or reply.get("SigningAlgorithm")!="ECDSA_SHA_256":
            raise ValueError("unexpected KMS signature response")
        der=reply["Signature"]
        self.public_key.verify(der,digest,ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        r,s=utils.decode_dss_signature(der)
        return r.to_bytes(32,"big")+s.to_bytes(32,"big")

def provision(root,operational,valid_from,valid_until):
    if root.key==operational.key or root.public_key.public_numbers()==operational.public_key.public_numbers():
        raise ValueError("root and operational key must differ")
    if not valid_from<valid_until<=valid_from+366*86400: raise ValueError("invalid credential duration")
    payload={1:1,2:secrets.token_bytes(16),3:issuer_id(root.public_key),
             4:key_id(operational.public_key),5:public_key_to_cose(operational.public_key),6:valid_from,7:valid_until}
    credential=sign_map(payload,root.public_key,root.sign)
    verify_signing_credential(credential,root.public_key)
    pem=root.public_key.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
    return pem,credential

def main():
    parser=argparse.ArgumentParser(description="Issue a public DADE signing credential using existing KMS keys")
    parser.add_argument("--root-key",required=True)
    parser.add_argument("--signing-key",required=True)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--days",type=int,default=180)
    args=parser.parse_args()
    if not 1<=args.days<=366: parser.error("days must be 1–366")
    import boto3
    from botocore.config import Config
    client=boto3.client("kms",config=Config(connect_timeout=3,read_timeout=5,retries={"max_attempts":2,"mode":"standard"}))
    root=KmsSigner(client,args.root_key);signing=KmsSigner(client,args.signing_key)
    now=int(time.time())
    pem,credential=provision(root,signing,now,now+args.days*86400)
    args.out.mkdir(parents=True,exist_ok=False)
    (args.out/"issuer-root.pem").write_bytes(pem)
    (args.out/"signing-credential.cbor").write_bytes(credential)
    (args.out/"issuer-pin.txt").write_text(issuer_id(root.public_key).hex()+"\n",encoding="ascii")
    print("Public issuer materials created. Configure the runtime with only the operational signing key ARN.")

if __name__=="__main__": main()
