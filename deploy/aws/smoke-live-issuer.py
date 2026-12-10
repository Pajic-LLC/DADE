#!/usr/bin/env python3
"""Disposable live beta invitation smoke test. No keys or tokens printed."""
import json, sys, time, secrets, urllib.request, urllib.error
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"reference"/"python"))
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from dade_identity import load_p256_public_key, owner_id, controller_id, device_id, public_key_to_cose, verify_signed_map
from dade_issuer import issuer_id, verify_signing_credential
from dade_lease import sign_map, verify_lease

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def main():
    directory=Path.home()/".pajic-deeds-beta"
    cfg=json.loads((directory/"chomp-public-config.json").read_text())
    endpoint=cfg["endpoint"]
    if endpoint!="https://07q3644csk.execute-api.us-east-1.amazonaws.com":raise ValueError("Unexpected issuer endpoint")
    root=load_p256_public_key(bytes.fromhex(cfg["root"]))
    issuer=issuer_id(root)
    if issuer.hex()!=cfg["issuer"]:raise ValueError("Root pin mismatch")
    token=(directory/"cloudflare-admin-token.txt").read_text().strip()
    opener=urllib.request.build_opener(NoRedirect)
    asset="us.pajic.chomp"
    def call(path,body=None,admin=False,status=200):
        headers={"Content-Type":"application/json"}
        if admin:headers.update({"Authorization":"Bearer "+token,"X-Deeds-Actor":"operator-smoke"})
        req=urllib.request.Request(endpoint+path,data=None if body is None else json.dumps(body).encode(),headers=headers)
        try:
            with opener.open(req,timeout=30) as response:
                actual=response.status;raw=response.read(1000000)
        except urllib.error.HTTPError as response:
            actual=response.code;raw=response.read(1000000)
        if actual!=status:raise RuntimeError(path+" returned HTTP "+str(actual)+" (expected "+str(status)+")")
        return json.loads(raw)
    def sign(payload,key):
        def sign_es256(data):
            r,s=utils.decode_dss_signature(key.sign(data,ec.ECDSA(hashes.SHA256())))
            return r.to_bytes(32,"big")+s.to_bytes(32,"big")
        return sign_map(payload,key.public_key(),sign_es256)
    if call("/health").get("status")!="available":raise RuntimeError("Issuer health unavailable")
    print("PASS: live issuer health and root pin")
    grant=None
    try:
        issued=call("/v1/admin/grants",{"asset":asset,"days":1,"max_devices":1,"platforms":["macos"]},True,201)
        grant=issued["id"];code=issued["key"]
        if len(code)!=43:raise RuntimeError("Unexpected invitation format")
        print("PASS: invitation created through live DynamoDB and admin authorization")
        anchor,controller,device=[ec.generate_private_key(ec.SECP256R1()) for _ in range(3)]
        owner=owner_id(anchor.public_key());cid=controller_id(controller.public_key());did=device_id(device.public_key())
        now=int(time.time())-5
        cr=sign({1:1,2:secrets.token_bytes(16),3:owner,4:cid,5:public_key_to_cose(controller.public_key()),6:[1],7:now},anchor)
        dr=sign({1:1,2:secrets.token_bytes(16),3:owner,4:cid,5:did,6:public_key_to_cose(device.public_key()),7:[1],8:now},controller)
        anchor_pem=anchor.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        def activation(challenge,include_code=False):
            proof=sign({1:1,2:bytes.fromhex(challenge),3:asset,4:1,5:owner,6:did},device)
            body={"asset":asset,"grant":grant,"challenge":challenge,"anchor":anchor_pem.hex(),"controller":cr.hex(),"device":dr.hex(),"proof":proof.hex(),"platform":"macos"}
            if include_code:body["code"]=code
            return body
        def verify(result,minimum):
            cred=verify_signing_credential(bytes.fromhex(result["signing_credential"]),root,issuer)
            deed=verify_signed_map(bytes.fromhex(result["deed"]),cred.signing_public_key)
            assert deed[3]==asset and deed[4]==issuer and deed[5]==owner
            lease_cred=verify_signing_credential(bytes.fromhex(result["lease_signing_credential"]),root,issuer)
            lease=verify_signed_map(bytes.fromhex(result["lease"]),lease_cred.signing_public_key)
            assert lease[2]==issuer and lease[3]==deed[2] and lease[4]==owner and lease[5]==did and lease[6]==asset
            assert lease[7]<=int(time.time())<lease[8] and lease[9]>=minimum
            return deed,lease
        ch=call("/v1/challenge",{"asset":asset,"code":code})
        body=activation(ch["challenge"],True)
        first=call("/v1/activate",body);d1,l1=verify(first,1)
        call("/v1/activate",body,status=400)
        print("PASS: first KMS-signed deed and lease, replay denied")
        ch=call("/v1/challenge",{"asset":asset,"grant":grant})
        second=call("/v1/activate",activation(ch["challenge"]));d2,l2=verify(second,l1[9]+1)
        assert d1[2]==d2[2]
        print("PASS: renewal preserves deed and advances lease sequence")
    finally:
        if grant:
            call("/v1/admin/revoke",{"grant":grant},True)
            call("/v1/challenge",{"asset":asset,"grant":grant},status=400)
            print("PASS: disposable invitation revoked; new challenge denied")
    print("LIVE ISSUER SMOKE TEST PASSED (software keys only; physical device testing still required).")

if __name__=="__main__":
    try:main()
    except Exception as e:
        print("Smoke test failed:",str(e) if isinstance(e,(RuntimeError,ValueError)) else type(e).__name__,file=sys.stderr)
        raise SystemExit(1)
