"""Optional Pajić ID adapter; independent issuers need not use this module.
Validate the access token signature, issuer, audience and live revocation state.
No ID credentials or tokens are stored by DADE.
"""
import base64,json,logging,re,time,urllib.request,urllib.error
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.hazmat.primitives import hashes

ORIGIN="https://id.pajic.it"
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def b64(s):
    if not isinstance(s,str) or not re.fullmatch(r"[A-Za-z0-9_-]+",s): raise ValueError("invalid base64url")
    return base64.urlsafe_b64decode(s+"="*((-len(s))%4))

class IDAccountAuth:
    def __init__(self,client_id,*,get=None,clock=time.time):
        if not isinstance(client_id,str) or not client_id or len(client_id)>200: raise ValueError("invalid ID client")
        self.client_id=client_id
        self.clock=clock
        self.opener=urllib.request.build_opener(NoRedirect)
        self.get=get or self.fetch
    def fetch(self,path,token=None):
        headers={"Accept":"application/json","User-Agent":"Pajic-Deeds/1.0 (ID token validation)"}
        if token: headers["Authorization"]="Bearer "+token
        with self.opener.open(urllib.request.Request(ORIGIN+path,headers=headers),timeout=5) as r:
            raw=r.read(65537)
        if len(raw)>65536: raise ValueError("oversized ID response")
        return json.loads(raw)
    def __call__(self,authorization):
        def reject(reason):
            # Fixed categories only. Never log token, claims, subject, URL or raw errors.
            logging.getLogger(__name__).warning("ID_AUTH %s",reason)
            return None
        stage="header"
        try:
            if not isinstance(authorization,str) or not authorization.startswith("Bearer ") or len(authorization)>16384: return reject("missing-bearer")
            token=authorization[7:]
            h,p,s=token.split(".")
            header=json.loads(b64(h)); claims=json.loads(b64(p))
            if not isinstance(header,dict) or not isinstance(claims,dict): return reject("malformed-token")
            if header.get("alg")!="RS256" or not isinstance(header.get("kid"),str): return reject("invalid-algorithm")
            stage="jwks"
            keys=self.get("/api/id/.well-known/jwks.json").get("keys",[])
            matching=[k for k in keys if k.get("kid")==header["kid"] and k.get("kty")=="RSA" and k.get("alg")=="RS256"]
            if len(matching)!=1: return reject("signing-key-not-found")
            k=matching[0]
            key=rsa.RSAPublicNumbers(int.from_bytes(b64(k["e"]),"big"),int.from_bytes(b64(k["n"]),"big")).public_key()
            if key.key_size<2048: return reject("weak-signing-key")
            stage="signature"
            key.verify(b64(s),(h+"."+p).encode("ascii"),padding.PKCS1v15(),hashes.SHA256())
            stage="claims"
            now=int(self.clock())
            if claims.get("iss")!=ORIGIN:return reject("issuer-mismatch")
            if claims.get("aud")!=self.client_id:return reject("audience-mismatch")
            if claims.get("token_type")!="access":return reject("not-access-token")
            if type(claims.get("exp")) is not int or type(claims.get("iat")) is not int or not claims["iat"]<=now+30 or not now<claims["exp"]<=now+3660: return reject("token-time")
            if claims.get("subject_type")!="natural_person":return reject("personal-id-required")
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}",claims.get("sub","")): return reject("invalid-subject")
            stage="userinfo"
            live=self.get("/api/id/userinfo",token)
            if live.get("sub")!=claims["sub"] or live.get("subject_type")!="natural_person": return reject("live-subject-mismatch")
            logging.getLogger(__name__).warning("ID_AUTH verified")
            return "id:"+claims["sub"]
        except urllib.error.HTTPError as exc:
            # HTTP status is safe; never log response body or headers.
            return reject(stage+"-http-"+str(exc.code))
        except Exception:
            return reject(stage+"-failed")
