"""Render provisioning entry point; never issue credentials on ephemeral storage."""
import json
import os
from pathlib import Path

def unavailable(env,start):
    body=b'{"status":"not_configured","error":"Issuance service is not operational"}'
    start("503 Service Unavailable",[("Content-Type","application/json"),("Cache-Control","no-store"),("Content-Length",str(len(body)))])
    return [body]

def application():
    # An intentionally unconfigured service can bind its port but never
    # passes /health or accepts a grant. No development key or DB fallback.
    required=("DEEDS_DATABASE",
              "DEEDS_ADMIN_TOKEN","DEEDS_TERMS_SHA256","DEEDS_ASSETS")
    if any(not os.environ.get(name) for name in required):
        return unavailable
    if any(bool(os.environ.get(name))==bool(os.environ.get(name+"_B64")) for name in ("DEEDS_ROOT_PEM","DEEDS_SIGNING_CREDENTIAL")):
        return unavailable
    if not os.environ.get("DEEDS_KMS_SIGNING_KEY") and not (
        os.environ.get("DEEDS_SIGNER_URL") and os.environ.get("DEEDS_SIGNER_TOKEN")):
        return unavailable
    try:
        db=Path(os.environ["DEEDS_DATABASE"])
        mount=Path("/data")
        if not os.path.ismount(mount) or db.resolve().parent!=mount.resolve():
            return unavailable
        from dade_http import from_environment
        service=from_environment()
        issuer=service.factory()
        try: issuer.db.execute("SELECT 1")
        finally: issuer.db.close()
        return service
    except Exception:
        # Never reveal secrets, file names, signing or database errors over HTTP.
        return unavailable
