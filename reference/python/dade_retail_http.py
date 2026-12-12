"""Dedicated retail purchase API; never mounted by the beta or sandbox Lambda."""
import hashlib
import hmac
import time
from dade_http import read_json, fields, unhex, wire
from dade_purchase_retail import ASSET, account_key
from dade_verify import VerificationError
import json

class PurchaseService:
    def __init__(self,issuer,commerce_token,account_auth,clock=time.time,*,exchange_token=None):
        if not isinstance(commerce_token,str) or len(commerce_token)<43:raise ValueError("strong dedicated token required")
        self.issuer=issuer;self.token=commerce_token;self.auth=account_auth;self.clock=clock
        if exchange_token is not None and (not isinstance(exchange_token,str) or len(exchange_token)<43 or hmac.compare_digest(exchange_token,commerce_token)):raise ValueError('separate exchange credential required')
        self.exchange_token=exchange_token

    def respond(self,start,status,data):
        raw=json.dumps(wire(data),separators=(",",":")).encode()
        start(status,[("Content-Type","application/json"),("Cache-Control","no-store"),("X-Content-Type-Options","nosniff"),("Content-Length",str(len(raw)))])
        return [raw]

    def __call__(self,env,start):
        path=env.get("PATH_INFO");method=env.get("REQUEST_METHOD")
        def respond(status,data):return self.respond(start,status,data)
        if path=="/health" and method=="GET":return respond("200 OK",{"status":"available","mode":"live","asset":ASSET,"issuer":self.issuer.issuer})
        if path not in ("/v1/retail/commerce/reconcile","/v1/retail/commerce/status","/v1/retail/commerce/devices","/v1/retail/commerce/revoke-device","/v1/retail/account/challenge","/v1/retail/account/activate","/v1/retail/account/devices","/v1/retail/account/revoke-device","/v1/retail/account/exchange-prepare","/v1/retail/account/exchange-challenge","/v1/retail/account/exchange-finish","/v1/retail/account/exchange-cancel","/v1/retail/exchange/details","/v1/retail/exchange/approve"):return respond("404 Not Found",{"error":"Unknown endpoint"})
        if method!="POST":return respond("405 Method Not Allowed",{"error":"Method not allowed"})
        try:
            authorization=env.get("HTTP_AUTHORIZATION","")
            if not isinstance(authorization,str) or len(authorization)>16384:return respond("401 Unauthorized",{"error":"Unauthorized"})
            if "/exchange" in path:
                if not self.exchange_token or not callable(self.issuer.exchange_authorizer):return respond("503 Service Unavailable",{"error":"Exchange not enabled"})
            if path.startswith("/v1/retail/exchange/"):
                if not hmac.compare_digest(authorization,"Bearer "+self.exchange_token):return respond("401 Unauthorized",{"error":"Unauthorized"})
                body=read_json(env)
                if path.endswith("/details"):
                    fields(body,("subject","exchange_id"))
                    return respond("200 OK",self.issuer.exchange_details(body["subject"],body["exchange_id"]))
                fields(body,("subject","exchange_id","order_id","owner","device"))
                return respond("200 OK",self.issuer.approve_exchange(body["subject"],body["exchange_id"],body["order_id"],unhex(body["owner"]),unhex(body["device"])))
            if path.startswith("/v1/retail/commerce/"):
                if not hmac.compare_digest(authorization,"Bearer "+self.token):return respond("401 Unauthorized",{"error":"Unauthorized"})
                if path.endswith("/devices") or path.endswith("/revoke-device"):
                    body=read_json(env)
                    removing=path.endswith("/revoke-device")
                    fields(body,("mode","asset","order_id","subject")+(("device",) if removing else ()))
                    if body["mode"]!="live" or body["asset"]!=ASSET:raise ValueError("retail only")
                    status=self.issuer.order_status(body["order_id"],body["subject"])
                    if status["status"]!="paid" or status["access_mode"]!="account":raise ValueError("account license required")
                    if removing:self.issuer.revoke_device(body["subject"],body["device"])
                    return respond("200 OK",{"mode":"live","asset":ASSET,"order_id":body["order_id"],"devices":self.issuer.devices(body["subject"])})
                if path.endswith("/status"):
                    body=read_json(env)
                    fields(body,("mode","asset","order_id","subject"))
                    if body["mode"]!="live" or body["asset"]!=ASSET:raise ValueError("retail only")
                    return respond("200 OK",{"mode":"live","asset":ASSET,"order_id":body["order_id"],**self.issuer.order_status(body["order_id"],body["subject"])})
                body=read_json(env)
                fields(body,("mode","asset","order_id","subject","session","intent","region","amount","action"))
                if body["mode"]!="live" or body["asset"]!=ASSET or body["action"] not in ("issue","block"):raise ValueError("retail only")
                receipt=self.issuer.register_paid(body["order_id"],body["subject"],body["session"],body["intent"],body["region"],body["amount"],blocked=body["action"]=="block")
                return respond("200 OK",{"mode":"live","asset":ASSET,"receipt":receipt,"action":body["action"]})
            if not self.issuer.store.rate("retail-purchase-global",120,int(self.clock())//60):return respond("429 Too Many Requests",{"error":"Try again later"})
            subject=self.auth(authorization)
            if not subject:return respond("401 Unauthorized",{"error":"Sign in required"})
            account_key(subject)
            if not self.issuer.store.rate("retail-purchase-"+hashlib.sha256(subject.encode()).hexdigest(),10,int(self.clock())//60):return respond("429 Too Many Requests",{"error":"Try again later"})
            body=read_json(env)
            if path.endswith("/exchange-challenge"):
                fields(body,("asset","exchange_id"))
                if body["asset"]!=ASSET:raise ValueError("wrong asset")
                return respond("200 OK",{"asset":ASSET,"challenge":self.issuer.exchange_challenge(subject,body["exchange_id"])})
            if path.endswith("/exchange-cancel"):
                fields(body,("asset","exchange_id"))
                if body["asset"]!=ASSET:raise ValueError("wrong asset")
                self.issuer.cancel_exchange(subject,body["exchange_id"])
                return respond("200 OK",{"asset":ASSET,"cancelled":True})
            if path.endswith("/exchange-prepare") or path.endswith("/exchange-finish"):
                final=path.endswith("/exchange-finish")
                fields(body,("asset","challenge","anchor","controller","device","proof")+(("exchange_id",) if final else ()))
                if body["asset"]!=ASSET:raise ValueError("wrong asset")
                args=(unhex(body["challenge"],32),unhex(body["anchor"]),unhex(body["controller"]),unhex(body["device"]),unhex(body["proof"]))
                result=self.issuer.finish_exchange(subject,body["exchange_id"],*args) if final else self.issuer.prepare_exchange(subject,*args)
                return respond("200 OK",{"asset":ASSET,**result})
            if path.endswith("/challenge"):
                fields(body,("asset",))
                if body["asset"]!=ASSET:raise ValueError("retail only")
                return respond("200 OK",{"asset":ASSET,"challenge":self.issuer.challenge(subject)})
            if path.endswith("/devices"):
                fields(body,("asset",))
                if body["asset"]!=ASSET:raise ValueError("retail only")
                return respond("200 OK",{"asset":ASSET,"devices":self.issuer.devices(subject)})
            if path.endswith("/revoke-device"):
                fields(body,("asset","device"))
                if body["asset"]!=ASSET:raise ValueError("retail only")
                self.issuer.revoke_device(subject,body["device"])
                return respond("200 OK",{"asset":ASSET,"revoked":True})
            fields(body,("asset","challenge","anchor","controller","device","proof"))
            if body["asset"]!=ASSET:raise ValueError("retail only")
            result=self.issuer.activate(subject,unhex(body["challenge"],32),unhex(body["anchor"]),unhex(body["controller"]),unhex(body["device"]),unhex(body["proof"]))
            return respond("200 OK",{"asset":ASSET,**result})
        except (ValueError,TypeError,KeyError,VerificationError,UnicodeError):
            return respond("400 Bad Request",{"error":"Request rejected"})
        except Exception:
            return respond("503 Service Unavailable",{"error":"Retail service unavailable"})
