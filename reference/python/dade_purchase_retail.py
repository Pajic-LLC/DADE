"""Retail ownership state machine; deployed separately from sandbox and beta leases."""
from __future__ import annotations
import hashlib
import re
import secrets
import time
from dade_identity import load_p256_public_key, owner_id, verify_controller_credential, verify_device_authorization, verify_device_proof
from dade_issuer import issuer_id, verify_signing_credential, verify_deed_with_issuer_trust
from dade_lease import require, sign_map, LEASE_DOMAIN

ASSET = "us.pajic.chomp"
PRODUCTION_ISSUER = bytes.fromhex("659ce993679e40805862d60d961f6ed8")
ACCOUNT_LEASE_SECONDS = 86400
MAX_ACCOUNT_DEVICES = 2
PURCHASE_RIGHTS = {1:0,2:1,3:True,4:False,5:False,6:False,7:["macos","windows"]}

def digest(*parts):
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()

def order_key(order_id):
    require(isinstance(order_id,str) and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",order_id) is not None,"invalid order")
    return "RP#"+order_id

def account_key(subject):
    require(isinstance(subject,str) and re.fullmatch(r"id:[A-HJ-NP-Z2-9]{8}",subject) is not None,"invalid account")
    return "RA#"+digest(subject,ASSET)

class RetailPurchaseIssuer:
    def __init__(self,store,root,credential,signer,clock=time.time, *, expected_issuer, terms_sha256, exchange_authorizer=None):
        self.store=store
        self.root_pem=root
        self.root=load_p256_public_key(root)
        self.issuer=issuer_id(self.root)
        require(isinstance(expected_issuer,bytes) and len(expected_issuer)==16 and self.issuer==expected_issuer,"retail issuer mismatch")
        require(isinstance(terms_sha256,bytes) and len(terms_sha256)==32 and any(terms_sha256),"approved terms digest required")
        self.terms=terms_sha256
        self.exchange_authorizer=exchange_authorizer
        self.credential=verify_signing_credential(credential,self.root,self.issuer)
        self.credential_raw=credential
        self.signer=signer
        self.clock=clock

    def now(self):return int(self.clock())

    def register_paid(self,order_id,subject,session,intent,region,amount,*,blocked=False):
        """Trusted live outbox adapter; atomically bind order, account and payment.
        Returns the existing receipt for an identical retry, not another entitlement.
        """
        pk=order_key(order_id);ak=account_key(subject)
        require(isinstance(session,str) and re.fullmatch(r"cs_live_[A-Za-z0-9]+",session) is not None,"live session required")
        require(isinstance(intent,str) and re.fullmatch(r"pi_[A-Za-z0-9]+",intent) is not None,"invalid intent")
        require(type(amount) is int and ((region=="US" and 1299<=amount<=10000) or (region=="EU" and amount==1499)),"invalid retail amount")
        facts={"subject":subject,"session":session,"intent":intent,"region":region,"amount":amount}
        existing=self.store.get(pk)
        if existing:
            require(all(existing.get(k)==v for k,v in facts.items()),"order facts changed")
            if blocked:self.block(order_id,subject)
            return pk
        row={"pk":pk,"version":1,"status":"blocked" if blocked else "paid","owner":None,"deed":None,"deed_id":None,"challenge":None,"challenge_until":0,"access_mode":"account","devices":{},**facts}
        self.store.commit([(row,None),({"pk":ak,"version":1,"order":pk},None),({"pk":"RI#"+digest(intent),"version":1,"order":pk},None),({"pk":"RS#"+digest(session),"version":1,"order":pk},None)])
        return pk

    def order_status(self,order_id,subject):
        account_key(subject)
        row=self.store.get(order_key(order_id))
        require(row is not None and row["subject"]==subject,"order mismatch")
        return {"status":row["status"],"access_mode":row.get("access_mode","account"),"device_count":sum(not d.get("revoked") for d in row.get("devices",{}).values()),"deed_id":row.get("deed_id"),"owner":row.get("owner"),
                "issued_at":row.get("issued_at"),"last_claim_at":row.get("last_claim_at"),
                "last_claim_device":row.get("last_claim_device")}

    def _account_order(self,subject):
        idx=self.store.get(account_key(subject))
        require(idx is not None,"no retail purchase")
        row=self.store.get(idx["order"])
        require(row is not None and row["subject"]==subject and row["status"]=="paid" and row.get("access_mode","account")=="account" and not (row.get("exchange") or {}).get("approved_at"),"account access unavailable")
        return row

    def challenge(self,subject):
        row=self._account_order(subject)
        nonce=secrets.token_bytes(32)
        self.store.commit([({**row,"version":row["version"]+1,"challenge":nonce,"challenge_until":self.now()+120},row["version"])])
        return nonce

    def _proof(self,row,nonce,anchor_pem,controller_raw,device_raw,proof):
        now=self.now()
        require(isinstance(nonce,bytes) and len(nonce)==32 and row["challenge"]==nonce and now<row["challenge_until"],"invalid or expired challenge")
        require(all(isinstance(x,bytes) and 0<len(x)<=65536 for x in (anchor_pem,controller_raw,device_raw,proof)),"invalid credentials")
        anchor=load_p256_public_key(anchor_pem);owner=owner_id(anchor)
        controller,ck=verify_controller_credential(controller_raw,anchor,owner)
        require(1 in controller[6] and controller[7]<=now<=controller.get(8,now),"controller inactive")
        device,dk=verify_device_authorization(device_raw,ck,owner,controller[4])
        require(1 in device[7] and controller[7]<=device[8]<=now<=device.get(9,now),"device inactive")
        verify_device_proof(proof,dk,nonce,ASSET,1,owner,device[5])
        return owner,device[5]

    def activate(self,subject,nonce,anchor_pem,controller_raw,device_raw,proof):
        """Account access is renewable device-bound temporary use, never title."""
        row=self._account_order(subject);now=self.now()
        owner,device=self._proof(row,nonce,anchor_pem,controller_raw,device_raw,proof)
        require(self.credential.valid_from<=now<self.credential.valid_until,"issuer credential inactive")
        devices={k:v for k,v in row.get("devices",{}).items() if not(v.get("revoked") and v["expires"]<=now)}
        key=device.hex();old=devices.get(key)
        if old is None:require(len(devices)<MAX_ACCOUNT_DEVICES,"account device limit reached")
        else:require(not old.get("revoked") and old["owner"]==owner,"device revoked or owner mismatch")
        expiry=min(now+ACCOUNT_LEASE_SECONDS,self.credential.valid_until)
        require(expiry>now,"issuer credential inactive")
        sequence=(old["sequence"] if old else 0)+1
        # This is a temporary authorization artifact using existing DADE1
        # fixed-time rights, not a permanent deed. A distinct lease is mandatory.
        deed_id=old.get("deed_id") if old else None
        if deed_id is None:deed_id=secrets.token_bytes(16)
        rights={**PURCHASE_RIGHTS,1:1,8:expiry}
        deed=sign_map({1:1,2:deed_id,3:ASSET,4:self.issuer,5:owner,6:rights,7:now,8:self.terms},self.credential.signing_public_key,self.signer)
        lease=sign_map({1:LEASE_DOMAIN,2:self.issuer,3:deed_id,4:owner,5:device,6:ASSET,7:now,8:expiry,9:sequence,10:secrets.token_bytes(16)},self.credential.signing_public_key,self.signer)
        devices[key]={"owner":owner,"sequence":sequence,"expires":expiry,"revoked":False,"deed_id":deed_id}
        self.store.commit([({**row,"version":row["version"]+1,"devices":devices,"challenge":None,"challenge_until":0},row["version"])])
        return {"kind":"account-access","deed":deed,"deed_id":deed_id,"deed_credential":self.credential_raw,"lease":lease,"lease_credential":self.credential_raw,"expires":expiry}

    def devices(self,subject):
        row=self._account_order(subject)
        return [{"device":k,"expires":v["expires"],"revoked":v.get("revoked",False)} for k,v in row.get("devices",{}).items() if not(v.get("revoked") and v["expires"]<=self.now())]

    def revoke_device(self,subject,device):
        row=self._account_order(subject);devices=row.get("devices",{})
        require(isinstance(device,str) and device in devices,"unknown device")
        devices={**devices,device:{**devices[device],"revoked":True}}
        self.store.commit([({**row,"version":row["version"]+1,"devices":devices},row["version"])])

    def _paid_order(self,subject):
        idx=self.store.get(account_key(subject))
        require(idx is not None,"no retail purchase")
        row=self.store.get(idx["order"])
        require(row is not None and row["subject"]==subject and row["status"]=="paid","purchase unavailable")
        return row

    def prepare_exchange(self,subject,nonce,anchor_pem,controller_raw,device_raw,proof):
        row=self._account_order(subject);now=self.now()
        owner,device=self._proof(row,nonce,anchor_pem,controller_raw,device_raw,proof)
        require(row.get("deed") is None,"already exchanged")
        # Possession proof alone does not prove a key is hardware backed.
        # Runtime must supply a reviewed destination verifier before enabling.
        require(callable(self.exchange_authorizer) and self.exchange_authorizer(subject,owner,device,anchor_pem,controller_raw,device_raw),"destination authorization required")
        e={"id":secrets.token_hex(16),"owner":owner,"device":device,"expires":now+600,"approved_at":None}
        self.store.commit([({**row,"version":row["version"]+1,"exchange":e,"challenge":None,"challenge_until":0},row["version"])])
        return self.exchange_details(subject,e["id"])

    def exchange_details(self,subject,exchange_id):
        row=self._paid_order(subject);e=row.get("exchange") or {}
        require(e.get("id")==exchange_id,"exchange mismatch")
        require(e.get("approved_at") is not None or self.now()<e["expires"],"exchange expired")
        return {"exchange_id":e["id"],"order_id":row["pk"][3:],"owner":e["owner"],"device":e["device"],"approved":e["approved_at"] is not None,"ready_at":e.get("ready_at"),"expires":e["expires"],"access_mode":row.get("access_mode","account")}

    def approve_exchange(self,subject,exchange_id,order_id,owner,device):
        """Only the separately authenticated ID step-up service can call this."""
        row=self._paid_order(subject);e=row.get("exchange") or {};now=self.now()
        require(row["pk"]==order_key(order_id) and e.get("id")==exchange_id and e.get("owner")==owner and e.get("device")==device,"exchange binding mismatch")
        require(row.get("access_mode","account")=="account","already detached")
        if e.get("approved_at") is not None:return self.exchange_details(subject,exchange_id)
        require(now<e["expires"],"exchange expired")
        ready=max([now]+[d["expires"] for d in row.get("devices",{}).values()])
        e={**e,"approved_at":now,"ready_at":ready,"expires":ready+7*86400}
        self.store.commit([({**row,"version":row["version"]+1,"exchange":e,"challenge":None,"challenge_until":0},row["version"])])
        return self.exchange_details(subject,exchange_id)

    def cancel_exchange(self,subject,exchange_id):
        row=self._paid_order(subject);e=row.get("exchange") or {}
        require(e.get("id")==exchange_id and row.get("access_mode","account")=="account","exchange unavailable")
        self.store.commit([({**row,"version":row["version"]+1,"exchange":None,"challenge":None,"challenge_until":0},row["version"])])

    def exchange_challenge(self,subject,exchange_id):
        row=self._paid_order(subject);e=row.get("exchange") or {};now=self.now()
        require(e.get("id")==exchange_id and e.get("approved_at") is not None,"exchange not approved")
        require(row.get("access_mode")=="detached" or e["ready_at"]<=now<e["expires"],"exchange not ready")
        nonce=secrets.token_bytes(32)
        self.store.commit([({**row,"version":row["version"]+1,"challenge":nonce,"challenge_until":now+120},row["version"])])
        return nonce

    def finish_exchange(self,subject,exchange_id,nonce,anchor_pem,controller_raw,device_raw,proof):
        row=self._paid_order(subject);e=row.get("exchange") or {};now=self.now()
        require(e.get("id")==exchange_id and e.get("approved_at") is not None,"exchange not approved")
        owner,device=self._proof(row,nonce,anchor_pem,controller_raw,device_raw,proof)
        require(e["owner"]==owner and e["device"]==device,"destination changed")
        if row.get("access_mode")=="detached":
            # Lost response recovery: only same destination and fresh proof,
            # return identical signed title, never issue a second one.
            deed=row["deed"];deed_id=row["deed_id"];credential=row["signing_credential"]
            verified=verify_deed_with_issuer_trust(deed,self.root_pem,credential,ASSET).deed
            require(verified.owner_id==owner and verified.deed_id==deed_id and verified.rights==PURCHASE_RIGHTS,"stored deed mismatch")
            next_row=row
        else:
            require(e["ready_at"]<=now<e["expires"] and all(d["expires"]<=now for d in row.get("devices",{}).values()),"account authorizations still active")
            require(self.credential.valid_from<=now<self.credential.valid_until,"issuer credential inactive")
            require(row.get("deed") is None,"already exchanged")
            deed_id=secrets.token_bytes(16);credential=self.credential_raw
            deed=sign_map({1:1,2:deed_id,3:ASSET,4:self.issuer,5:owner,6:PURCHASE_RIGHTS,7:now,8:self.terms},self.credential.signing_public_key,self.signer)
            next_row={**row,"access_mode":"detached","owner":owner,"deed":deed,"deed_id":deed_id,"signing_credential":credential,"issued_at":now}
        self.store.commit([({**next_row,"version":row["version"]+1,"challenge":None,"challenge_until":0},row["version"])])
        return {"kind":"permanent-deed","deed":deed,"deed_id":deed_id,"signing_credential":credential,"owner":owner}

    def block(self,order_id,subject):
        """Refund or dispute review blocks further claims, not offline use of an issued deed."""
        row=self.store.get(order_key(order_id))
        require(row is not None and row["subject"]==subject,"order mismatch")
        if row["status"]=="blocked":return
        self.store.commit([({**row,"version":row["version"]+1,"status":"blocked","challenge":None,"challenge_until":0},row["version"])])
