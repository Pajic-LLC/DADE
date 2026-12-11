"""Isolated commercial ownership state machine: SANDBOX ONLY.

No production Lambda entry point. A trusted server adapter must supply
verified order facts, an authenticated account subject, and a separate sandbox
Dynamo store and signing root. Never feed browser/payment redirect claims here.
"""
from __future__ import annotations
import hashlib
import re
import secrets
import time
from dade_identity import load_p256_public_key, owner_id, verify_controller_credential, verify_device_authorization, verify_device_proof
from dade_issuer import issuer_id, verify_signing_credential, verify_deed_with_issuer_trust
from dade_lease import require, sign_map

ASSET = "us.pajic.chomp.sandbox"
PRODUCTION_ISSUER = bytes.fromhex("659ce993679e40805862d60d961f6ed8")
TERMS = hashlib.sha256(b"Chomp sandbox only; no production rights").digest()
PURCHASE_RIGHTS = {1:0,2:1,3:True,4:False,5:False,6:False,7:["macos","windows"]}

def digest(*parts):
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()

def order_key(order_id):
    require(isinstance(order_id,str) and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",order_id) is not None,"invalid order")
    return "SP#"+order_id

def account_key(subject):
    require(isinstance(subject,str) and re.fullmatch(r"id:[A-HJ-NP-Z2-9]{8}",subject) is not None,"invalid account")
    return "SA#"+digest(subject,ASSET)

class SandboxPurchaseIssuer:
    def __init__(self,store,root,credential,signer,clock=time.time):
        self.store=store
        self.root_pem=root
        self.root=load_p256_public_key(root)
        self.issuer=issuer_id(self.root)
        require(self.issuer!=PRODUCTION_ISSUER,"production issuer forbidden")
        self.credential=verify_signing_credential(credential,self.root,self.issuer)
        self.credential_raw=credential
        self.signer=signer
        self.clock=clock

    def now(self):return int(self.clock())

    def register_paid(self,order_id,subject,session,intent,region,amount,*,blocked=False):
        """Trusted test-only outbox adapter; atomically bind order, account and payment.
        Returns the existing receipt for an identical retry, not another entitlement.
        """
        pk=order_key(order_id);ak=account_key(subject)
        require(isinstance(session,str) and re.fullmatch(r"cs_test_[A-Za-z0-9]+",session) is not None,"test session required")
        require(isinstance(intent,str) and re.fullmatch(r"pi_[A-Za-z0-9]+",intent) is not None,"invalid intent")
        require(type(amount) is int and ((region=="US" and 1299<=amount<=10000) or (region=="EU" and amount==1499)),"invalid test amount")
        facts={"subject":subject,"session":session,"intent":intent,"region":region,"amount":amount}
        existing=self.store.get(pk)
        if existing:
            require(all(existing.get(k)==v for k,v in facts.items()),"order facts changed")
            if blocked:self.block(order_id,subject)
            return pk
        row={"pk":pk,"version":1,"status":"blocked" if blocked else "paid","owner":None,"deed":None,"deed_id":None,"challenge":None,"challenge_until":0,**facts}
        self.store.commit([(row,None),({"pk":ak,"version":1,"order":pk},None),({"pk":"SI#"+digest(intent),"version":1,"order":pk},None),({"pk":"SS#"+digest(session),"version":1,"order":pk},None)])
        return pk

    def order_status(self,order_id,subject):
        account_key(subject)
        row=self.store.get(order_key(order_id))
        require(row is not None and row["subject"]==subject,"order mismatch")
        return {"status":row["status"],"deed_id":row.get("deed_id"),"owner":row.get("owner"),
                "issued_at":row.get("issued_at"),"last_claim_at":row.get("last_claim_at"),
                "last_claim_device":row.get("last_claim_device")}

    def _account_order(self,subject):
        idx=self.store.get(account_key(subject))
        require(idx is not None,"no test purchase")
        row=self.store.get(idx["order"])
        require(row is not None and row["subject"]==subject and row["status"]=="paid","purchase unavailable")
        return row

    def challenge(self,subject):
        row=self._account_order(subject)
        nonce=secrets.token_bytes(32)
        self.store.commit([({**row,"version":row["version"]+1,"challenge":nonce,"challenge_until":self.now()+120},row["version"])])
        return nonce

    def claim(self,subject,nonce,anchor_pem,controller_raw,device_raw,proof):
        row=self._account_order(subject);now=self.now()
        require(isinstance(nonce,bytes) and len(nonce)==32 and row["challenge"]==nonce and now<row["challenge_until"],"invalid or expired challenge")
        require(all(isinstance(x,bytes) and 0<len(x)<=65536 for x in (anchor_pem,controller_raw,device_raw,proof)),"invalid credentials")
        anchor=load_p256_public_key(anchor_pem);owner=owner_id(anchor)
        controller,ck=verify_controller_credential(controller_raw,anchor,owner)
        require(1 in controller[6] and controller[7]<=now<=controller.get(8,now),"controller inactive")
        device,dk=verify_device_authorization(device_raw,ck,owner,controller[4])
        require(1 in device[7] and controller[7]<=device[8]<=now<=device.get(9,now),"device inactive")
        verify_device_proof(proof,dk,nonce,ASSET,1,owner,device[5])
        require(row["owner"] is None or row["owner"]==owner,"ownership anchor already bound; use owner-authorized recovery")
        deed=row["deed"];deed_id=row["deed_id"];credential=row.get("signing_credential")
        repair={}
        if deed is not None:
            # Only the exact historically issued sandbox policy is repairable.
            # Verify the old signature, identity and bound deed before changing it.
            previous=verify_deed_with_issuer_trust(deed,self.root_pem,credential,ASSET).deed
            require(previous.owner_id==owner and previous.deed_id==deed_id,"stored sandbox deed binding mismatch")
            if previous.rights=={**PURCHASE_RIGHTS,2:0}:
                require(not row.get("offline_rights_repaired_at"),"sandbox deed repair already recorded")
                repair={"offline_rights_repaired_at":now,"previous_deed_sha256":hashlib.sha256(deed).hexdigest()}
            else:
                require(previous.rights==PURCHASE_RIGHTS,"unexpected stored sandbox deed policy")
        if deed is None or repair:
            require(self.credential.valid_from<=now<=self.credential.valid_until,"issuer credential inactive")
            if deed is None:deed_id=secrets.token_bytes(16)
            deed=sign_map({1:1,2:deed_id,3:ASSET,4:self.issuer,5:owner,6:PURCHASE_RIGHTS,7:now,8:TERMS},self.credential.signing_public_key,self.signer)
            credential=self.credential_raw
        # CAS against paid state and challenge. No signature returned if commit fails.
        self.store.commit([({**row,**repair,"version":row["version"]+1,"owner":owner,"deed":deed,"deed_id":deed_id,"signing_credential":credential,"issued_at":row.get("issued_at") or now,"last_claim_at":now,"last_claim_device":device[5],"challenge":None,"challenge_until":0},row["version"])])
        return {"deed":deed,"deed_id":deed_id,"signing_credential":credential,"owner":owner}

    def block(self,order_id,subject):
        """Refund or dispute review blocks further claims, not offline use of an issued deed."""
        row=self.store.get(order_key(order_id))
        require(row is not None and row["subject"]==subject,"order mismatch")
        if row["status"]=="blocked":return
        self.store.commit([({**row,"version":row["version"]+1,"status":"blocked","challenge":None,"challenge_until":0},row["version"])])
