"""DynamoDB authoritative beta storage.

Each grant is an independently versioned aggregate. The existing reference
issuer executes its transition in a fresh, isolated in-memory SQLite database
solely as a protocol state machine. Nothing is persisted to local disk.
Only a successful conditional DynamoDB transaction commits a transition;
no signed lease is returned after a conflicting or ambiguous write.
"""
from __future__ import annotations
import hashlib
import json
import secrets
import time
from copy import deepcopy
from decimal import Decimal
from dade_beta_issuer import BetaIssuer
from dade_lease import require

MAX_CHALLENGES=64
MAX_DEVICE_HISTORY=100
MAX_AGGREGATE_BYTES=180_000
GRANT_TABLES=("grants","account_grants","devices","account_device_deeds","challenges")

def key_for_account(subject,asset):
    return "A#"+hashlib.sha256(json.dumps([subject,asset],separators=(",",":")).encode()).hexdigest()

def grant_key(grant):
    return "G#"+grant.hex()

def code_key(digest):
    return "C#"+digest.hex()

def normal(value):
    if isinstance(value,Decimal):
        if value!=int(value): raise ValueError("unexpected noninteger state")
        return int(value)
    if isinstance(value,dict): return {k:normal(v) for k,v in value.items()}
    if isinstance(value,list): return [normal(v) for v in value]
    # boto3 Binary wrapper
    if type(value).__name__=="Binary": return bytes(value)
    return value

class DynamoStore:
    def __init__(self,client,table):
        from boto3.dynamodb.types import TypeSerializer,TypeDeserializer
        self.client=client; self.table=table
        self.serializer=TypeSerializer();self.deserializer=TypeDeserializer()
    def encode(self,item):return {k:self.serializer.serialize(v) for k,v in item.items()}
    def decode(self,item):return normal({k:self.deserializer.deserialize(v) for k,v in item.items()})
    def get(self,pk):
        result=self.client.get_item(TableName=self.table,Key=self.encode({"pk":pk}),ConsistentRead=True)
        return self.decode(result["Item"]) if "Item" in result else None
    def commit(self,writes):
        # Each tuple is an entire replacement and an expected version (None
        # means nonexistent). Every grant, index and audit write is atomic.
        items=[]
        for item,version in writes:
            operation={"TableName":self.table,"Item":self.encode(item)}
            if version is None:
                operation["ConditionExpression"]="attribute_not_exists(pk)"
            else:
                operation.update(ConditionExpression="#v = :expected",ExpressionAttributeNames={"#v":"version"},ExpressionAttributeValues=self.encode({":expected":version}))
            items.append({"Put":operation})
        self.client.transact_write_items(TransactItems=items)
    def rate(self,key,limit,window):
        try:
            self.client.update_item(TableName=self.table,Key=self.encode({"pk":"R#"+key+"#"+str(window)}),
                UpdateExpression="SET expires_at=:expiry ADD hits :one",
                ConditionExpression="attribute_not_exists(hits) OR hits < :limit",
                ExpressionAttributeValues=self.encode({":expiry":(window+3)*60,":one":1,":limit":limit}))
            return True
        except self.client.exceptions.ConditionalCheckFailedException:
            return False
    def grants(self):
        # The secondary index is for administrative display only; no
        # authorization decision ever relies on eventually consistent data.
        rows=[];cursor=None
        while len(rows)<500:
            args={"TableName":self.table,"IndexName":"grant-list","KeyConditionExpression":"#kind=:kind",
                "ExpressionAttributeNames":{"#kind":"kind"},"ExpressionAttributeValues":self.encode({":kind":"grant"}),
                "ScanIndexForward":False,"Limit":min(100,500-len(rows))}
            if cursor:args["ExclusiveStartKey"]=cursor
            result=self.client.query(**args)
            rows.extend(self.decode(x) for x in result.get("Items",[]))
            cursor=result.get("LastEvaluatedKey")
            if not cursor:break
        return rows

class DynamoIssuer:
    def __init__(self,store,root,credential,signer,clock=time.time):
        self.store=store;self.root=root;self.credential=credential;self.signer=signer;self.clock=clock
        self.actor=None
    def now(self):return int(self.clock())
    def _machine(self,state=None):
        machine=BetaIssuer(":memory:",self.root,self.credential,self.signer,self.clock)
        if state is not None:
            try:
                for table in GRANT_TABLES:
                    allowed={r["name"] for r in machine.db.execute("PRAGMA table_info("+table+")")}
                    for row in state[table]:
                        columns=list(row)
                        if set(columns)!=allowed:raise ValueError("unexpected persisted state fields")
                        machine.db.execute("INSERT INTO "+table+"("+",".join(columns)+") VALUES("+",".join("?" for _ in columns)+")",tuple(row[c] for c in columns))
            except Exception:
                machine.close();raise
        return machine
    def _snapshot(self,machine):
        state={table:[dict(r) for r in machine.db.execute("SELECT * FROM "+table)] for table in GRANT_TABLES}
        # Bound per-item state before writing, including revoked device history.
        require(len(state["grants"])==1 and len(state["devices"])<=MAX_DEVICE_HISTORY and len(state["challenges"])<=MAX_CHALLENGES,"grant storage limit reached")
        estimate=len(json.dumps(state,default=lambda b:b.hex(),separators=(",",":")).encode())
        require(estimate<=MAX_AGGREGATE_BYTES,"grant storage limit reached")
        return state
    def _item(self,state,version):
        row=state["grants"][0]
        return {"pk":grant_key(row["id"]),"kind":"grant","ends":row["ends"],"version":version,"state":state}
    def _audit(self,action,grant):
        return {"pk":"E#"+secrets.token_hex(16),"version":1,"at":self.now(),"actor":self.actor or "issuer","action":action,"grant":grant}
    def _load(self,grant):
        item=self.store.get(grant_key(grant))
        require(item is not None,"grant unavailable")
        return item
    def _transition(self,grant,fn,action=None):
        previous=self._load(grant)
        machine=self._machine(previous["state"])
        try:
            result=fn(machine)
            item=self._item(self._snapshot(machine),previous["version"]+1)
            writes=[(item,previous["version"])]
            if action:writes.append((self._audit(action,grant),None))
            self.store.commit(writes)
            return result
        finally:machine.close()
    def issue_invite(self,asset,platforms,ends,max_devices,terms_sha256,redemption_seconds=7*86400,*,account_subject=None):
        machine=self._machine()
        try:
            grant,code=machine.issue_invite(asset,platforms,ends,max_devices,terms_sha256,redemption_seconds,account_subject=account_subject)
            state=self._snapshot(machine)
            writes=[(self._item(state,1),None),(self._audit("issue",grant),None)]
            if account_subject is None:
                writes.append(({"pk":code_key(state["grants"][0]["code_hash"]),"grant":grant,"version":1},None))
            else:
                pk=key_for_account(account_subject,asset)
                previous=self.store.get(pk)
                if previous is not None:
                    row=self.get_grant(previous["grant"],asset)
                    require(row is not None and (row["revoked"] or row["ends"]<=self.now()),"account already has active access")
                version=previous["version"] if previous else None
                writes.append(({"pk":pk,"grant":grant,"version":1 if version is None else version+1},version))
            self.store.commit(writes)
            return grant,code
        finally:machine.close()
    def challenge(self,grant):
        def transition(machine):
            machine.db.execute("DELETE FROM challenges WHERE expires<=?",(self.now(),))
            require(machine.db.execute("SELECT count(*) FROM challenges").fetchone()[0]<MAX_CHALLENGES,"challenge limit reached")
            return machine.challenge(grant)
        return self._transition(grant,transition)
    def activate(self,grant,*args,**kwargs):
        return self._transition(grant,lambda m:m.activate(grant,*args,**kwargs),"activate")
    def revoke_grant(self,grant):
        return self._transition(grant,lambda m:m.revoke_grant(grant),"revoke_grant")
    def revoke_device(self,grant,device):
        def transition(machine):
            require(machine.db.execute("SELECT 1 FROM devices WHERE grant_id=? AND device=?",(grant,device)).fetchone() is not None,"unknown device")
            return machine.revoke_device(grant,device)
        return self._transition(grant,transition,"revoke_device")
    def get_grant(self,grant,asset=None):
        item=self.store.get(grant_key(grant))
        if not item:return None
        row=item["state"]["grants"][0]
        return row if asset is None or row["asset"]==asset else None
    def lookup_code(self,digest,asset):
        index=self.store.get(code_key(digest))
        if not index:return None
        row=self.get_grant(index["grant"],asset)
        return row if row and secrets.compare_digest(row["code_hash"],digest) else None
    def lookup_account(self,subject,asset,now):
        index=self.store.get(key_for_account(subject,asset))
        if not index:return None
        item=self.store.get(grant_key(index["grant"]))
        if not item:return None
        state=item["state"];row=state["grants"][0]
        return row if row["asset"]==asset and not row["revoked"] and row["ends"]>now and state["account_grants"] and state["account_grants"][0]["subject"]==subject else None
    def admin_grants(self):
        result=[]
        for item in self.store.grants():
            state=item["state"];row=state["grants"][0]
            summary={k:row[k] for k in ("id","asset","platforms","ends","max_devices","owner","revoked","code_ends")}
            summary["account_subject"]=state["account_grants"][0]["subject"] if state["account_grants"] else None
            result.append(summary)
        return result
    def admin_devices(self,grant):
        item=self.store.get(grant_key(grant))
        return [{k:r[k] for k in ("device","sequence","revoked")} for r in item["state"]["devices"]] if item else []
    def http_rate(self,key,limit,window):return self.store.rate(key,limit,window)
    def http_audit(self,*args):pass # mutation audit is part of the same transaction
    def prepare_http(self):pass
    def close(self):pass
