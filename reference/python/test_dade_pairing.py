import unittest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from dade_pairing import make_request, approve, accept, encode_qr, decode_qr, PendingPairings
from dade_identity import owner_id, verify_device_authorization
from dade_verify import VerificationError
from test_dade_app import DEVICE, OWNER_ANCHOR, CONTROLLER, controller_credential

def signer(key):
    def sign(message):
        r,s=decode_dss_signature(key.sign(message,ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32,"big")+s.to_bytes(32,"big")
    return sign

class OfflinePairingTests(unittest.TestCase):
    def setUp(self):
        self.anchor=OWNER_ANCHOR.public_key()
        self.credential=controller_credential()
        self.raw=make_request(DEVICE.public_key(),signer(DEVICE),owner_id(self.anchor),1700,"New computer")

    def approve(self,auth=True):
        return approve(self.raw,self.anchor,self.credential,signer(CONTROLLER),1701,authenticated=auth)

    def test_round_trip(self):
        request=decode_qr(encode_qr(self.raw,"request"),"request")
        response=decode_qr(encode_qr(self.approve(),"response"),"response")
        authorization=accept(request,response,self.anchor,self.credential,1702)
        payload,_=verify_device_authorization(authorization,CONTROLLER.public_key(),
            owner_id(self.anchor),__import__("dade_identity").controller_id(CONTROLLER.public_key()))
        self.assertEqual(list(payload[7]),[1])

    def test_replay_wrong_request_expired_and_denied(self):
        with self.assertRaises(VerificationError):
            self.approve(False)
        response=self.approve()
        other=make_request(DEVICE.public_key(),signer(DEVICE),owner_id(self.anchor),1700,"New computer")
        for raw,now in ((other,1702),(self.raw,2000)):
            with self.assertRaises(VerificationError):
                accept(raw,response,self.anchor,self.credential,now)
        with self.assertRaises(VerificationError):
            accept(self.raw,response[:-1]+bytes([response[-1]^1]),self.anchor,self.credential,1702)

    def test_persistent_pending_request_is_consumed_once(self):
        inbox=PendingPairings(":memory:")
        try:
            identifier=inbox.remember(self.raw,1700)
            response=self.approve()
            authorization=inbox.complete(identifier,response,self.anchor,self.credential,1702)
            self.assertEqual(inbox.completed_authorization(identifier),authorization)
            with self.assertRaises(VerificationError):
                inbox.complete(identifier,response,self.anchor,self.credential,1702)
            with self.assertRaises(VerificationError):
                inbox.complete(b"x"*32,response,self.anchor,self.credential,1702)
        finally:
            inbox.db.close()
