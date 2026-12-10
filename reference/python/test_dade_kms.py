import unittest
from cryptography.hazmat.primitives import serialization,hashes
from cryptography.hazmat.primitives.asymmetric import ec,utils
from dade_kms import KmsSigner,provision
from dade_identity import load_p256_public_key
from dade_issuer import verify_signing_credential

class MockKms:
    def __init__(self):
        self.keys={f"arn:aws:kms:us-east-1:123456789012:key/{name}":ec.generate_private_key(ec.SECP256R1()) for name in ["root","signer"]}
    def get_public_key(self,KeyId):
        return {"KeyId":KeyId,"KeySpec":"ECC_NIST_P256","KeyUsage":"SIGN_VERIFY","SigningAlgorithms":["ECDSA_SHA_256"],"PublicKey":self.keys[KeyId].public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)}
    def sign(self,KeyId,Message,MessageType,SigningAlgorithm):
        assert MessageType=="DIGEST" and len(Message)==32 and SigningAlgorithm=="ECDSA_SHA_256"
        return {"KeyId":KeyId,"SigningAlgorithm":SigningAlgorithm,"Signature":self.keys[KeyId].sign(Message,ec.ECDSA(utils.Prehashed(hashes.SHA256())))}

class KmsTests(unittest.TestCase):
    def test_distinct_root_and_operational_key(self):
        client=MockKms();a,b=client.keys
        root=KmsSigner(client,a);signer=KmsSigner(client,b)
        pem,credential=provision(root,signer,1000,2000)
        result=verify_signing_credential(credential,load_p256_public_key(pem))
        self.assertEqual(result.signing_public_key.public_numbers(),signer.public_key.public_numbers())
        self.assertEqual(len(signer.sign(b"example")),64)
        with self.assertRaises(ValueError): provision(root,root,1000,2000)
        with self.assertRaises(ValueError): KmsSigner(client,"alias/unsafe")
