"""SDK-level contract using Moto. Does not substitute for live DynamoDB QA."""
import unittest
try:
    import boto3
    from moto import mock_aws
except ImportError:
    boto3=None
    mock_aws=None
from dade_dynamo_issuer import DynamoStore,DynamoIssuer,grant_key
from test_dade_app import ISSUER_ROOT,pem,signing_credential
from test_dade_beta_issuer import sign

@unittest.skipUnless(mock_aws,"optional SDK emulator dependencies")
class DynamoSDKTests(unittest.TestCase):
    def setUp(self):
        self.mock=mock_aws();self.mock.start();self.addCleanup(self.mock.stop)
        self.client=boto3.client("dynamodb",region_name="us-east-1")
        self.client.create_table(TableName="deeds",BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName":"pk","AttributeType":"S"},{"AttributeName":"kind","AttributeType":"S"},{"AttributeName":"ends","AttributeType":"N"}],
            KeySchema=[{"AttributeName":"pk","KeyType":"HASH"}],
            GlobalSecondaryIndexes=[{"IndexName":"grant-list","KeySchema":[{"AttributeName":"kind","KeyType":"HASH"},{"AttributeName":"ends","KeyType":"RANGE"}],"Projection":{"ProjectionType":"ALL"}}])
        self.store=DynamoStore(self.client,"deeds")
        self.issuer=DynamoIssuer(self.store,pem(ISSUER_ROOT),signing_credential(),sign,lambda:1700)
    def test_serialization_index_and_stale_write(self):
        grant,code=self.issuer.issue_invite("org.example.editor",["windows"],2500,2,b"t"*32)
        item=self.store.get(grant_key(grant))
        self.assertEqual(item["state"]["grants"][0]["id"],grant)
        nonce=self.issuer.challenge(grant)
        current=self.store.get(grant_key(grant))
        self.assertEqual(current["state"]["challenges"][0]["nonce"],nonce)
        with self.assertRaises(self.client.exceptions.TransactionCanceledException):
            self.store.commit([(item,item["version"])])
        self.assertEqual(self.store.get(grant_key(grant)),current)
        self.assertEqual(self.issuer.admin_grants()[0]["id"],grant)
        self.assertTrue(self.store.rate("key",2,1));self.assertTrue(self.store.rate("key",2,1));self.assertFalse(self.store.rate("key",2,1))
        self.assertTrue(self.store.rate("key",2,2))
    def test_index_uniqueness_and_atomic_transaction(self):
        self.store.commit([({"pk":"X","version":1},None)])
        with self.assertRaises(self.client.exceptions.TransactionCanceledException):
            self.store.commit([({"pk":"Y","version":1},None),({"pk":"X","version":1},None)])
        self.assertIsNone(self.store.get("Y"))
