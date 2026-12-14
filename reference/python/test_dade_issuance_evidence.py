import unittest
from dade_issuance_evidence import issue_evidence, verify_historical_evidence
from dade_verify import VerificationError
from test_dade_app import ISSUER_ROOT, SIGNING_KEY, OTHER_ROOT, OWNER_ANCHOR, deed, pem, signing_credential, issuer_id
from test_dade_pairing import signer


class HistoricalEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.raw = deed()
        self.root = pem(ISSUER_ROOT)
        self.credential = signing_credential()
        self.issuer = issuer_id(ISSUER_ROOT.public_key())
        self.witness = OTHER_ROOT.public_key()
        self.receipt = self.issue()

    def issue(self, **overrides):
        args = dict(expected_issuer=self.issuer, witnessed_at=1600)
        args.update(overrides)
        return issue_evidence(self.raw, self.root, self.credential, self.witness, signer(OTHER_ROOT), **args)

    def verify(self, **overrides):
        args = dict(receipt=self.receipt, raw=self.raw, root_pem=self.root, credential_raw=self.credential,
                    witness_key=self.witness, expected_issuer=self.issuer, reject_from=1700)
        args.update(overrides)
        return verify_historical_evidence(**args)

    def test_valid_historical_evidence(self):
        self.assertEqual(self.verify(), 1600)

    def test_wrong_witness_deed_issuer_and_cutoff(self):
        for changes in (dict(witness_key=OWNER_ANCHOR.public_key()), dict(raw=deed(platforms=["macos"])),
                        dict(expected_issuer=b"x"*16), dict(reject_from=1600), dict(reject_from=0)):
            with self.subTest(changes=changes), self.assertRaises(VerificationError):
                self.verify(**changes)

    def test_post_compromise_witness_cannot_establish_history(self):
        receipt = self.issue(witnessed_at=1800)
        with self.assertRaises(VerificationError):
            self.verify(receipt=receipt)

    def test_same_signing_key_cannot_be_witness(self):
        with self.assertRaises(VerificationError):
            issue_evidence(self.raw, self.root, self.credential, SIGNING_KEY.public_key(),
                           signer(SIGNING_KEY), expected_issuer=self.issuer, witnessed_at=1600)
