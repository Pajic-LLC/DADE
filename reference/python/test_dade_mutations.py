import unittest
import cbor2
from dade_mutation_corpus import cases, expected
from dade_wire import decode_deterministic, WireError
from dade_verify import verify_deed, VerificationError
from test_dade_app import deed, pem, SIGNING_KEY


class MutationTests(unittest.TestCase):
    def test_bounded_corpus(self):
        accepted = rejected = 0
        for wrapper, raw in cases():
            if expected(raw, wrapper):
                value = decode_deterministic(raw, signed_wrapper=wrapper)
                self.assertEqual(cbor2.dumps(value, canonical=True), raw)
                accepted += 1
            else:
                rejected += 1
        self.assertGreater(accepted, 4000)
        self.assertGreater(rejected, 4000)

    def test_signed_payload_bit_mutations_fail_closed(self):
        raw = deed()
        outer = cbor2.loads(raw)
        protected, unprotected, payload, signature = outer.value
        for i in range(len(payload)):
            altered = bytearray(payload)
            altered[i] ^= 1
            candidate = cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, bytes(altered), signature]), canonical=True)
            with self.subTest(byte=i), self.assertRaises(VerificationError):
                verify_deed(candidate, pem(SIGNING_KEY))

    def test_all_proper_prefixes_of_signed_deed_fail(self):
        raw = deed()
        for end in range(len(raw)):
            with self.subTest(end=end), self.assertRaises(VerificationError):
                verify_deed(raw[:end], pem(SIGNING_KEY))
