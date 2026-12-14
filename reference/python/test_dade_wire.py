"""DADE wire conformance checks with synthetic, non-production data."""
import unittest
import cbor2

from dade_wire import decode_deterministic, WireError
from dade_verify import verify_deed, VerificationError
from test_dade_app import deed, pem, SIGNING_KEY


class WireConformanceTests(unittest.TestCase):
    def test_valid_deed_and_valid_boundary_depth(self):
        self.assertEqual(verify_deed(deed(), pem(SIGNING_KEY)).asset_id, "com.pajic.vice")
        raw = bytes.fromhex("81" * 7 + "00")
        self.assertEqual(decode_deterministic(raw), [[[[[[[0]]]]]]])

    def test_invalid_wire_objects(self):
        cases = {
            "trailing item": "0000",
            "overlong integer": "1800",
            "indefinite array": "9f00ff",
            "duplicate key": "a201000101",
            "float": "f93c00",
            "unsupported tag": "c000",
            "oversized declaration": "9bffffffffffffffff",
            "truncated text": "6261",
            "excess nesting": "81" * 8 + "00",
            "noncanonical map": "a202000100",
        }
        for name, raw in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(WireError):
                    decode_deterministic(bytes.fromhex(raw))

    def test_signed_object_requires_complete_input(self):
        with self.assertRaises(VerificationError):
            verify_deed(deed() + b"\x00", pem(SIGNING_KEY))

    def test_size_limit(self):
        with self.assertRaises(WireError):
            decode_deterministic(b"\x00" * 65537)

    def test_cose_wrapper(self):
        raw = cbor2.dumps(cbor2.CBORTag(18, [b"", {}, b"", b""]), canonical=True)
        self.assertEqual(decode_deterministic(raw, signed_wrapper=True).tag, 18)
        with self.assertRaises(WireError):
            decode_deterministic(raw)


if __name__ == "__main__":
    unittest.main()
