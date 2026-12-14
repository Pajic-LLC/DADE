import unittest
from dade_runtime_release import sign_release, verify_release
from dade_verify import VerificationError
from test_dade_app import ISSUER_ROOT, OTHER_ROOT
from test_dade_pairing import signer


class RuntimeReleaseTests(unittest.TestCase):
    def setUp(self):
        self.key = OTHER_ROOT.public_key()
        self.artifact = b"synthetic provider bytes"
        self.manifest = self.sign()

    def sign(self, **overrides):
        args = dict(sequence=8, version="1.0.0", target="macos-arm64", channel="stable", abi=1)
        args.update(overrides)
        return sign_release(self.artifact, self.key, signer(OTHER_ROOT), **args)

    def verify(self, **overrides):
        args = dict(manifest=self.manifest, artifact=self.artifact, pinned_release_key=self.key,
                    target="macos-arm64", channel="stable", supported_abis={1})
        args.update(overrides)
        return verify_release(**args)

    def test_offline_manifest_and_artifact(self):
        release = self.verify()
        self.assertEqual(release.sequence, 8)
        self.assertEqual(release.version, "1.0.0")
        self.assertEqual(self.verify(minimum_sequence=8, minimum_digest=release.payload_digest), release)

    def test_wrong_artifact_key_platform_channel_and_abi(self):
        for changes in (dict(artifact=b"bad"), dict(pinned_release_key=ISSUER_ROOT.public_key()),
                        dict(target="windows-x64"), dict(channel="beta"), dict(supported_abis={2}),
                        dict(manifest=self.manifest+b"\x00")):
            with self.subTest(changes=changes), self.assertRaises(VerificationError):
                self.verify(**changes)

    def test_downgrade_and_equivocation(self):
        release = self.verify()
        for manifest in (self.sign(sequence=7), self.sign(version="1.0.1")):
            with self.assertRaises(VerificationError):
                self.verify(manifest=manifest, minimum_sequence=8, minimum_digest=release.payload_digest)
        upgraded = self.verify(manifest=self.sign(sequence=9, version="1.0.1"),
                               minimum_sequence=8, minimum_digest=release.payload_digest)
        self.assertEqual(upgraded.sequence, 9)

    def test_incomplete_state_and_invalid_metadata(self):
        for changes in (dict(minimum_sequence=8), dict(minimum_sequence=True),
                        dict(minimum_digest=b"x"*32)):
            with self.assertRaises(VerificationError):
                self.verify(**changes)
        for changes in (dict(sequence=0), dict(abi=True), dict(channel="beta"),
                        dict(target="unsupported"), dict(version="../bad")):
            with self.assertRaises(VerificationError):
                self.sign(**changes)
