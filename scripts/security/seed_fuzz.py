"""Seed the coverage-guided fuzzer with synthetic public fixture material only."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "reference/python"))
from test_dade_app import deed, signing_credential
from dade_mutation_corpus import cases

out = root / "native/vice-provider/fuzz/corpus/wire_and_signed_deed"
out.mkdir(parents=True, exist_ok=True)
for i, (_, raw) in enumerate(cases(128)):
    (out / f"mutation-{i:03}").write_bytes(raw)
(out / "valid-deed").write_bytes(deed())
(out / "valid-signing-credential").write_bytes(signing_credential())
