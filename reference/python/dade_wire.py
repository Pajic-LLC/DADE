from __future__ import annotations

from collections.abc import Mapping
import cbor2


class WireError(ValueError):
    pass


MAX_BYTES = 65536
MAX_DEPTH = 8


def decode_deterministic(raw: bytes, *, signed_wrapper: bool = False):
    """Bound decoding before handing untrusted bytes to the CBOR library."""
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES:
        raise WireError("invalid CBOR size")

    def scan(pos: int, depth: int) -> int:
        if depth > MAX_DEPTH or pos >= len(raw):
            raise WireError("invalid CBOR depth or length")
        initial = raw[pos]
        pos += 1
        major, ai = initial >> 5, initial & 31
        if ai < 24:
            count = ai
        elif ai in (24, 25, 26, 27):
            width = 1 << (ai - 24)
            if width > len(raw) - pos:
                raise WireError("truncated CBOR argument")
            count = int.from_bytes(raw[pos:pos + width], "big")
            pos += width
        else:
            raise WireError("indefinite or reserved CBOR encoding")
        if major in (0, 1):
            return pos
        if major in (2, 3):
            if count > len(raw) - pos:
                raise WireError("truncated CBOR string")
            return pos + count
        if major in (4, 5):
            children = count * (2 if major == 5 else 1)
            if children > len(raw) - pos:
                raise WireError("invalid CBOR container size")
            for _ in range(children):
                pos = scan(pos, depth + 1)
            return pos
        if major == 6 and signed_wrapper and depth == 1 and count == 18:
            return scan(pos, depth + 1)
        if major == 7 and ai in (20, 21, 22):
            return pos
        raise WireError("unsupported CBOR tag or simple value")

    if scan(0, 1) != len(raw):
        raise WireError("trailing CBOR data")
    try:
        value = cbor2.loads(raw)
        if cbor2.dumps(value, canonical=True) != raw:
            raise WireError("CBOR is not deterministic")
    except Exception as exc:
        raise WireError("invalid deterministic CBOR") from exc
    return value


def integer_labels(value: Mapping) -> bool:
    return all(type(key) is int for key in value)
