"""Repeatable synthetic wire mutation corpus shared with the Rust tests."""
from __future__ import annotations

import random
import cbor2

from dade_wire import decode_deterministic, WireError


def cases(count=16384):
    rng = random.Random(0xDADE2026)
    seeds = [
        bytes.fromhex(x) for x in ("00", "f4", "f5", "f6", "a20101024100",
        "8301616102", "d28440a04040", "a201000101", "9f00ff",
        "9bffffffffffffffff", "81"*8+"00", "5a00010000")
    ]
    for i in range(count):
        if i % 4 == 0:
            yield False, rng.randbytes(rng.randrange(1, 129))
        elif i % 4 == 1:
            raw = bytearray(seeds[rng.randrange(len(seeds))])
            raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)
            yield bool(i % 8 == 1), bytes(raw)
        elif i % 4 == 2:
            # Generate valid protocol-like values, not just malformed bytes.
            value = {1: rng.randrange(2**32), 2: rng.randbytes(rng.randrange(65)),
                     3: [rng.randrange(256), bool(i % 8), "DADE"]}
            yield False, cbor2.dumps(value, canonical=True)
        else:
            raw = seeds[rng.randrange(len(seeds))]
            yield bool(i % 8 == 3), raw + rng.randbytes(rng.randrange(1, 5))


def expected(raw, wrapper):
    try:
        decode_deterministic(raw, signed_wrapper=wrapper)
    except WireError:
        return False
    return True


def write_corpus(path, count=16384):
    with path.open("w", encoding="ascii", newline="\n") as out:
        for wrapper, raw in cases(count):
            out.write(f"{int(wrapper)}\t{int(expected(raw, wrapper))}\t{raw.hex()}\n")
