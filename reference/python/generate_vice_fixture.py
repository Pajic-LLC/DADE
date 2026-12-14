from __future__ import annotations

import shutil
import sys
from dataclasses import replace
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from dade_app import can_use
from dade_identity import device_id, owner_id
from test_dade_app import (
    ASSET_ID,
    CHALLENGE,
    CONTROLLER,
    DEVICE,
    ISSUER_ROOT,
    OTHER_ROOT,
    OWNER_ANCHOR,
    SIGNING_KEY,
    artifacts,
    controller_credential,
    deed,
    device_authorization,
    issuer_id,
    issuer_snapshot,
    owner_snapshot,
    pem,
    sign_payload,
    signing_credential,
)


OTHER_ASSET_ID = "com.pajic.other"


def write_hex(path: Path, value: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value.hex() + "\n", encoding="utf-8")


def write_text(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value, encoding="utf-8")


def private_pem(key) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def write_home(
    root: Path,
    *,
    asset_directory: str = ASSET_ID,
    deed_bytes: bytes | None = None,
    trusted_root=ISSUER_ROOT,
    owner_trust: bytes | None = None,
    issuer_trust: bytes | None = None,
    remembered_owner_sequence: int | None = None,
    remembered_issuer_sequence: int | None = None,
    device_key=DEVICE,
    controller_expires_at: int | None = None,
    device_expires_at: int | None = None,
) -> None:
    issuer = issuer_id(ISSUER_ROOT.public_key())
    owner = owner_id(OWNER_ANCHOR.public_key())
    device = device_id(DEVICE.public_key())

    asset_root = root / "assets" / asset_directory
    asset_root.mkdir(parents=True, exist_ok=True)
    write_text(asset_root / "issuer-id.hex", issuer.hex() + "\n")
    if deed_bytes is not None:
        write_hex(asset_root / "deed.hex", deed_bytes)
    write_hex(asset_root / "signing-credential.hex", signing_credential())

    issuer_root = root / "trust" / "issuers" / issuer.hex()
    issuer_root.mkdir(parents=True, exist_ok=True)
    (issuer_root / "root.pem").write_bytes(pem(trusted_root))
    if issuer_trust is not None:
        write_hex(issuer_root / "snapshot.hex", issuer_trust)

    owner_root = root / "owners" / owner.hex()
    owner_root.mkdir(parents=True, exist_ok=True)
    (owner_root / "anchor.pem").write_bytes(pem(OWNER_ANCHOR))
    write_hex(owner_root / "controller.hex", controller_credential(expires_at=controller_expires_at))
    write_hex(owner_root / "device-authorization.hex", device_authorization(expires_at=device_expires_at))
    if owner_trust is not None:
        write_hex(owner_root / "snapshot.hex", owner_trust)

    device_root = root / "devices"
    device_root.mkdir(parents=True, exist_ok=True)
    (device_root / f"{device.hex()}.pem").write_bytes(private_pem(device_key))

    if remembered_owner_sequence is not None:
        write_text(
            root / "state" / "owners" / f"{owner.hex()}.seq",
            f"{remembered_owner_sequence}\n",
        )
    if remembered_issuer_sequence is not None:
        write_text(
            root / "state" / "issuers" / f"{issuer.hex()}.seq",
            f"{remembered_issuer_sequence}\n",
        )


def python_expectations() -> list[tuple[str, str, str, str]]:
    base = artifacts()
    valid_deed = deed(platforms=["windows"])
    tampered = bytearray(valid_deed)
    tampered[-1] ^= 1

    wrong_device_proof = sign_payload(
        {
            1: 1,
            2: CHALLENGE,
            3: ASSET_ID,
            4: 1,
            5: owner_id(OWNER_ANCHOR.public_key()),
            6: device_id(DEVICE.public_key()),
        },
        OTHER_ROOT,
    )

    cases = [
        ("owned", ASSET_ID, "windows", base),
        ("owned-abi", ASSET_ID, "windows", base),
        ("missing-deed", ASSET_ID, "windows", replace(base, deed=None)),
        ("wrong-asset", OTHER_ASSET_ID, "windows", base),
        ("bad-deed", ASSET_ID, "windows", replace(base, deed=bytes(tampered))),
        (
            "wrong-root",
            ASSET_ID,
            "windows",
            replace(base, issuer_root_public_key=pem(OTHER_ROOT)),
        ),
        (
            "revoked-controller",
            ASSET_ID,
            "windows",
            replace(base, owner_trust_snapshot=owner_snapshot(4, revoke_controller=True)),
        ),
        (
            "compromised-issuer",
            ASSET_ID,
            "windows",
            replace(base, issuer_trust_snapshot=issuer_snapshot(7, reject_from=1500)),
        ),
        (
            "owner-rollback",
            ASSET_ID,
            "windows",
            replace(
                base,
                owner_trust_snapshot=owner_snapshot(4),
                remembered_owner_trust_sequence=5,
            ),
        ),
        (
            "issuer-rollback",
            ASSET_ID,
            "windows",
            replace(
                base,
                issuer_trust_snapshot=issuer_snapshot(7),
                remembered_issuer_trust_sequence=8,
            ),
        ),
        ("missing-owner-snapshot", ASSET_ID, "windows", replace(base, remembered_owner_trust_sequence=5)),
        ("missing-issuer-snapshot", ASSET_ID, "windows", replace(base, remembered_issuer_trust_sequence=8)),
        ("expired-controller", ASSET_ID, "windows", replace(base, controller_credential=controller_credential(expires_at=2000))),
        ("expired-device", ASSET_ID, "windows", replace(base, device_authorization=device_authorization(expires_at=2000))),
        ("offline-denied", ASSET_ID, "windows", replace(base, deed=deed(offline_mode=0))),
        ("platform-denied", ASSET_ID, "macos", base),
        (
            "bad-device-key",
            ASSET_ID,
            "windows",
            replace(base, device_proof=wrong_device_proof),
        ),
    ]

    output = []
    for name, asset, platform, local_artifacts in cases:
        result = can_use(asset, local_artifacts, CHALLENGE, platform=platform)
        output.append((name, asset, platform, result.code.value))
    return output


def generate(output: Path) -> None:
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True)

    valid = deed(platforms=["windows"])
    tampered = bytearray(valid)
    tampered[-1] ^= 1

    write_home(output / "owned", deed_bytes=valid, owner_trust=owner_snapshot(4), issuer_trust=issuer_snapshot(7))
    write_home(output / "owned-abi", deed_bytes=valid, owner_trust=owner_snapshot(4), issuer_trust=issuer_snapshot(7))
    write_home(output / "offline-denied", deed_bytes=deed(offline_mode=0))
    write_home(output / "retail-strict", deed_bytes=valid)
    write_home(output / "missing-owner-snapshot", deed_bytes=valid, remembered_owner_sequence=5)
    write_home(output / "missing-issuer-snapshot", deed_bytes=valid, remembered_issuer_sequence=8)
    write_home(output / "expired-controller", deed_bytes=valid, controller_expires_at=2000)
    write_home(output / "expired-device", deed_bytes=valid, device_expires_at=2000)
    write_home(output / "missing-deed", deed_bytes=None)
    write_home(output / "wrong-asset", asset_directory=OTHER_ASSET_ID, deed_bytes=valid)
    write_home(output / "bad-deed", deed_bytes=bytes(tampered))
    write_home(output / "wrong-root", deed_bytes=valid, trusted_root=OTHER_ROOT)
    write_home(
        output / "revoked-controller",
        deed_bytes=valid,
        owner_trust=owner_snapshot(4, revoke_controller=True),
    )
    write_home(
        output / "compromised-issuer",
        deed_bytes=valid,
        issuer_trust=issuer_snapshot(7, reject_from=1500),
    )
    write_home(
        output / "owner-rollback",
        deed_bytes=valid,
        owner_trust=owner_snapshot(4),
        remembered_owner_sequence=5,
    )
    write_home(
        output / "issuer-rollback",
        deed_bytes=valid,
        issuer_trust=issuer_snapshot(7),
        remembered_issuer_sequence=8,
    )
    write_home(output / "platform-denied", deed_bytes=valid)
    write_home(output / "bad-device-key", deed_bytes=valid, device_key=OTHER_ROOT)

    # Portable fixed-time lease fixture uses a deterministic historical clock.
    from dade_lease import LEASE_DOMAIN, verify_lease
    fixed_deed = sign_payload({1:1,2:b"t"*16,3:ASSET_ID,
        4:issuer_id(ISSUER_ROOT.public_key()),5:owner_id(OWNER_ANCHOR.public_key()),
        6:{1:1,2:1,3:True,4:False,5:False,6:False,7:["windows"],8:2500},
        7:1500,8:b"z"*32},SIGNING_KEY)
    payload = {1:LEASE_DOMAIN,2:issuer_id(ISSUER_ROOT.public_key()),3:b"t"*16,
        4:owner_id(OWNER_ANCHOR.public_key()),5:device_id(DEVICE.public_key()),
        6:ASSET_ID,7:1700,8:2400,9:3,10:b"l"*16}
    lease = sign_payload(payload,SIGNING_KEY)
    verify_lease(lease,SIGNING_KEY.public_key(),issuer=payload[2],deed=payload[3],
        owner=payload[4],device=payload[5],asset=ASSET_ID,now=1800,
        minimum_sequence=2,last_seen_time=1700,deed_issued_at=1500,deed_until=2500,
        valid_from=1000,valid_until=3000)
    lease_root = output / "lease-fixture"
    write_home(lease_root,deed_bytes=fixed_deed)
    write_hex(lease_root / "lease.hex",lease)
    write_hex(lease_root / "wrong-device-lease.hex",sign_payload({**payload,5:b"x"*16},SIGNING_KEY))

    from dade_mutation_corpus import write_corpus
    write_corpus(output / "wire-mutations.tsv")
    from dade_lease import lease_payload_digest
    write_hex(lease_root / "lease-payload-digest.hex", lease_payload_digest(payload))
    write_hex(lease_root / "conflicting-lease.hex", sign_payload({**payload, 10: b"m"*16}, SIGNING_KEY))
    expectations = python_expectations()
    lines = ["scenario\tasset\tplatform\tcode"]
    lines.extend("\t".join(row) for row in expectations)
    write_text(output / "expectations.tsv", "\n".join(lines) + "\n")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: generate_vice_fixture.py <output-directory>")
    generate(Path(sys.argv[1]))
