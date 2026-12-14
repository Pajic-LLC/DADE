"""Emit dependency resolution and artifact integrity evidence, never URLs or secrets."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import sys

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+!_-]*\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def collect(reports):
    packages = {}
    for report in reports:
        data = json.loads(report.read_text(encoding="utf-8"))
        for row in data["install"]:
            meta = row["metadata"]
            name, version = meta["name"], meta["version"]
            h = row["download_info"]["archive_info"]["hashes"]["sha256"]
            if not (NAME.fullmatch(name) and VERSION.fullmatch(version) and SHA256.fullmatch(h)):
                raise ValueError("invalid package evidence")
            if row.get("is_direct") or row.get("is_yanked"):
                raise ValueError("unexpected direct or yanked dependency")
            canonical = re.sub(r"[-_.]+", "-", name).lower()
            value = {"name": canonical, "version": version, "sha256": h}
            if canonical in packages and packages[canonical] != value:
                raise ValueError("dependency changed during resolution")
            packages[canonical] = value
    return [packages[k] for k in sorted(packages)]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reports", nargs="+", type=Path, required=True)
    parser.add_argument("--package", type=Path)
    parser.add_argument("--cargo-lock", type=Path)
    parser.add_argument("--lock-output", type=Path)
    args = parser.parse_args()
    result = {
        "commit": os.environ.get("GITHUB_SHA", "local"),
        "platform": platform.system(),
        "arch": platform.machine(),
        "python": platform.python_version(),
        "python_packages": collect(args.reports),
    }
    if args.cargo_lock:
        result["cargo_lock_sha256"] = digest(args.cargo_lock)
    if args.package:
        result["artifacts"] = [
            {"name": p.name, "size": p.stat().st_size, "sha256": digest(p)}
            for p in sorted(args.package.iterdir()) if p.is_file()
        ]
        if len(result["artifacts"]) != 1:
            raise ValueError("expected one packaged provider")
    if args.lock_output:
        lines = [f"{p['name']}=={p['version']} --hash=sha256:{p['sha256']}" for p in result["python_packages"]]
        if not lines:
            raise ValueError("empty lock candidate")
        content = "\n".join(lines) + "\n"
        args.lock_output.write_text(content, encoding="ascii", newline="\n")
        print("DADE-PYTHON-LOCK-BEGIN")
        print(content, end="")
        print("DADE-PYTHON-LOCK-END")
    print("DADE-BUILD-EVIDENCE-BEGIN")
    print(json.dumps(result, sort_keys=True, indent=2))
    print("DADE-BUILD-EVIDENCE-END")


if __name__ == "__main__":
    main()
