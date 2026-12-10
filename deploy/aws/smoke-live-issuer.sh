#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
python=""
for candidate in python3.12 python3.11 python3.10 python3; do
  if command -v "$candidate" >/dev/null && "$candidate" -c 'import sys; raise SystemExit(sys.version_info < (3,10))'; then python="$candidate"; break; fi
done
[[ -n "$python" ]] || { echo "Python 3.10+ required."; exit 1; }
venv="$(mktemp -d)"
trap 'rm -rf "$venv"' EXIT
"$python" -m venv "$venv"
"$venv/bin/python" -m pip install --disable-pip-version-check -q -r reference/python/requirements.txt
"$venv/bin/python" deploy/aws/smoke-live-issuer.py
