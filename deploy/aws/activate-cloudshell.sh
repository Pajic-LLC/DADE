#!/usr/bin/env bash
# Activate the already-created AWS issuer without displaying secrets.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export AWS_DEFAULT_REGION=us-east-1 AWS_REGION=us-east-1 AWS_PAGER=""
key_stack=pajic-deeds-keys
app_stack=pajic-deeds-beta
param=/pajic/deeds/beta/config
out="$HOME/.pajic-deeds-beta"
status() { aws cloudformation describe-stacks --stack-name "$1" --query 'Stacks[0].StackStatus' --output text; }
output() { aws cloudformation describe-stacks --stack-name "$1" --query "Stacks[0].Outputs[?OutputKey=='$2'].OutputValue | [0]" --output text; }
ready() { [[ "$1" == CREATE_COMPLETE || "$1" == UPDATE_COMPLETE ]]; }
ready "$(status "$key_stack")" || { echo "Signing-key stack is not ready."; exit 1; }
state="$(status "$app_stack")"
if [[ "$state" == ROLLBACK_COMPLETE ]]; then app_stack=pajic-deeds-beta-recovery; state="$(status "$app_stack")"; fi
ready "$state" || { echo "Application stack is not ready."; exit 1; }
root="$(output "$key_stack" RootKeyArn)"
operational="$(output "$key_stack" OperationalKeyArn)"
endpoint="$(output "$app_stack" Endpoint)"
[[ "$endpoint" =~ ^https://[a-z0-9]+\.execute-api\.us-east-1\.amazonaws\.com$ ]] || { echo "Unexpected endpoint"; exit 1; }
terms=deploy/aws/chomp-private-beta-terms.txt
# Check for an already configured parameter without printing it. A failed
# lookup must not be mistaken for an absent parameter.
if lookup="$(aws ssm get-parameter --name "$param" --query 'Parameter.Name' --output text 2>&1)"; then
  echo "Issuer configuration already exists; leaving it unchanged."
elif [[ "$lookup" == *"ParameterNotFound"* ]]; then
  printf '\nProposed private beta terms for your review:\n\n'
  cat "$terms"
  printf '\n'
  read -r -p "Approve these terms and configure the private beta issuer? Type APPROVE: " approval
  [[ "$approval" == APPROVE ]] || { echo "Canceled; issuer unchanged."; exit 0; }
  [[ ! -e "$out" ]] || { echo "Private setup output exists; stopping to prevent losing the admin token."; exit 1; }
  python=""
  for candidate in python3.12 python3.11 python3.10 python3; do
    if command -v "$candidate" >/dev/null && "$candidate" -c 'import sys; raise SystemExit(sys.version_info < (3,10))'; then python="$candidate"; break; fi
  done
  [[ -n "$python" ]] || { echo "Python 3.10+ required; no configuration written."; exit 1; }
  venv="$(mktemp -d)"
  trap 'rm -rf "$venv"' EXIT
  "$python" -m venv "$venv"
  "$venv/bin/python" -m pip install --disable-pip-version-check -q -r reference/python/requirements.txt 'boto3>=1.35,<2'
  "$venv/bin/python" deploy/aws/configure-issuer.py --root-key "$root" --operational-key "$operational" --terms "$terms" --out "$out" --parameter "$param"
else
  echo "Could not determine issuer configuration; stopping without changes."
  exit 1
fi
# Health calls are public, and do not expose authorization material.
for attempt in 1 2 3 4 5; do
  if response="$(curl -fsS --connect-timeout 5 --max-time 30 "$endpoint/health" 2>/dev/null)" && [[ "$response" == '{"status":"available"}' ]]; then
    echo "Issuer health: available."
    break
  fi
  if [[ "$attempt" == 5 ]]; then
    echo "Configuration exists, but live health did not pass. No secrets printed. Send this message for troubleshooting."
    exit 1
  fi
  sleep 3
done
# The AWS parameter includes a secret. Parse it only inside Python and print
# only the public root, pin and endpoint. Never print raw parameter JSON.
mkdir -p "$out"; chmod 700 "$out"
python3 - "$endpoint" "$param" "$out" <<'PY'
import base64, hashlib, json, pathlib, subprocess, sys
endpoint, parameter, destination = sys.argv[1:]
raw=subprocess.check_output(["aws","ssm","get-parameter","--name",parameter,"--with-decryption","--query","Parameter.Value","--output","text"],text=True)
config=json.loads(raw)
root=base64.b64decode(config["root"],validate=True)
# Use the public issuer pin captured during setup (or recover it from the
# signed credential with the checked operator helper on a separate run).
p=pathlib.Path(destination)
pinfile=p/"issuer-pin.txt"
if not pinfile.exists():
    print("Issuer is healthy. Public issuer pin file is not present; retain existing AWS configuration and contact support.")
    raise SystemExit(0)
pin=pinfile.read_text().strip()
if len(pin)!=32 or any(c not in "0123456789abcdef" for c in pin):raise SystemExit("Invalid public pin file")
public={"issuer":pin,"root":root.hex(),"endpoint":endpoint,"id_client_id":"chomp-desktop-v1"}
(p/"chomp-public-config.json").write_text(json.dumps(public,indent=2)+"\n")
print("Application stack configured. Public configuration:")
print(json.dumps(public,indent=2))
print("Private admin token remains in AWS and the protected local output directory. Do not share it.")
PY
