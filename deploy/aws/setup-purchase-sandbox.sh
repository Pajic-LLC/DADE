#!/usr/bin/env bash
# Dedicated purchase sandbox only. No updates to live beta keys, Lambda or data.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export AWS_DEFAULT_REGION=us-east-1 AWS_REGION=us-east-1 AWS_PAGER=""
account="$(aws sts get-caller-identity --query Account --output text)"
[[ "$account" =~ ^[0-9]{12}$ ]]
keys=pajic-deeds-purchase-sandbox-keys
stack=pajic-deeds-purchase-sandbox
bucket="pajic-deeds-deploy-$account-$AWS_REGION"
out="$HOME/.pajic-deeds-purchase-sandbox"
echo "Creating/updating only dedicated purchase sandbox in account ending ${account: -4}. Two additional KMS keys and usage-billed AWS resources. No live charges."
read -r -p "Proceed? Type YES: " approved
[[ "$approved" == YES ]] || exit 0
python3 deploy/aws/stage-lambda.py
python3 -m pip install --disable-pip-version-check --no-compile --only-binary=:all: --platform manylinux_2_34_x86_64 --platform manylinux_2_28_x86_64 --platform manylinux2014_x86_64 --implementation cp --python-version 3.12 --abi cp312 --target deploy/aws/.build/issuer -r deploy/aws/.build/issuer/requirements.txt
aws cloudformation validate-template --template-body file://deploy/aws/deeds-keys.yml >/dev/null
aws cloudformation validate-template --template-body file://deploy/aws/purchase-sandbox.yml >/dev/null
# Reuse only the private deployment artifact bucket; never mutate production storage.
aws s3api head-bucket --bucket "$bucket" --expected-bucket-owner "$account"
stack_status(){
 local v
 if v="$(aws cloudformation describe-stacks --stack-name "$1" --query 'Stacks[0].StackStatus' --output text 2>&1)";then printf '%s\n' "$v"
 elif [[ "$v" == *"does not exist"* && "$v" == *"ValidationError"* ]];then echo ABSENT
 else echo "$v" >&2;return 1;fi
}
status="$(stack_status "$keys")"
case "$status" in
 ABSENT) aws cloudformation deploy --stack-name "$keys" --template-file deploy/aws/deeds-keys.yml --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset;;
 CREATE_COMPLETE|UPDATE_COMPLETE) ;;
 *) echo "Sandbox key stack requires review: $status";exit 1;;
esac
output(){ aws cloudformation describe-stacks --stack-name "$1" --query "Stacks[0].Outputs[?OutputKey=='$2'].OutputValue | [0]" --output text; }
root="$(output "$keys" RootKeyArn)";operational="$(output "$keys" OperationalKeyArn)"
[[ "$root" == arn:aws:kms:"$AWS_REGION":"$account":key/* && "$operational" == arn:aws:kms:"$AWS_REGION":"$account":key/* && "$root" != "$operational" ]]
# Check that neither key is one of the existing beta keys before provisioning.
live_root="$(output pajic-deeds-keys RootKeyArn)";live_op="$(output pajic-deeds-keys OperationalKeyArn)"
[[ "$root" != "$live_root" && "$root" != "$live_op" && "$operational" != "$live_root" && "$operational" != "$live_op" ]]
python=""
for candidate in python3.12 python3.11 python3.10 python3; do
 if command -v "$candidate" >/dev/null && "$candidate" -c 'import sys; raise SystemExit(sys.version_info < (3,10))'; then python="$candidate"; break; fi
done
[[ -n "$python" ]] || { echo "Python 3.10+ required"; exit 1; }
venv="$(mktemp -d)";packaged="$(mktemp)"
trap 'rm -rf "$venv"; rm -f "$packaged"' EXIT
"$python" -m venv "$venv"
"$venv/bin/python" -m pip install --disable-pip-version-check -q -r reference/python/requirements.txt 'boto3>=1.35,<2'
"$venv/bin/python" deploy/aws/configure-purchase-sandbox.py --root "$root" --operational "$operational" --out "$out"
status="$(stack_status "$stack")"
case "$status" in ABSENT|CREATE_COMPLETE|UPDATE_COMPLETE) ;; *) echo "Sandbox stack requires review: $status";exit 1;; esac
aws cloudformation package --template-file deploy/aws/purchase-sandbox.yml --s3-bucket "$bucket" --s3-prefix purchase-sandbox --output-template-file "$packaged"
aws cloudformation deploy --template-file "$packaged" --stack-name "$stack" --capabilities CAPABILITY_IAM --parameter-overrides RootKeyArn="$root" OperationalKeyArn="$operational" --no-fail-on-empty-changeset
endpoint="$(output "$stack" Endpoint)"
[[ "$endpoint" == https://* && "$endpoint" != https://07q3644csk.execute-api.us-east-1.amazonaws.com ]]
python3 - "$out/public.json" "$endpoint" <<'PY'
import json,sys,urllib.request
from pathlib import Path
p=Path(sys.argv[1]);config=json.loads(p.read_text());endpoint=sys.argv[2]
import time
for attempt in range(5):
    try:
        with urllib.request.urlopen(endpoint+"/health",timeout=15) as response: health=json.load(response)
        assert health.get("mode")=="test" and health.get("asset")==config["asset"] and health.get("issuer")==config["issuer"],"Sandbox trust mismatch"
        break
    except Exception:
        if attempt==4: raise SystemExit("Sandbox health check failed; existing beta service unchanged.")
        time.sleep(3)
config["endpoint"]=endpoint;p.write_text(json.dumps(config,indent=2)+"\n")
print("Sandbox health and trust pin verified.")
print(json.dumps(config))
PY
