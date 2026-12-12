#!/usr/bin/env bash
# Run in the authorized production AWS CloudShell only, after legal approval.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export AWS_DEFAULT_REGION=us-east-1 AWS_REGION=us-east-1 AWS_PAGER=""
terms="${1:-}"
[[ "$terms" =~ ^[a-f0-9]{64}$ ]] || { echo "Provide SHA-256 of reviewed exact purchase terms"; exit 1; }
account="$(aws sts get-caller-identity --query Account --output text)"
[[ "$account" =~ ^[0-9]{12}$ ]]
bucket="pajic-deeds-deploy-$account-$AWS_REGION"
stack=pajic-deeds-purchase-retail
keys=pajic-deeds-retail-keys
out="$HOME/.pajic-deeds-purchase-retail"
output(){ aws cloudformation describe-stacks --stack-name "$1" --query "Stacks[0].Outputs[?OutputKey=='$2'].OutputValue | [0]" --output text; }
root="$(output pajic-deeds-keys RootKeyArn)"
beta_op="$(output pajic-deeds-keys OperationalKeyArn)"
[[ "$root" == arn:aws:kms:"$AWS_REGION":"$account":key/* && "$beta_op" == arn:aws:kms:"$AWS_REGION":"$account":key/* && "$root" != "$beta_op" ]]
aws s3api head-bucket --bucket "$bucket" --expected-bucket-owner "$account"
echo "Creates a dedicated usage-billed retail stack and operational KMS key. Existing beta/sandbox stacks remain untouched. No Stripe payments or sales flags enabled."
read -r -p "Proceed? Type PROVISION RETAIL: " approved
[[ "$approved" == 'PROVISION RETAIL' ]] || exit 0
aws cloudformation validate-template --template-body file://deploy/aws/retail-signing-key.yml >/dev/null
aws cloudformation validate-template --template-body file://deploy/aws/purchase-retail.yml >/dev/null
aws cloudformation deploy --stack-name "$keys" --template-file deploy/aws/retail-signing-key.yml --no-fail-on-empty-changeset
op="$(output "$keys" OperationalKeyArn)"
[[ "$op" == arn:aws:kms:"$AWS_REGION":"$account":key/* && "$op" != "$root" && "$op" != "$beta_op" ]]
venv="$(mktemp -d)";packaged="$(mktemp)"
trap 'rm -rf "$venv"; rm -f "$packaged"' EXIT
python3 -m venv "$venv"
"$venv/bin/python" -m pip install --disable-pip-version-check -q -r reference/python/requirements.txt 'boto3>=1.35,<2'
"$venv/bin/python" deploy/aws/configure-purchase-retail.py --root "$root" --operational "$op" --out "$out" --terms-sha256 "$terms"
python3 deploy/aws/stage-lambda.py
python3 -m pip install --disable-pip-version-check --no-compile --only-binary=:all: --platform manylinux_2_34_x86_64 --platform manylinux_2_28_x86_64 --platform manylinux2014_x86_64 --implementation cp --python-version 3.12 --abi cp312 --target deploy/aws/.build/issuer -r deploy/aws/.build/issuer/requirements.txt
aws cloudformation package --template-file deploy/aws/purchase-retail.yml --s3-bucket "$bucket" --s3-prefix purchase-retail --output-template-file "$packaged"
aws cloudformation deploy --template-file "$packaged" --stack-name "$stack" --capabilities CAPABILITY_IAM --parameter-overrides RootKeyArn="$root" OperationalKeyArn="$op" --no-fail-on-empty-changeset
endpoint="$(output "$stack" Endpoint)"
python3 - "$out/public.json" "$endpoint" <<'PY'
import json,sys,re,urllib.request
from pathlib import Path
p=Path(sys.argv[1]); c=json.loads(p.read_text()); endpoint=sys.argv[2]
assert re.fullmatch(r"https://[a-z0-9]+\.execute-api\.us-east-1\.amazonaws\.com",endpoint)
assert endpoint!="https://07q3644csk.execute-api.us-east-1.amazonaws.com"
with urllib.request.urlopen(endpoint+"/health",timeout=20) as r: h=json.load(r)
assert h.get("status")=="available" and h.get("mode")=="live" and h.get("asset")==c["asset"] and h.get("issuer")==c["issuer"]
c["endpoint"]=endpoint;p.write_text(json.dumps(c,indent=2)+"\n")
print(json.dumps(c)); print("Retail health and trust verified. No sales enabled.")
PY
