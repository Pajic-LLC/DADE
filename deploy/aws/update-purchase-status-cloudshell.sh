#!/usr/bin/env bash
# Update only the existing purchase sandbox Lambda code, never production.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export AWS_DEFAULT_REGION=us-east-1 AWS_REGION=us-east-1 AWS_PAGER=""
stack=pajic-deeds-purchase-sandbox
fn="$(aws cloudformation describe-stacks --stack-name "$stack" --query "Stacks[0].Outputs[?OutputKey=='FunctionName'].OutputValue | [0]" --output text)"
[[ "$fn" == "$stack-"* ]]
# Check the isolated runtime settings without displaying secrets.
aws lambda get-function-configuration --function-name "$fn" --query 'Environment.Variables' --output json | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["DEEDS_SANDBOX_MODE"]=="test" and v["DEEDS_SANDBOX_CONFIG_PARAMETER"]=="/pajic/deeds/purchase-sandbox/config"'
python3 deploy/aws/stage-lambda.py
python3 -m pip install --disable-pip-version-check --no-compile --only-binary=:all: --platform manylinux_2_34_x86_64 --platform manylinux_2_28_x86_64 --platform manylinux2014_x86_64 --implementation cp --python-version 3.12 --abi cp312 --target deploy/aws/.build/issuer -r deploy/aws/.build/issuer/requirements.txt
zipfile="$(mktemp -d)";trap 'rm -rf "$zipfile"' EXIT
(cd deploy/aws/.build/issuer && zip -qr "$zipfile/issuer.zip" .)
aws lambda update-function-code --function-name "$fn" --zip-file "fileb://$zipfile/issuer.zip" --query 'LastUpdateStatus' --output text
aws lambda wait function-updated --function-name "$fn"
python3 - <<'PY'
import json,subprocess,urllib.request,urllib.error
from pathlib import Path
cfg=json.loads((Path.home()/".pajic-deeds-purchase-sandbox/public.json").read_text())
with urllib.request.urlopen(cfg["endpoint"]+"/health",timeout=20) as r: health=json.load(r)
assert health["mode"]=="test" and health["issuer"]==cfg["issuer"]
try:
    urllib.request.urlopen(urllib.request.Request(cfg["endpoint"]+"/v1/sandbox/commerce/status",data=b"{}",headers={"Content-Type":"application/json"}),timeout=15)
    raise RuntimeError("Unexpected unauthorized status success")
except urllib.error.HTTPError as e:
    assert e.code==401,"Status endpoint did not verify"
print("PASS: isolated issuer health and authenticated status route. No production changes.")
PY
