#!/usr/bin/env bash
# Update only the code of the already configured issuer. No key or secret rotation.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export AWS_DEFAULT_REGION=us-east-1 AWS_REGION=us-east-1 AWS_PAGER=""
profile="$HOME/.pajic-deeds-beta/chomp-public-config.json"
test -f "$profile"
endpoint="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["endpoint"])' "$profile")"
stack=""
for name in pajic-deeds-beta pajic-deeds-beta-recovery; do
  status="$(aws cloudformation describe-stacks --stack-name "$name" --query 'Stacks[0].StackStatus' --output text 2>/dev/null || true)"
  case "$status" in CREATE_COMPLETE|UPDATE_COMPLETE)
    url="$(aws cloudformation describe-stacks --stack-name "$name" --query "Stacks[0].Outputs[?OutputKey=='Endpoint'].OutputValue | [0]" --output text)"
    if [[ "$url" == "$endpoint" ]]; then [[ -z "$stack" ]] || exit 1; stack="$name"; fi;;
  esac
done
[[ -n "$stack" ]] || { echo "Could not locate existing live issuer stack"; exit 1; }
fn="$(aws cloudformation describe-stacks --stack-name "$stack" --query "Stacks[0].Outputs[?OutputKey=='FunctionName'].OutputValue | [0]" --output text)"
[[ "$fn" == "$stack"-* ]] || { echo "Unexpected issuer function"; exit 1; }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
# Read the deployed archive privately; patch only the ID adapter, preserving all
# dependency versions and the already validated production runtime.
aws lambda get-function --function-name "$fn" --query Code.Location --output text > "$tmp/download"
python3 - "$tmp" <<'PY'
import pathlib,sys,urllib.request,zipfile
d=pathlib.Path(sys.argv[1])
url=(d/"download").read_text().strip()
if not url.startswith("https://"):raise SystemExit("Invalid code download URL")
with urllib.request.urlopen(url,timeout=45) as r, (d/"old.zip").open("wb") as out:
    import shutil
    shutil.copyfileobj(r,out)
with zipfile.ZipFile(d/"old.zip") as src, zipfile.ZipFile(d/"new.zip","w",compression=zipfile.ZIP_DEFLATED) as dst:
    if src.namelist().count("dade_id_account.py")!=1:raise SystemExit("Unexpected issuer archive")
    for item in src.infolist():
        dst.writestr(item,pathlib.Path("reference/python/dade_id_account.py").read_bytes() if item.filename=="dade_id_account.py" else src.read(item))
PY
# Verify revision before updating. No environment changes.
revision="$(aws lambda get-function-configuration --function-name "$fn" --query RevisionId --output text)"
aws lambda update-function-code --function-name "$fn" --revision-id "$revision" --zip-file "fileb://$tmp/new.zip" --query '{LastUpdateStatus:LastUpdateStatus}' --output json
aws lambda wait function-updated --function-name "$fn"
curl --fail --silent --show-error "$endpoint/health"
echo
echo "ID diagnostics deployed. No credentials, grants, keys or other Lambda settings changed."
echo "Sign in with your PERSONAL ID in Chomp, then return here and press Enter."
read -r
aws logs tail "/aws/lambda/$fn" --since 10m --format short --filter-pattern '"ID_AUTH"' | sed -n 's/.*ID_AUTH /ID_AUTH /p'
echo "Only fixed diagnostic categories are shown."
