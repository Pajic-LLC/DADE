#!/usr/bin/env bash
# One-time operator setup from AWS CloudShell. No access keys or secrets printed.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export AWS_DEFAULT_REGION=us-east-1 AWS_PAGER=""
region="$AWS_DEFAULT_REGION"
key_stack=pajic-deeds-keys
app_stack=pajic-deeds-beta
command -v aws >/dev/null || { echo "Open AWS CloudShell and run this script there."; exit 1; }
command -v python3 >/dev/null || { echo "Python 3 is required."; exit 1; }
account="$(aws sts get-caller-identity --query Account --output text)"
[[ "$account" =~ ^[0-9]{12}$ ]] || { echo "No authenticated AWS account."; exit 1; }
printf 'AWS account ending %s, region %s. This creates two billed KMS keys and a usage-billed API/database. No issuance is enabled yet.\n' "${account: -4}" "$region"
read -r -p "Proceed? Type YES: " approval
[[ "$approval" == YES ]] || { echo "Canceled; no resources created."; exit 0; }

# Build before creating billable resources. Lambda Python 3.12 / x86_64.
python3 deploy/aws/stage-lambda.py
python3 -m pip install --disable-pip-version-check --no-compile --only-binary=:all: \
  --platform manylinux_2_34_x86_64 --platform manylinux_2_28_x86_64 \
  --platform manylinux2014_x86_64 --implementation cp --python-version 3.12 --abi cp312 \
  --target deploy/aws/.build/issuer -r deploy/aws/.build/issuer/requirements.txt
aws cloudformation validate-template --template-body file://deploy/aws/deeds-keys.yml >/dev/null
aws cloudformation validate-template --template-body file://deploy/aws/serverless.yml >/dev/null

# Keep the root stack independent. Never replace an existing root via this script.
if ! aws cloudformation describe-stacks --stack-name "$key_stack" >/dev/null 2>&1; then
  aws cloudformation deploy --stack-name "$key_stack" \
    --template-file deploy/aws/deeds-keys.yml --capabilities CAPABILITY_IAM \
    --no-fail-on-empty-changeset
fi
output() {
  aws cloudformation describe-stacks --stack-name "$1" \
    --query "Stacks[0].Outputs[?OutputKey=='$2'].OutputValue | [0]" --output text
}
root="$(output "$key_stack" RootKeyArn)"
operational="$(output "$key_stack" OperationalKeyArn)"
[[ "$root" == arn:aws:kms:"$region":"$account":key/* && "$operational" == arn:aws:kms:"$region":"$account":key/* && "$root" != "$operational" ]] || { echo "Unexpected KMS outputs; stopping."; exit 1; }

# Private deployment-artifact bucket, not an application data store.
bucket="pajic-deeds-deploy-$account-$region"
if ! aws s3api head-bucket --bucket "$bucket" --expected-bucket-owner "$account" >/dev/null 2>&1; then
  aws s3api create-bucket --bucket "$bucket" --region "$region" >/dev/null
fi
aws s3api put-public-access-block --bucket "$bucket" --expected-bucket-owner "$account" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-encryption --bucket "$bucket" --expected-bucket-owner "$account" \
  --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
packaged="$(mktemp)"
trap 'rm -f "$packaged"' EXIT
aws cloudformation package --template-file deploy/aws/serverless.yml --s3-bucket "$bucket" \
  --s3-prefix "lambda" --output-template-file "$packaged"
# A first-time deployment creates only an unconfigured endpoint. A repeat
# against a live stack needs a separate reviewed release procedure.
if aws cloudformation describe-stacks --stack-name "$app_stack" >/dev/null 2>&1; then
  echo "Application stack already exists; leaving its deployment unchanged."
else
  aws cloudformation deploy --template-file "$packaged" --stack-name "$app_stack" \
    --capabilities CAPABILITY_IAM --parameter-overrides RootKeyArn="$root" OperationalKeyArn="$operational" \
    --no-fail-on-empty-changeset
fi
endpoint="$(output "$app_stack" Endpoint)"
[[ "$endpoint" == https://* ]] || { echo "No endpoint output; check the stack."; exit 1; }
echo
echo "Infrastructure created. Issuance is disabled until approved terms and private runtime configuration are installed."
echo "Endpoint: $endpoint"
echo "No AWS credentials or signing secrets need to be shared."
