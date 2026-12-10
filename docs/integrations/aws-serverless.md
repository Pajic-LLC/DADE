# AWS serverless first-party Deeds beta issuer

This is the optional Pajić hosting implementation; DADE itself remains independent.
Lambda + HTTP API + on-demand DynamoDB replace the Render/SQLite production host.
The reference SQLite implementation still exists for standalone implementations
and as an in-memory state-transition engine in Lambda. DynamoDB alone is authoritative.
No persistent state is written to Lambda local storage. Clients use the same HTTP
routes, invitation keys, ID authorization and signed leases.

## Deployment (operator action, not yet executed)

Use an authenticated AWS CLI session and SAM CLI. Suggested region us-east-1.
Review charges, IAM, resource retention, approved beta terms and the key policy.
The two stacks are separate to prevent an application redeploy from replacing the
permanent root key. Do not delete the root or overwrite live issuer config.

```sh
aws cloudformation deploy --region us-east-1 --stack-name pajic-deeds-keys \
  --template-file deploy/aws/deeds-keys.yml --capabilities CAPABILITY_IAM
aws cloudformation describe-stacks --region us-east-1 --stack-name pajic-deeds-keys \
  --query 'Stacks[0].Outputs' --output table
python -m pip install -r reference/python/requirements.txt boto3
python deploy/aws/configure-issuer.py --root-key ROOT_ARN --operational-key OPERATIONAL_ARN \
  --terms /path/to/approved-beta-terms.txt --out /path/to/new-private-output
python deploy/aws/stage-lambda.py
sam build --template-file deploy/aws/serverless.yml --use-container
sam deploy --region us-east-1 --stack-name pajic-deeds-beta --resolve-s3 \
  --capabilities CAPABILITY_IAM --parameter-overrides RootKeyArn=ROOT_ARN OperationalKeyArn=OPERATIONAL_ARN
aws cloudformation describe-stacks --region us-east-1 --stack-name pajic-deeds-beta \
  --query 'Stacks[0].Outputs' --output table
```

ROOT_ARN and OPERATIONAL_ARN are actual stack output values, not literal placeholders.
Configure-issuer creates a SecureString SSM parameter once; the root is not part of
Lambda's allowed signing resources. Its private material never leaves KMS. The output
directory must be new and outside Git. Set the Cloudflare Pages secrets
DEEDS_SERVICE_URL to Endpoint and DEEDS_ADMIN_TOKEN from the private token file.
Set the Chomp shipping config to the endpoint, public PEM hex, issuer pin and
id_client_id chomp-desktop-v1. Never put the token or AWS credentials in Chomp.
Apply the outstanding Cloudflare D1 migrations first. The root and signing credential
public materials should be backed up separately; rotate operational credentials
before expiration using a reviewed procedure (not the initial setup script).

The Lambda role has operational-key signing only, a scoped SSM parameter, and
table/index access. Public requests have edge throttling, optional Lambda concurrency reservation,
body bounds and application-level rate limiting. Per-grant version checks protect
redemption, renewal and revocation; contention or ambiguous writes fail closed.
Account uniqueness is transactional. Admin listing uses an eventually consistent
index, while all authorization reads are strongly consistent. State has conservative
size/device/challenge caps. PITR and deletion protection are enabled; rate counters
expire automatically. Audit writes commit with grant mutations. CloudWatch logs
have 14-day retention; credentials are never included in responses or logs.

Production gates: execute SAM validate/build/deploy with actual AWS credentials,
check AWS budget/alerts, verify live API/Cloudflare/ID configuration, exercise
concurrent and replayed redemption against real DynamoDB, test real hardware,
review dependency and security posture, and approve signed installers. CI tests
the same HTTP contract through the DynamoDB aggregate adapter using an in-memory
conditional store and exercises DynamoDB SDK operations against Moto; live AWS behavior is not claimed. No data migration from Render
is necessary because the Render service was never created.

## Simplified first-time setup

From an authenticated AWS CloudShell, clone the reviewed revision and run
`bash deploy/aws/setup-cloudshell.sh`. The script builds a Lambda package,
asks for one explicit billing confirmation, provisions independent KMS keys,
a private deployment bucket, the API and the DynamoDB table. A repeat does
not replace the root or redeploy a live application stack. It deliberately
leaves issuance disabled until approved beta terms and the private SSM issuer
configuration are provided. This also avoids silently accepting legal terms on
behalf of an operator. A real authenticated AWS execution is still required.

## Recovery from a failed initial deployment

The CloudShell script now defaults to the shared account concurrency pool (no
reserved concurrency), retaining API throttling and issuer rate limits. On an
account with a low Lambda concurrency quota, reserving three executions could
prevent the function from being created. If the original application stack is
in ROLLBACK_COMPLETE, the script uses the deterministic recovery stack
`pajic-deeds-beta-recovery` instead of attempting an unsupported update. It
preserves the signing-key stack, the failed application stack, and all retained
resources. No cleanup or third application stack is created automatically.
The operator should review any retained unused DynamoDB table after the recovery
deployment succeeds and confirm it contains no live data before cleanup. Use the
application stack name printed by the script for subsequent configuration.

## Activate the existing infrastructure

Run `bash deploy/aws/activate-cloudshell.sh` in the authenticated CloudShell after the setup succeeds. Review and explicitly approve the proposed private beta terms (or replace them with approved terms before running). The script configures the existing key and application stacks, checks the health endpoint, and writes a public Chomp config separately from the admin token. It does not issue invitations, deploy new resources, publish Chomp, or apply Cloudflare migrations. A healthy response is not a real-device activation test.
