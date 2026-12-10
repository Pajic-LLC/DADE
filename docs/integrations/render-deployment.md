# First-party Render deployment setup

The Render-specific Dockerfile.render-deeds can bind a port while unconfigured;
all endpoints (including /health) return HTTP 503 until the required settings,
managed signer and a real mounted persistent disk are present. This is not a
working issuer or activation endpoint yet. Do not publish Chomp against it.

Use a single paid instance and a persistent disk mounted at /data. Confirm UID
10001 has write access. Keep automatic deployments disabled until release review.
Set DEEDS_DATABASE=/data/deeds.sqlite3, DEEDS_ASSETS=us.pajic.chomp,
DEEDS_ID_CLIENT_ID=chomp-desktop-v1, DEEDS_ROOT_PEM=/etc/secrets/issuer-root.pem,
DEEDS_SIGNING_CREDENTIAL=/etc/secrets/signing-credential.cbor,
DEEDS_KMS_SIGNING_KEY, DEEDS_ADMIN_TOKEN and the approved terms SHA-256. Alternatively set DEEDS_ROOT_PEM_B64 and DEEDS_SIGNING_CREDENTIAL_B64 to standard base64 public materials instead of file paths. Use an
operational-only KMS IAM identity, not the root signing role or account owner.
Prefer short-lived workload credentials or the authenticated remote signer
when available. Never send AWS secret keys in chat or store them in Git.

Run real challenge/activation and renewal tests after setup; liveness alone
does not prove that a signed entitlement can be issued. See the production
provisioning guide for root/operational key setup.

## AWS provisioning (operator action)

The template deploy/aws/deeds-keys.yml creates two retained non-exportable KMS keys and a narrow IAM policy. In an authenticated AWS session, review the template and deploy it once in us-east-1 (or an explicitly selected region):

```sh
aws cloudformation deploy --region us-east-1 --stack-name pajic-deeds-keys --template-file deploy/aws/deeds-keys.yml --capabilities CAPABILITY_IAM
aws cloudformation describe-stacks --region us-east-1 --stack-name pajic-deeds-keys --query 'Stacks[0].Outputs' --output table
```

This incurs KMS key charges. The template intentionally creates no IAM users or access keys and does not deploy a service. Review the outputs and attach the operational policy to a dedicated workload identity with no other permissions. Run the existing dade_kms.py credential provisioning as a distinct root-authorized operator, never as the workload identity. Backup the public outputs; the key resources are retained even if the stack is removed. No root private key is exportable. Do not disable, delete, or replace the root without a trust migration plan.
