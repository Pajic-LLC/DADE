# First-party Render deployment setup

The Render-specific Dockerfile.render-deeds can bind a port while unconfigured;
all endpoints (including /health) return HTTP 503 until the required settings,
managed signer and a real mounted persistent disk are present. This is not a
working issuer or activation endpoint yet. Do not publish Chomp against it.

Use a single paid instance and a persistent disk mounted at /data. Confirm UID
10001 has write access. Keep automatic deployments disabled until release review.
Set DEEDS_DATABASE=/data/deeds.sqlite3, DEEDS_ASSETS=us.pajic.chomp,
DEEDS_ID_CLIENT_ID=chomp-desktop-v1, DEEDS_ROOT_PEM=/etc/secrets/issuer-root.pem,
DEEDS_SIGNING_CREDENTIAL=/etc/secrets/signing-credential.cbor (binary credential
must be provisioned as a file, or use a reviewed base64 decoding path),
DEEDS_KMS_SIGNING_KEY, DEEDS_ADMIN_TOKEN and the approved terms SHA-256. Use an
operational-only KMS IAM identity, not the root signing role or account owner.
Prefer short-lived workload credentials or the authenticated remote signer
when available. Never send AWS secret keys in chat or store them in Git.

Run real challenge/activation and renewal tests after setup; liveness alone
does not prove that a signed entitlement can be issued. See the production
provisioning guide for root/operational key setup.
