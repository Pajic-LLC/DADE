# Production provisioning (not yet executed)

Use AWS KMS with two distinct non-exportable ECC_NIST_P256 / SIGN_VERIFY keys.
Root signing is reserved for a separate operator role; the issuer runtime has
only kms:GetPublicKey and kms:Sign on the immutable operational key ARN.
Use workload identity or a short-lived credential mechanism where supported.
No root permissions, private key exports or long-lived AWS credentials in Git.

From reference/python, install requirements-service.txt in a reviewed environment.
Run dade_kms.py --root-key <root ARN> --signing-key <operational ARN> --out <new directory>.
The three outputs are public, but their integrity and approved issuer pin must
be verified out of band. Keep a durable backup of the public artifacts.
Deploy Dockerfile.deeds with persistent storage mounted at /data; ensure the
non-root service UID can write that mount. Set the existing required environment
settings: DEEDS_DATABASE=/data/deeds.sqlite3, DEEDS_ROOT_PEM and
DEEDS_SIGNING_CREDENTIAL to mounted public files, DEEDS_KMS_SIGNING_KEY to the
operational key ARN, DEEDS_ADMIN_TOKEN to a separately generated strong secret,
DEEDS_TERMS_SHA256 to the approved beta terms digest.
The fallback remote signer remains supported but must not be configured with
a development key. Configure TLS, edge throttling, backups, private service
credentials and monitoring. The admin Pages proxy gets the matching bearer
secret and HTTPS service origin; Chomp gets only root public key and issuer pin.
Deployment requires real account access, approved terms, signer provisioning
and physical enrollment testing; no production resources were created by this PR.

Set DEEDS_ASSETS to the comma-separated allowlist of your own asset identifiers. For Pajić's initial deployment this is us.pajic.chomp; independent issuers choose their own identifiers. No Pajić-operated service is required by DADE.
