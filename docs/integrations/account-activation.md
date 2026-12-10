# Optional account-based activation

The account resolver is an optional issuer-side adapter. It is not part of
the normative DADE ownership protocol. Pajić can set DEEDS_ID_CLIENT_ID to a
registered Chomp public client ID to enable the ID adapter. The adapter pins
the ID origin, verifies RS256 signatures against its JWKS, exact client audience,
issuer, access-token purpose, lifetime, natural-person subject, and live
userinfo subject before authorizing. Tokens are not persisted.

A trusted operator can assign beta access to an account reference
(id:<UCID>) instead of generating a key. Account grants cannot be redeemed
through the public invitation path. Each newly signed-in computer receives its own temporary, hardware-bound deed, up to the shared account device limit. Existing devices can renew using their cryptographic proof without logging in again. An unknown device cannot use that renewal path. Account
sign-in alone does not silently transfer permanent digital ownership.

Future paid checkout needs a verified order-to-entitlement fulfillment service,
portable ownership identity/recovery and permanent issuance; do not convert
temporary beta grants into a claim of permanent purchase rights.

Register the desktop public client with PKCE S256, openid scope and exact
loopback redirect, and provision matching issuer configuration. Until that
configuration exists, account activation must remain unavailable.
