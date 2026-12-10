# Desktop permanent deed import (staging)

A .ddc is the raw signed COSE_Sign1 deed, not a secret or a ZIP. The native
desktop bridge provides verify-owned, prepare-owned and import-owned operations.
The first verifies a permanent deed already installed in a dedicated ownership
profile. The second creates or retrieves a non-exportable hardware device key
and returns its public SEC1 key and device ID for the owner's controller.
The third requires the binary deed, the application's pinned public issuer root,
and the issuer signing credential, owner anchor, controller credential and
device authorization (supplied as public bytes or already present locally).
Optional authenticated trust snapshots are also accepted.

Import requires an existing hardware key on this computer and the owner's
signed authorization for that key. A copied deed or another device's
authorization cannot unlock the app. The full retail verifier runs on a staged
candidate before committing the active deed. Keep permanent and beta profiles
separate. Permanent use must not require a service or periodic renewal.

This is a first-party desktop integration bridge, not a new normative file
format. Public-key export and manual companion files are an interim workflow;
the Deeds app, offline QR approval UX and native wallet handoff are not included.
Physical tests, crash-recovery tests, signed packaging and independent review
remain necessary. 
