# Independent implementation boundary

DADE is a digital ownership standard. Deeds is Pajić's consumer terminology,
not a mandated service or trust authority. Implementers can generate their
own issuer root, certify operational keys, issue interoperable deeds and
verify them entirely locally against their own authenticated trust policy.
They may use their own admin UI, identity, storage, signing provider, activation
protocol and distribution channels, or none where permanent offline use suffices.

The reference HTTP beta service and native desktop bridge are optional examples,
not normative requirements. The asset allowlist is operator-configured;
the desktop host supplies its authenticated asset and issuer pin. The Pajić
dashboard and Chomp activation UI belong in their separate repositories.

Do not infer trust merely from a deed's claimed issuer. Trust pins or an
explicit trust policy come from the relying application. Independent issuers
are not automatically trusted by Chomp. Cross-vendor conformance, normative
temporary lease specification, IP/license terms and external review remain
release gates; this document is not a certification or new license grant.

## Legal status

Technical independence does not itself grant an implementation license. The current [legal notice](../../LEGAL.md) reserves rights and requires written permission; public inspection is not a general implementation license. A future licensing policy should explicitly address independent specification implementations, reference code, patent rights, and optional certification marks separately. Neither hosted Pajić infrastructure nor a certification subscription should be required for the cryptographic protocol to work. No change to legal rights is made here.
