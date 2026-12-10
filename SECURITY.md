# Security policy

The current published release is v0.1.1. It has not had an external audit yet.

## Reporting a vulnerability

Please report security problems privately through GitHub's **"Report a vulnerability"** button on this repository's
Security tab (private vulnerability reporting). Do not open a public issue. Include what you found, how to reproduce
it, and the version or commit. You will get an acknowledgement within a few days, and credit in the fix notes if you
want it.

## What is in scope

The `vpqn` client and its local API, the Android library, the relay admission service (`vpqn-admit`), the enrolment
service (`vpqn-enroll`), the link-server handler (`linknet`), the lab policy defaults, and the documentation's
security advice. Bugs in headscale or the Tailscale clients go to those projects.

## Design commitments

- Every link uses hybrid post-quantum key exchange where the peer supports it; the VPQN client can require it.
- Your relays admit only devices your coordinator knows, and keep refusing strangers during a coordinator outage.
- The client never talks to a coordinator it was not given, and sends no logs to third parties.
- Join keys are single-use and short-lived; the local API listens on loopback only and needs a token.
