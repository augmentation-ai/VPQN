<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Security Policy

## Pre-External-Audit Status
AugShell (bundled in VPQN `v0.2.0`, AGPL-3.0-or-later) is built on Go `1.27.4+` standard library cryptography (`crypto/mlkem`, `crypto/tls` `X25519MLKEM768`, `crypto/ecdh`, `crypto/ed25519`, `crypto/sha256`). It has passed internal race-detector and adversarial unit tests, **but has not yet undergone an independent external cryptographic audit**.

Keep OpenSSH intact as an independent break-glass fallback at all times.

## Reporting a Vulnerability
Follow the parent repository policy (see ``../SECURITY.md`` / [VPQN Security Policy](https://github.com/augmentation-ai/VPQN/blob/v0.2.0/SECURITY.md)): report security problems privately through GitHub's **"Report a vulnerability"** button on the VPQN Security tab. Do not open public issues for undisclosed vulnerabilities.
