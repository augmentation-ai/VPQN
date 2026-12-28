# VPQN Governance

VPQN and AugShell are maintained by **Augmentation AI** (`admin@augmentationai.com`).

## Decision & Review Model

- Every change is submitted via pull request and reviewed by a maintainer independent of the author.
- Changes affecting cryptographic transport (`X25519MLKEM768`), relay admission (`vpqn-admit`),
  enrollment (`vpqn-enroll`), or AugShell authentication require a second independent review.
- Contributors must follow [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md),
  and agree to [CLA.md](CLA.md) so the project can maintain both AGPL-3.0 and commercial licensing
  ([LICENSING.md](LICENSING.md)).

## Releases & Security

- Releases are cut from verified commits with `SHA256SUMS` manifests and multi-platform builds.
- Security vulnerabilities are reported privately per [SECURITY.md](SECURITY.md).
- Branding and marks are governed by [TRADEMARKS.md](TRADEMARKS.md).
