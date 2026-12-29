# VPQN and AugShell: pre-external-audit

Python 3.9+ launcher for [VPQN v0.2.1](https://github.com/augmentation-ai/VPQN/releases/tag/v0.2.1).
No third-party runtime dependencies. Run `vpqn --wrapper-version` offline.
Native commands fetch the matching desktop archive and SHA256SUMS on
each invocation. Linux and macOS also provide `augshell` for the upstream `augsh` command. Windows supports VPQN only.

Run `vpqn --install-dir DIR` to install native binaries once. Use a fresh
directory. To avoid network access, prepend `--local-dir TRUSTED_DIR`
to the options. Supply the verified archives and checksum list together.
Local mode trusts that list, so authenticate it separately. A checksum
does not authenticate the publisher. Use `--` before native arguments
that would otherwise be interpreted by the launcher.
