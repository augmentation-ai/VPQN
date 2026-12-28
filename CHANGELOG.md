# Changelog

All notable changes to VPQN and AugShell are documented in this file.

## [v0.2.1] - 2026-12-13

### Security & Hardening
- Completed Waves 1-42 fail-closed security rollup across VPQN and AugShell.
- Enforced clean-room audit fixes and workflow hardening across Go 1.27.5 and Android AAR builds.
- Added OpenSSF Scorecard read-only workflow and pinned checksum verification steps across
  Linux, macOS, and Windows install instructions.

### Documentation
- Synced quickstart, artifact links, and standardized release/pre-audit/verification badges to `v0.2.1`.

## [v0.2.0] - 2026-12-12

### Added
- **AugShell (`augsh` / `augshelld`)**: Zero-dependency post-quantum mTLS remote shell and
  chunked resumable file transfer transport.
- **VPQN Android Client (`com.augmentationai.vpqn`)**: Standalone pure-native Android client
  and bound AAR build pipeline (`android-aar.sh`).

### Changed
- Updated toolchain requirement to Go 1.27.5 and `golang.org/x/net` v0.64.0.
- Added standalone self-hosting documentation (`SELFHOST.md`) and Code of Conduct.

## [v0.1.1] - 2026-12-06

### Changed
- Aligned install guides, self-host ports, and public commercial contact (`admin@augmentationai.com`).
- Updated `go.mod` dependencies and vulnerability checks.

## [v0.1.0] - 2026-12-05

### Added
- Initial public release of VPQN (`vpqn`, `vpqn-admit`, `vpqn-enroll`, `linknet`) with
  hybrid post-quantum TLS (`X25519MLKEM768`), stock Tailscale client compatibility,
  fail-closed relay admission cache, and deterministic lab suites (`lab/`).
