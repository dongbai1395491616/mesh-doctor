# Changelog

All notable changes to `mesh-doctor` (`mdoc`) will be documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- **TUN Default Route Detection (`CNF002`)**: Detect proxy TUN adapters installing `default dev <tun>` (common in sing-box / Mihomo `auto-route: true` setups without split-default `0.0.0.0/1` routes) when `tailscale0` does not own `100.64.0.0/10`.

### Added
- Sanitized bilingual field case study (`docs/cases/campus-oob-bmc-tailscale.md` & `.en.md`) and zero-dependency SRun4000 portal keepalive templates (`examples/campus-oob-bmc/`) documenting Raspberry Pi 5 + BMC/IPMI + Tailscale Subnet Router out-of-band power and network management behind campus captive portals.
- Unit tests for `internal/matrix` (percentiles, health scoring, sort priority), `internal/ui` (ANSI light/dark ZH/EN views), and expanded `internal/conflict` boundary tests (`198.18.0.0/15`, WSL2 MagicDNS, fix snippets).
- Real PTY terminal recording (`docs/assets/demo-terminal.gif`) in READMEs, plus `CHANGELOG.md`, `CONTRIBUTING.md`, and GitHub Issue/PR templates.

## [0.1.0] - 2026-12-18

### Added
- Initial zero-dependency Go release of `mesh-doctor` (`mdoc`) with Direct vs DERP matrix auditing, authenticated private DERP orchestrator (`--verify-clients`) + pure-Go HTTPS/RFC 5389 STUN verifier, WSL2/proxy Fake-IP/TUN/MTU conflict fixer, 4-signal offline root-cause classifier, ANSI TUI, and embedded Soft-Alabaster Web Dashboard.
