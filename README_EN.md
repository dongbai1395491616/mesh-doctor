# 🩺 mesh-doctor (`mdoc`)

**Zero-Dependency Go Single Binary · Tailscale / WireGuard Full-Mesh Diagnostics, Authenticated Private DERP Orchestrator, WSL2 / Proxy Conflict Fixer & Soft-White Web Dashboard**

[![CI, Anti-Slop Gate & Release](https://github.com/dongbai1395491616/mesh-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/dongbai1395491616/mesh-doctor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Go 1.23+](https://img.shields.io/badge/Go-1.23%2B-00ADD8.svg)](./go.mod)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Only)-brightgreen.svg)](./go.mod)

[简体中文](./README.md) | **English**

`mesh-doctor` (`mdoc`) is a zero-dependency Go diagnostic and orchestration toolkit built for real-world **multi-cloud + Homelab + WSL2** overlay networks (Tailscale & WireGuard). It ships as a single static binary with both a themed **ANSI CLI** and an embedded **Soft-White Alabaster Web Dashboard** (with one-click Dark Mode and ZH/EN toggle).

<p align="center">
  <img src="./docs/assets/dashboard-hero.svg" alt="mesh-doctor Soft-White Web Dashboard Hero Preview" width="100%" />
</p>

## ✨ Architecture & Key Capabilities

<p align="center">
  <img src="./docs/assets/architecture.svg" alt="mesh-doctor Architecture Overview" width="100%" />
</p>

1. **Full-Mesh Topology Audit (Direct vs DERP Matrix)**: Aggregates `tailscale status --json` (including WSL2 Windows `tailscale.exe` interop), `netcheck`, `tailscale ping`, and `wg show all dump` into Direct ratio, P50/P95 RTT, NAT profile, and visual latency heatbars.
2. **Authenticated Private DERP Deployment & Live RFC 5389 STUN/TLS Verifier**: Generates `--verify-clients` `docker-compose.yml` (mounted to local `tailscaled.sock`), Tailscale ACL `derpMap` JSON, and firewall commands; deploys via SSH and verifies both HTTPS `/generate_204` and UDP STUN (`XOR-MAPPED-ADDRESS`) in pure Go.
3. **WSL2 / Local Proxy (Fake-IP & TUN) Conflict Audit + Auto-Fix Snippets**: Pinpoints Fake-IP (`198.18.0.0/15`) SSH/DNS hijacking, TUN adapters stealing `100.64.0.0/10`, broken WSL2 MagicDNS, and DF-bit binary-search Path MTU blackholes — with copy-ready snippets for **Mihomo / Clash Meta, sing-box, WSL2, and Linux/Windows MTU clamping**.
4. **Accurate Offline Root-Cause Classifier**: Triangulates control-plane status, local ARP neighbor cache, LAN reachability, and SSH banner probes to distinguish `HOST_POWERED_OFF`, `WSL_ASLEEP_OR_SSHD_DOWN`, `WAN_DOWN_LAN_ALIVE`, `PROXY_FAKEIP_HIJACK`, and `DEGRADED_DERP`.

## 🎬 Live Terminal Recording

<p align="center">
  <img src="./docs/assets/demo-terminal.gif" alt="mesh-doctor Live Terminal Demo" width="100%" />
</p>

## 🚀 Quick Start

<p align="center">
  <img src="./docs/assets/cli-doctor-demo.svg" alt="mesh-doctor CLI Terminal Output Preview" width="100%" />
</p>

```bash
# Install via Go (or download prebuilt static binaries from GitHub Releases)
go install github.com/dongbai1395491616/mesh-doctor/cmd/mesh-doctor@latest

# Preview a full multi-cloud + Homelab + WSL2 diagnostic report without Tailscale installed
mesh-doctor doctor --demo --lang en

# Launch the embedded Soft-White Alabaster Web Dashboard (http://127.0.0.1:8787)
mesh-doctor serve --demo

# Audit real Tailscale/WireGuard peers, proxy conflicts, and Path MTU
mesh-doctor doctor --ping --lang en
mesh-doctor conflict --mtu --fixes --lang en

# Generate an authenticated private DERP plan and verify HTTPS + RFC 5389 UDP STUN
mesh-doctor derp init --host 118.25.0.21 --region-id 901 --code cn-sh
mesh-doctor derp verify --host 118.25.0.21 --port 8443 --stun-port 3478 --insecure
```

## 🧩 Field Case Studies

- **[Campus Captive Portal + Enterprise Server OOB BMC/IPMI + Raspberry Pi 5 + Tailscale Subnet Router](./docs/cases/campus-oob-bmc-tailscale.en.md)**: Physically isolated point-to-point BMC management over a 3–5W Raspberry Pi 5 Tailscale Subnet Router for remote power control, HTML5 KVM, and real-world troubleshooting (`WAN_DOWN_LAN_ALIVE`, IPv6 RA flaps, Wi-Fi power-save, MagicDNS deadlock, Fake-IP hijack), with zero-dep templates in [`examples/campus-oob-bmc/`](./examples/campus-oob-bmc/).

## 📋 Changelog & Contributing

- Release history and fixes: [CHANGELOG.md](./CHANGELOG.md)
- Contribution checklist: [CONTRIBUTING.md](./CONTRIBUTING.md)

## 📄 License

Released under the **[MIT License](./LICENSE)**.
