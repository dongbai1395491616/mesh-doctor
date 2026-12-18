# 🩺 mesh-doctor (`mdoc`)

**零依赖 Go 单文件二进制 · Tailscale / WireGuard 全球异构组网体检 · 私有鉴权 DERP 编排验通 · WSL2 / 代理防打架诊断 · 柔和浅色系 Web Dashboard**

[![CI, Anti-Slop Gate & Release](https://github.com/dongbai1395491616/mesh-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/dongbai1395491616/mesh-doctor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Go 1.23+](https://img.shields.io/badge/Go-1.23%2B-00ADD8.svg)](./go.mod)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Only)-brightgreen.svg)](./go.mod)
[![Soft-White Web UI](https://img.shields.io/badge/Web%20UI-Soft%20Alabaster%20%2B%20Dark-2563EB.svg)](#3-启动柔和浅色系-web-dashboard含---demo-演示模式)

**简体中文** | [English](./README_EN.md)

> 跨国内外多云（Aliyun / AWS / Hetzner）+ 实验室 / Homelab + WSL2 组网时，90% 的时间都耗在三类真痛点上：
> **① 节点悄悄退化到跨洋公共 DERP（600ms）却浑然不知**；
> **② 开了本地代理 Fake-IP / TUN 后 SSH 莫名 `Connection closed by 198.18.x.x` 或 `git push` MTU 黑洞卡死**；
> **③ 节点连不上时分不清到底是宿主机关机、WSL2 自动休眠 `sshd` 停摆，还是外网断但内网活。**

`mesh-doctor`（短命令 `mdoc`）用 **纯 Go 标准库零依赖** 把这三大排障闭环打包成一个 ~5 MB 静态单文件，同时提供 **彩色 ANSI 终端视图** 与 **柔和浅色系（Soft Alabaster，支持一键切暗色 & 中英双语）内嵌 Web Dashboard**。

---

## 🖼️ Soft-White Web Dashboard 效果图

> 默认采用 **Soft Alabaster 柔和浅色主题**（右上角支持一键切换 Dark 暗色模式与中/英双语），执行 `mesh-doctor serve --demo` 即可本地开箱体验完整面板：

<p align="center">
  <img src="./docs/assets/dashboard-preview.jpg" alt="mesh-doctor Soft-White Web Dashboard Preview" width="960" />
</p>

---

## ✨ 核心能力全景

```mermaid
flowchart LR
    A["Tailscale / WireGuard / WSL2 / ARP"] --> B["mesh-doctor (零依赖 Go 单文件)"]
    B --> C["1. Direct vs DERP 全链路拓扑矩阵"]
    B --> D["2. 私有鉴权 DERP 容器编排 + RFC 5389 STUN 验通"]
    B --> E["3. Fake-IP (198.18/15) · TUN 100.64/10 · MTU 黑洞诊断与修复"]
    B --> F["4. 节点离线精准定性 (关机 / WSL2 休眠 / 外网断内网活)"]
    C & D & E & F --> G["🖥️ Soft-White Web Dashboard + ANSI 终端视图"]
```

1. **全链路拓扑体检（Direct vs DERP 矩阵）**
   - 自动采集 `tailscale status --json`（在 WSL2 中自动兼容 Windows 宿主机 `tailscale.exe` 互操作！）、`tailscale netcheck`、`tailscale ping` 与 `wg show all dump`；
   - 一键输出直连率、P50/P95 延迟、NAT 穿透状态与延迟热力条，瞬间揪出退化到跨洋中继（`DERP(sfo)` 等）的节点。
2. **私有鉴权 DERP 一键编排 & 纯 Go STUN/TLS 验通**
   - `mesh-doctor derp init` 一键生成挂载 `/var/run/tailscale/tailscaled.sock` 强制启用 `--verify-clients`（防公网白嫖）的 `docker-compose.yml`、Tailscale ACL `derpMap` JSON（自动识别公网 IP 自签模式 vs 域名 ACME 模式）及 UFW/firewalld 放行命令；
   - `mesh-doctor derp deploy --ssh user@host` 通过 SSH 一键下发拉起容器；
   - `mesh-doctor derp verify` 内置纯 Go **HTTPS `/generate_204` 探针 + RFC 5389 UDP STUN Binding 探针**（解析 `XOR-MAPPED-ADDRESS`），自动验证 TCP + UDP 双链路。
3. **WSL2 / 本地代理（Fake-IP · TUN）防打架诊断与一键修复**
   - 检测 `*.ts.net` / SSH 域名是否落入 RFC 2544 Fake-IP 段（`198.18.0.0/15`）；
   - 检测代理 TUN 网卡是否抢占 Tailscale `100.64.0.0/10` 路由；
   - 检测 WSL2 `/etc/resolv.conf` 是否丢失 MagicDNS（`100.100.100.100`）；
   - 支持 **DF-bit 二分 Path MTU 黑洞探测**（`--mtu`），直接输出 **Mihomo / Clash Meta YAML、sing-box JSON、WSL2 `.wslconfig` 及 Linux/Windows MTU 钳制脚本**。
4. **节点离线精准定性引擎**
   - 融合控制面在线状态 + 局域网 ARP 邻居表（`/proc/net/arp` / `ip neigh`）+ LAN 探针 + SSH Banner 读取，精准定性 6 类状态：
     - `ONLINE_DIRECT`（直连健康）
     - `DEGRADED_DERP`（退化中继）
     - `PROXY_FAKEIP_HIJACK`（被代理 Fake-IP `198.18.x.x` 劫持）
     - `WSL_ASLEEP_OR_SSHD_DOWN`（宿主机在线，但 WSL2 自动休眠或 `sshd` 停摆）
     - `WAN_DOWN_LAN_ALIVE`（外网/控制面掉线，但局域网内节点活着）
     - `HOST_POWERED_OFF`（宿主机关机或彻底断网）

---

## 🚀 快速上手

### 1. 安装（零依赖静态单文件）

- 从 [GitHub Releases](https://github.com/dongbai1395491616/mesh-doctor/releases) 下载对应平台静态二进制（Linux / macOS / Windows，`amd64` & `arm64`）；
- 或通过 Go 一行安装：

```bash
go install github.com/dongbai1395491616/mesh-doctor/cmd/mesh-doctor@latest
```

### 2. 终端一键体检（支持 `--demo` 无依赖即时体验）

```bash
# 无需安装 Tailscale/WireGuard，直接预览多云 + Homelab + WSL2 完整诊断效果
mesh-doctor doctor --demo

# 体检本机真实 Tailscale / WireGuard 组网（含实测 ping）
mesh-doctor doctor --ping

# 仅排查代理 Fake-IP / TUN 100.64/10 抢占 / WSL2 DNS / Path MTU 黑洞并输出修复配置
mesh-doctor conflict --mtu --fixes

# 仅执行离线节点根因定性（支持 --format json）
mesh-doctor probe --format json

# 生成带 --verify-clients 鉴权的私有 DERP 部署方案并验通
mesh-doctor derp init --host 118.25.0.21 --region-id 901 --code cn-sh --out ./derp-deploy
mesh-doctor derp verify --host 118.25.0.21 --port 8443 --stun-port 3478 --insecure
```

### 3. 启动柔和浅色系 Web Dashboard（含 `--demo` 演示模式）

```bash
# 启动演示控制台（默认仅监听本机 127.0.0.1:8787）
mesh-doctor serve --demo

# 监控本机真实组网
mesh-doctor serve --addr 127.0.0.1:8787 --ping
```

打开浏览器访问 `http://127.0.0.1:8787`，默认采用 **Soft Alabaster 柔和白浅色主题**（右上角支持一键切换 **Dark 深色模式** 与 **中文 / EN 双语**），内置交互式 SVG 拓扑连线图、DERP 延迟天梯、节点矩阵筛选、修复代码一键复制以及在线 DERP 编排与 STUN 实时验通。

---

## 🛡️ 工程质量与自举门禁

本仓库在每次 CI 中除执行 `gofmt`、`go vet` 与 `go test -race` 外，还接入了 [`dongbai1395491616/agent-slop-guard@v1.0.0`](https://github.com/dongbai1395491616/agent-slop-guard) 作为确定性代码质量门禁，确保全仓持续保持 **`100/100 (S+)`**。

## 📄 开源协议

基于 **[MIT License](./LICENSE)** 开源。
