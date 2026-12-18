package conflict

import (
	"fmt"

	"github.com/dongbai1395491616/mesh-doctor/internal/model"
)

const mihomoFixYAML = `dns:
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "+.ts.net"
    - "*.tailscale.net"
    - "*.tailscale.com"
    - "*.lan"
    - "*.local"

tun:
  enable: true
  stack: system
  auto-route: true
  route-exclude-address:
    - 100.64.0.0/10
    - 100.100.100.100/32
    - 192.168.0.0/16

rules:
  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
  - DOMAIN-SUFFIX,ts.net,DIRECT
`

const singboxFixJSON = `{
  "inbounds": [
    {
      "type": "tun",
      "interface_name": "tun0",
      "mtu": 1360,
      "auto_route": true,
      "route_exclude_address": [
        "100.64.0.0/10",
        "100.100.100.100/32"
      ]
    }
  ],
  "route": {
    "rules": [
      { "ip_cidr": ["100.64.0.0/10"], "outbound": "direct" },
      { "domain_suffix": ["ts.net", "tailscale.net"], "outbound": "direct" }
    ]
  }
}
`

const wsl2FixINI = `# 1) Windows: %USERPROFILE%\.wslconfig
[wsl2]
networkingMode=mirrored
dnsTunneling=true
autoProxy=true

# 2) Inside WSL2: /etc/wsl.conf (if MagicDNS keeps getting overwritten)
[network]
generateResolvConf = false

# 3) Inside WSL2: /etc/resolv.conf
nameserver 100.100.100.100
nameserver 1.1.1.1
`

// BuildFixSnippets creates ready-to-paste remediation configs for Mihomo, sing-box, WSL2, and MTU.
func BuildFixSnippets(_ model.EnvProfile, mtu model.MTUResult) []model.FixSnippet {
	recMTU := mtu.RecommendedMTU
	if recMTU <= 0 {
		recMTU = 1360
	}
	ifName := mtu.Interface
	if ifName == "" {
		ifName = "eth0"
	}
	mtuCmds := fmt.Sprintf(`# Linux / WSL2: clamp interface MTU & pin 100.64.0.0/10 to tailscale0
sudo ip link set dev %s mtu %d
sudo ip route replace 100.64.0.0/10 dev tailscale0

# Windows PowerShell (Admin): clamp Tailscale & WSL vEthernet MTU
Set-NetIPInterface -InterfaceAlias "Tailscale" -NlMtu %d
Set-NetIPInterface -InterfaceAlias "vEthernet (WSL)" -NlMtu %d
`, ifName, recMTU, recMTU, recMTU)

	return []model.FixSnippet{
		{
			ID:       "mihomo-bypass",
			TitleEN:  "Mihomo / Clash Meta — Bypass Tailscale CGNAT & MagicDNS Fake-IP",
			TitleZH:  "Mihomo / Clash Meta — 放行 Tailscale 100.64/10 与 MagicDNS 避开 Fake-IP",
			Tool:     "mihomo",
			Language: "yaml",
			Code:     mihomoFixYAML,
		},
		{
			ID:       "singbox-bypass",
			TitleEN:  "sing-box — Exclude 100.64.0.0/10 from TUN & Direct ts.net",
			TitleZH:  "sing-box — TUN 排除 100.64.0.0/10 并直连 ts.net 域名",
			Tool:     "sing-box",
			Language: "json",
			Code:     singboxFixJSON,
		},
		{
			ID:       "wsl2-network",
			TitleEN:  "WSL2 — Pin MagicDNS & Enable Mirrored Networking",
			TitleZH:  "WSL2 — 固定 MagicDNS 并开启 mirrored 网络模式防路由冲突",
			Tool:     "wsl2",
			Language: "ini",
			Code:     wsl2FixINI,
		},
		{
			ID:       "mtu-clamp",
			TitleEN:  "MTU Clamping & Direct Route Restoration (Linux / WSL2 / Windows)",
			TitleZH:  "MTU 钳制与 CGNAT 直连路由修复（Linux / WSL2 / Windows）",
			Tool:     "mtu",
			Language: "bash",
			Code:     mtuCmds,
		},
	}
}
