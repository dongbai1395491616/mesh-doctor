// Package probe diagnoses exact root causes of unreachable or degraded mesh nodes.
package probe

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/dongbai1395491616/mesh-doctor/internal/conflict"
	"github.com/dongbai1395491616/mesh-doctor/internal/model"
)

// Signals aggregates multi-layer reachability evidence for one peer.
type Signals struct {
	Peer           model.PeerNode
	ControlOnline  bool
	LANReachable   bool
	ARPSeen        bool
	SSHPortOpen    bool
	SSHBanner      string
	ResolvedIP     string
	FakeIPDetected bool
	LatencyMs      float64
}

// ParseARPTable extracts active IPv4 neighbor addresses from Linux /proc/net/arp or `ip neigh`.
func ParseARPTable(raw string) map[string]bool {
	seen := make(map[string]bool)
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 || fields[0] == "IP" {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip == nil {
			continue
		}
		if len(fields) >= 4 && strings.HasPrefix(fields[2], "0x") {
			if fields[2] != "0x0" && fields[3] != "00:00:00:00:00:00" {
				seen[ip.String()] = true
			}
			continue
		}
		low := strings.ToLower(line)
		if strings.Contains(low, "reachable") || strings.Contains(low, "stale") || strings.Contains(low, "delay") {
			seen[ip.String()] = true
		}
	}
	return seen
}

// ClassifyNode applies a deterministic decision tree to pinpoint why a node is down or degraded.
func ClassifyNode(sig Signals) model.ProbeResult {
	res := model.ProbeResult{
		PeerName:       sig.Peer.Name,
		MeshIP:         sig.Peer.MeshIP,
		LANIP:          sig.Peer.LANIP,
		ControlOnline:  sig.ControlOnline,
		LANReachable:   sig.LANReachable,
		ARPSeen:        sig.ARPSeen,
		SSHPortOpen:    sig.SSHPortOpen,
		SSHBanner:      sig.SSHBanner,
		ResolvedIP:     sig.ResolvedIP,
		FakeIPDetected: sig.FakeIPDetected,
		LatencyMs:      sig.LatencyMs,
		Signals:        buildSignalTags(sig),
	}

	if sig.FakeIPDetected {
		res.Reason = model.ReasonProxyFakeIPHijack
		res.Severity = model.SevCritical
		res.TitleEN = "Hijacked by local proxy Fake-IP (198.18.0.0/15)"
		res.TitleZH = "被本地代理 Fake-IP（198.18.x.x）劫持"
		res.SummaryEN = fmt.Sprintf("Target resolved to Fake-IP %s instead of mesh IP %s; proxy intercepted port 22.", sig.ResolvedIP, sig.Peer.MeshIP)
		res.SummaryZH = fmt.Sprintf("目标域名被解析到代理假 IP %s（真实组网 IP 为 %s），导致 SSH 握手被代理掐断。", sig.ResolvedIP, sig.Peer.MeshIP)
		res.ActionEN = "Add +.ts.net to fake-ip-filter and exclude 100.64.0.0/10 in TUN config."
		res.ActionZH = "在 Mihomo/sing-box 中将 +.ts.net 加入 fake-ip-filter 并对 100.64.0.0/10 直连。"
		return res
	}

	if !sig.ControlOnline && (sig.LANReachable || sig.ARPSeen) {
		res.Reason = model.ReasonWANDownLANAlive
		res.Severity = model.SevWarning
		res.TitleEN = "WAN / control plane down, but node is alive on LAN"
		res.TitleZH = "外网/控制面掉线，但局域网内节点存活"
		res.SummaryEN = fmt.Sprintf("Mesh control plane reports offline, yet LAN IP %s still responds to local probe/ARP.", sig.Peer.LANIP)
		res.SummaryZH = fmt.Sprintf("Tailscale 控制面显示离线，但局域网 IP %s 仍响应本地探测/ARP，属于外网断或 tailscaled 异常。", sig.Peer.LANIP)
		res.ActionEN = fmt.Sprintf("SSH directly via LAN IP (%s) to inspect upstream gateway or restart tailscaled.", sig.Peer.LANIP)
		res.ActionZH = fmt.Sprintf("直接通过内网 IP（%s）登录宿主机，排查光猫/代理断网或重启 tailscaled。", sig.Peer.LANIP)
		return res
	}

	if !sig.ControlOnline {
		res.Reason = model.ReasonHostPoweredOff
		res.Severity = model.SevCritical
		res.TitleEN = "Host powered off or completely disconnected"
		res.TitleZH = "宿主机已关机 / 断电或彻底断网"
		res.SummaryEN = "Unreachable across mesh control plane, LAN ICMP/TCP, and local ARP neighbor cache."
		res.SummaryZH = "控制面离线，且局域网探针与 ARP 邻居表均无响应，基本定性为宿主机关机或物理断网。"
		res.ActionEN = "Check physical power, Wake-on-LAN, IPMI/BMC, or cloud console state."
		res.ActionZH = "检查物理电源、Wake-on-LAN 唤醒、IPMI/BMC 或云厂商控制台实例状态。"
		return res
	}

	if !sig.SSHPortOpen && (sig.Peer.IsWSLHint || sig.LANReachable) {
		res.Reason = model.ReasonWSLAsleepSSHDDown
		res.Severity = model.SevWarning
		res.TitleEN = "Host online, but WSL2 is asleep or sshd stopped"
		res.TitleZH = "宿主机在线，但 WSL2 自动休眠或 sshd 停摆"
		res.SummaryEN = "Mesh/LAN host responds cleanly, yet SSH port 22 refuses or times out — classic WSL2 idle sleep or stopped sshd."
		res.SummaryZH = "宿主机与组网链路在线，但 SSH 22 端口无响应或拒绝连接——典型 WSL2 闲置自动休眠或 sshd 未拉起。"
		res.ActionEN = "Wake WSL2 via Windows host (wsl -d Ubuntu -- sudo service ssh start) or configure vmIdleTimeout=-1."
		res.ActionZH = "在宿主机唤醒 WSL2 并启动 sshd，或在 .wslconfig 中设置 vmIdleTimeout=-1 防止自动休眠。"
		return res
	}

	if sig.Peer.LinkMode == model.LinkDERP {
		res.Reason = model.ReasonDegradedDERP
		res.Severity = model.SevWarning
		res.TitleEN = fmt.Sprintf("Online via DERP(%s) relay — direct UDP blocked", sig.Peer.Relay)
		res.TitleZH = fmt.Sprintf("在线但退化为 DERP(%s) 中继（UDP 直连受阻）", sig.Peer.Relay)
		res.SummaryEN = fmt.Sprintf("Reachable at %.1fms via DERP relay because NAT/firewall blocks UDP hole punching.", sig.LatencyMs)
		res.SummaryZH = fmt.Sprintf("当前经中继可达（%.1fms），双向对称 NAT 或防火墙拦截了 UDP 打洞。", sig.LatencyMs)
		res.ActionEN = "Deploy a regional private DERP (`mesh-doctor derp init`) or allow UDP 41641/3478."
		res.ActionZH = "使用 mesh-doctor derp init 部署近源私有 DERP，或在防火墙放行 UDP 41641/3478。"
		return res
	}

	res.Reason = model.ReasonOnlineDirect
	res.Severity = model.SevOK
	res.TitleEN = "Healthy direct mesh link"
	res.TitleZH = "直连健康，节点服务正常"
	res.SummaryEN = fmt.Sprintf("Direct peer-to-peer connection verified (%.1fms).", sig.LatencyMs)
	res.SummaryZH = fmt.Sprintf("端到端直连正常（%.1fms），节点与服务在线。", sig.LatencyMs)
	res.ActionEN = "No action required."
	res.ActionZH = "无需处理。"
	return res
}

func buildSignalTags(sig Signals) []string {
	tags := make([]string, 0, 5)
	if sig.ControlOnline {
		tags = append(tags, "control:online")
	} else {
		tags = append(tags, "control:offline")
	}
	if sig.ARPSeen {
		tags = append(tags, "arp:seen")
	}
	if sig.LANReachable {
		tags = append(tags, "lan:reachable")
	}
	if sig.SSHPortOpen {
		tags = append(tags, "ssh:open")
	} else {
		tags = append(tags, "ssh:closed")
	}
	if sig.FakeIPDetected {
		tags = append(tags, "dns:fake-ip-198.18")
	}
	return tags
}

// ProbePeers runs multi-signal root-cause probing for all peers (or returns demo classifications).
func ProbePeers(ctx context.Context, snap *model.MeshSnapshot, sshPort int) []model.ProbeResult {
	if snap == nil {
		return make([]model.ProbeResult, 0)
	}
	if snap.DemoMode {
		return buildDemoProbes(snap)
	}
	if sshPort <= 0 {
		sshPort = 22
	}

	arpMap := collectLocalARP()
	results := make([]model.ProbeResult, len(snap.Peers))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup

	for i, peer := range snap.Peers {
		wg.Add(1)
		go func(idx int, p model.PeerNode) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = probeSinglePeer(ctx, p, sshPort, arpMap)
		}(i, peer)
	}
	wg.Wait()
	return results
}

func probeSinglePeer(ctx context.Context, p model.PeerNode, sshPort int, arpMap map[string]bool) model.ProbeResult {
	sig := Signals{
		Peer:          p,
		ControlOnline: p.Online,
		ARPSeen:       p.LANIP != "" && arpMap[p.LANIP],
		LatencyMs:     p.LatencyMs,
	}

	if p.DNSName != "" {
		rctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		addrs, err := net.DefaultResolver.LookupHost(rctx, p.DNSName)
		cancel()
		if err == nil && len(addrs) > 0 {
			sig.ResolvedIP = addrs[0]
			sig.FakeIPDetected = conflict.IsFakeIP(addrs[0])
		}
	}

	if p.LANIP != "" {
		sig.LANReachable = probeTCPQuick(p.LANIP, sshPort) || probeTCPQuick(p.LANIP, 445) || probeTCPQuick(p.LANIP, 80)
	}

	sshTarget := p.MeshIP
	if sshTarget == "" {
		sshTarget = p.LANIP
	}
	if sshTarget != "" && !sig.FakeIPDetected {
		open, banner, ms := probeSSHBanner(sshTarget, sshPort)
		sig.SSHPortOpen = open
		sig.SSHBanner = banner
		if sig.LatencyMs == 0 && ms > 0 {
			sig.LatencyMs = ms
		}
	}

	return ClassifyNode(sig)
}

func probeSSHBanner(host string, port int) (bool, string, float64) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return false, "", 0
	}
	defer conn.Close()
	ms := float64(time.Since(start).Microseconds()) / 1000.0
	_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return true, "", float64(int(ms*10+0.5)) / 10.0
	}
	return true, strings.TrimSpace(line), float64(int(ms*10+0.5)) / 10.0
}

func probeTCPQuick(host string, port int) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)), 700*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func collectLocalARP() map[string]bool {
	merged := make(map[string]bool)
	if raw, err := os.ReadFile("/proc/net/arp"); err == nil {
		for ip := range ParseARPTable(string(raw)) {
			merged[ip] = true
		}
	}
	if out, err := exec.Command("ip", "neigh", "show").Output(); err == nil {
		for ip := range ParseARPTable(string(out)) {
			merged[ip] = true
		}
	}
	return merged
}

func buildDemoProbes(snap *model.MeshSnapshot) []model.ProbeResult {
	out := make([]model.ProbeResult, 0, len(snap.Peers))
	for _, p := range snap.Peers {
		sig := Signals{
			Peer:          p,
			ControlOnline: p.Online,
			LatencyMs:     p.LatencyMs,
			SSHPortOpen:   p.Online,
		}
		switch p.Name {
		case "homelab-pve-nas":
			sig.LANReachable = true
			sig.ARPSeen = true
			sig.SSHBanner = "SSH-2.0-OpenSSH_9.2p1 Debian"
		case "shanghai-ecs-derp", "frankfurt-wg-gw":
			sig.SSHBanner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu"
		case "tokyo-gpu-a100":
			sig.SSHBanner = "SSH-2.0-OpenSSH_8.9p1 Ubuntu"
		case "lab-win11-wsl2":
			sig.LANReachable = true
			sig.ARPSeen = true
			sig.SSHPortOpen = false
		case "gpu-rig-dorm":
			sig.ControlOnline = false
			sig.LANReachable = true
			sig.ARPSeen = true
			sig.SSHPortOpen = true
			sig.SSHBanner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu"
		case "backup-pi4-rack":
			sig.ControlOnline = false
			sig.LANReachable = false
			sig.ARPSeen = false
			sig.SSHPortOpen = false
		case "singapore-edge-ssh":
			sig.ResolvedIP = "198.18.0.47"
			sig.FakeIPDetected = true
			sig.SSHPortOpen = false
		}
		out = append(out, ClassifyNode(sig))
	}
	return out
}
