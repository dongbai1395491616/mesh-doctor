package conflict

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/dongbai1395491616/mesh-doctor/internal/model"
)

// IsFakeIP reports whether ip falls inside RFC 2544 198.18.0.0/15 (Clash/Mihomo/sing-box Fake-IP).
func IsFakeIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	return v4 != nil && v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

// RouteEntry models a parsed routing table entry.
type RouteEntry struct {
	Dest    string
	Device  string
	Gateway string
}

// ParseIPRouteTable parses `ip route show` lines into structured RouteEntry records.
func ParseIPRouteTable(raw string) []RouteEntry {
	var routes []RouteEntry
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		entry := RouteEntry{Dest: fields[0]}
		for i := 1; i+1 < len(fields); i++ {
			if fields[i] == "dev" {
				entry.Device = fields[i+1]
			} else if fields[i] == "via" {
				entry.Gateway = fields[i+1]
			}
		}
		if entry.Device != "" || entry.Gateway != "" {
			routes = append(routes, entry)
		}
	}
	return routes
}

// FindCGNATRouteConflict inspects parsed routes for TUN proxies hijacking 100.64.0.0/10.
func FindCGNATRouteConflict(routes []RouteEntry) (string, bool) {
	hasDirectTS := false
	suspiciousOwner := ""

	for _, r := range routes {
		if r.Dest == "100.64.0.0/10" || r.Dest == "100.100.100.100" || r.Dest == "100.100.100.100/32" {
			if isMeshInterface(r.Device) {
				hasDirectTS = true
			} else if isProxyTunInterface(r.Device) {
				return r.Device, true
			}
		}
		if (r.Dest == "0.0.0.0/1" || r.Dest == "128.0.0.0/1" || r.Dest == "default") && isProxyTunInterface(r.Device) {
			suspiciousOwner = r.Device
		}
	}
	if suspiciousOwner != "" && !hasDirectTS {
		return suspiciousOwner, true
	}
	return "", false
}

func isMeshInterface(dev string) bool {
	low := strings.ToLower(dev)
	return strings.Contains(low, "tailscale") || strings.HasPrefix(low, "wg") || strings.HasPrefix(low, "ts")
}

func isProxyTunInterface(dev string) bool {
	low := strings.ToLower(dev)
	for _, kw := range []string{"mihomo", "clash", "meta", "sing", "tun", "utun", "wintun", "v2ray", "nekoray"} {
		if strings.Contains(low, kw) && !isMeshInterface(low) {
			return true
		}
	}
	return false
}

// Diagnose inspects the local host (or generates demo conflicts) for proxy/WSL2/route/MTU clashes.
func Diagnose(ctx context.Context, snap *model.MeshSnapshot, targetHost string, probeMTU bool) model.ConflictReport {
	if snap != nil && snap.DemoMode {
		return buildDemoConflictReport()
	}

	env := detectEnvProfile()
	var issues []model.ConflictIssue

	checkProxyEnvAndDNS(ctx, snap, targetHost, &env, &issues)
	checkRoutingTable(&env, &issues)
	checkWSL2Resolv(&env, &issues)

	mtuTarget := targetHost
	if mtuTarget == "" && snap != nil {
		for _, p := range snap.Peers {
			if p.Online && p.MeshIP != "" {
				mtuTarget = p.MeshIP
				break
			}
		}
	}

	var mtuRes model.MTUResult
	if probeMTU && mtuTarget != "" {
		mtuRes = ProbePathMTU(ctx, mtuTarget, "")
	} else {
		ifName, ifMTU := DetectPrimaryInterfaceMTU("")
		mtuRes = EvaluateMTU(ifName, ifMTU, ifMTU, "local")
		if env.IsWSL2 && env.DetectedProxy != "" && ifMTU >= 1500 {
			mtuRes.Blackhole = true
			mtuRes.RecommendedMTU = 1360
			mtuRes.Note = "WSL2 + local proxy TUN with MTU 1500 risks inner WireGuard fragmentation stalls; clamp to 1360."
		}
	}

	if mtuRes.Blackhole {
		issues = append(issues, model.ConflictIssue{
			Code:      "CNF004",
			Severity:  model.SevWarning,
			Category:  "mtu",
			TitleEN:   "MTU fragmentation blackhole risk detected",
			TitleZH:   "检测到 MTU 分片黑洞风险（SSH / git push 易卡死）",
			DetailEN:  mtuRes.Note,
			DetailZH:  fmt.Sprintf("网卡 %s 当前 MTU=%d，建议钳制至 %d 以避免 WireGuard + TUN 双重封装分片丢包。", mtuRes.Interface, mtuRes.InterfaceMTU, mtuRes.RecommendedMTU),
			Evidence:  fmt.Sprintf("iface=%s mtu=%d path_mtu=%d", mtuRes.Interface, mtuRes.InterfaceMTU, mtuRes.PathMTU),
			FixTarget: "mtu",
		})
	}

	if issues == nil {
		issues = make([]model.ConflictIssue, 0)
	}
	return model.ConflictReport{
		Env:    env,
		MTU:    mtuRes,
		Issues: issues,
		Fixes:  BuildFixSnippets(env, mtuRes),
	}
}

func detectEnvProfile() model.EnvProfile {
	env := model.EnvProfile{
		OS:                runtime.GOOS,
		IsWSL2:            detectWSL2(),
		ResolvNameservers: readResolvNameservers("/etc/resolv.conf"),
	}
	for _, key := range []string{"ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if val := strings.TrimSpace(os.Getenv(key)); val != "" {
			env.DetectedProxy = fmt.Sprintf("%s=%s", key, val)
			break
		}
	}
	for _, ns := range env.ResolvNameservers {
		if IsFakeIP(ns) {
			env.FakeIPActive = true
		}
	}
	return env
}

func detectWSL2() bool {
	if os.Getenv("WSL_DISTRO_NAME") != "" || os.Getenv("WSL_INTEROP") != "" {
		return true
	}
	raw, err := os.ReadFile("/proc/version")
	if err != nil {
		return false
	}
	low := strings.ToLower(string(raw))
	return strings.Contains(low, "microsoft") || strings.Contains(low, "wsl")
}

func readResolvNameservers(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var ns []string
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && fields[0] == "nameserver" {
			ns = append(ns, fields[1])
		}
	}
	return ns
}

func checkProxyEnvAndDNS(
	ctx context.Context,
	snap *model.MeshSnapshot,
	targetHost string,
	env *model.EnvProfile,
	issues *[]model.ConflictIssue,
) {
	hosts := make([]string, 0, 4)
	if targetHost != "" && net.ParseIP(targetHost) == nil {
		hosts = append(hosts, targetHost)
	}
	if snap != nil {
		for _, p := range snap.Peers {
			if p.DNSName != "" && len(hosts) < 4 {
				hosts = append(hosts, p.DNSName)
			}
		}
	}
	if len(hosts) == 0 {
		hosts = append(hosts, "controlplane.tailscale.com")
	}

	resolver := &net.Resolver{}
	for _, h := range hosts {
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		addrs, err := resolver.LookupHost(rctx, h)
		cancel()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if IsFakeIP(addr) {
				env.FakeIPActive = true
				*issues = append(*issues, model.ConflictIssue{
					Code:      "CNF001",
					Severity:  model.SevCritical,
					Category:  "fake-ip",
					TitleEN:   "Local proxy Fake-IP (198.18.0.0/15) is hijacking mesh DNS",
					TitleZH:   "本地代理 Fake-IP（198.18.0.0/15）正在劫持组网域名解析",
					DetailEN:  fmt.Sprintf("Domain %s resolved to Fake-IP %s, which breaks SSH (Connection closed by 198.18.x.x) and direct UDP.", h, addr),
					DetailZH:  fmt.Sprintf("域名 %s 被解析到了代理 Fake-IP %s，会导致 SSH 报 Connection closed by 198.18.x.x 或阻断直连。", h, addr),
					Evidence:  fmt.Sprintf("%s -> %s", h, addr),
					FixTarget: "mihomo",
				})
				return
			}
		}
	}
}

func checkRoutingTable(env *model.EnvProfile, issues *[]model.ConflictIssue) {
	if runtime.GOOS != "linux" {
		return
	}
	out, err := exec.Command("ip", "route", "show").Output()
	if err != nil {
		return
	}
	routes := ParseIPRouteTable(string(out))
	if owner, conflict := FindCGNATRouteConflict(routes); conflict {
		env.TailscaleRouteOwner = owner
		*issues = append(*issues, model.ConflictIssue{
			Code:      "CNF002",
			Severity:  model.SevCritical,
			Category:  "route",
			TitleEN:   "Proxy TUN adapter is hijacking Tailscale 100.64.0.0/10 traffic",
			TitleZH:   "本地代理 TUN 虚拟网卡正在抢占 Tailscale 100.64.0.0/10 路由",
			DetailEN:  fmt.Sprintf("Route table sends 100.64.0.0/10 or split-default traffic into %s instead of tailscale0.", owner),
			DetailZH:  fmt.Sprintf("路由表将 100.64.0.0/10 或全局分流路由导入了代理网卡 %s，导致组网节点丢包或回环超时。", owner),
			Evidence:  fmt.Sprintf("100.64.0.0/10 -> dev %s", owner),
			FixTarget: "mihomo",
		})
	} else {
		for _, r := range routes {
			if r.Dest == "100.64.0.0/10" && r.Device != "" {
				env.TailscaleRouteOwner = r.Device
				break
			}
		}
	}
}

func checkWSL2Resolv(env *model.EnvProfile, issues *[]model.ConflictIssue) {
	if !env.IsWSL2 || len(env.ResolvNameservers) == 0 {
		return
	}
	hasMagicDNS := false
	for _, ns := range env.ResolvNameservers {
		if ns == "100.100.100.100" {
			hasMagicDNS = true
		}
	}
	if !hasMagicDNS && env.DetectedProxy != "" {
		*issues = append(*issues, model.ConflictIssue{
			Code:      "CNF003",
			Severity:  model.SevWarning,
			Category:  "wsl2",
			TitleEN:   "WSL2 /etc/resolv.conf lacks Tailscale MagicDNS (100.100.100.100)",
			TitleZH:   "WSL2 /etc/resolv.conf 未包含 Tailscale MagicDNS（100.100.100.100）",
			DetailEN:  "WSL2 auto-generated DNS combined with a host proxy often drops *.ts.net lookups or routes them to Fake-IP.",
			DetailZH:  "WSL2 自动生成的 DNS 叠加宿主机代理时，容易导致 *.ts.net 解析失败或被劫持到 Fake-IP。",
			Evidence:  "nameservers=" + strings.Join(env.ResolvNameservers, ","),
			FixTarget: "wsl2",
		})
	}
}

func buildDemoConflictReport() model.ConflictReport {
	env := model.EnvProfile{
		OS:                  "linux (WSL2)",
		IsWSL2:              true,
		DetectedProxy:       "Mihomo / Clash Meta TUN (198.18.0.1/16)",
		FakeIPActive:        true,
		ResolvNameservers:   []string{"198.18.0.2", "10.255.255.254"},
		TailscaleRouteOwner: "Meta (hijacked)",
	}
	mtu := model.MTUResult{
		Target:         "100.64.0.21",
		Interface:      "eth0",
		InterfaceMTU:   1500,
		PathMTU:        1360,
		Blackhole:      true,
		RecommendedMTU: 1360,
		Note:           "MTU mismatch on eth0 (1500 > safe path 1360): double WireGuard+TUN encapsulation drops large SSH/git packets.",
	}
	issues := []model.ConflictIssue{
		{
			Code:      "CNF001",
			Severity:  model.SevCritical,
			Category:  "fake-ip",
			TitleEN:   "Local proxy Fake-IP (198.18.0.0/15) is hijacking SSH & *.ts.net",
			TitleZH:   "代理 Fake-IP（198.18.0.0/15）正在劫持 SSH 与 *.ts.net 解析",
			DetailEN:  "singapore-edge-ssh.tailnet.ts.net resolved to 198.18.0.47, causing 'Connection closed by 198.18.0.47 port 22'.",
			DetailZH:  "singapore-edge-ssh.tailnet.ts.net 被解析到 198.18.0.47，直接导致 SSH 报 Connection closed by 198.18.0.47 port 22。",
			Evidence:  "singapore-edge-ssh.tailnet.ts.net -> 198.18.0.47 (RFC 2544 Fake-IP)",
			FixTarget: "mihomo",
		},
		{
			Code:      "CNF002",
			Severity:  model.SevCritical,
			Category:  "route",
			TitleEN:   "Mihomo TUN adapter hijacks 100.64.0.0/10 CGNAT route",
			TitleZH:   "Mihomo TUN 虚拟网卡抢占了 100.64.0.0/10 组网路由",
			DetailEN:  "Split-default route 0.0.0.0/1 dev Meta swallows Tailscale packets before tailscale0 sees them.",
			DetailZH:  "0.0.0.0/1 dev Meta 优先级高于 tailscale0，导致 100.64/10 流量被错误吸入本地代理 TUN。",
			Evidence:  "0.0.0.0/1 dev Meta (missing route-exclude-address: 100.64.0.0/10)",
			FixTarget: "mihomo",
		},
		{
			Code:      "CNF003",
			Severity:  model.SevWarning,
			Category:  "wsl2",
			TitleEN:   "WSL2 /etc/resolv.conf overwritten by Fake-IP DNS (missing 100.100.100.100)",
			TitleZH:   "WSL2 /etc/resolv.conf 丢失 MagicDNS（100.100.100.100）",
			DetailEN:  "Current nameservers [198.18.0.2, 10.255.255.254] bypass Tailscale MagicDNS.",
			DetailZH:  "当前 DNS [198.18.0.2, 10.255.255.254] 绕过了 Tailscale MagicDNS，建议启用 mirrored 模式或固定 resolv.conf。",
			Evidence:  "/etc/resolv.conf -> nameserver 198.18.0.2",
			FixTarget: "wsl2",
		},
		{
			Code:      "CNF004",
			Severity:  model.SevWarning,
			Category:  "mtu",
			TitleEN:   "MTU fragmentation blackhole detected (1500 -> 1360)",
			TitleZH:   "检测到 MTU 分片黑洞（1500 -> 1360，git push / scp 易卡死）",
			DetailEN:  mtu.Note,
			DetailZH:  "eth0 接口 MTU=1500 超过双层隧道安全载荷 1360，大包触发静默丢弃，需钳制至 1360。",
			Evidence:  "DF-bit probe: 1472B drop, 1332B+28B=1360B pass",
			FixTarget: "mtu",
		},
	}
	return model.ConflictReport{
		Env:    env,
		MTU:    mtu,
		Issues: issues,
		Fixes:  BuildFixSnippets(env, mtu),
	}
}
