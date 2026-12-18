// Package ui renders color-themed, CJK-aligned terminal reports and latency heatbars.
package ui

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/dongbai1395491616/mesh-doctor/internal/model"
)

// Theme defines ANSI escape sequences tuned for soft-light, dark, or monochrome terminals.
type Theme struct {
	Reset  string
	Bold   string
	Muted  string
	Brand  string
	OK     string
	Warn   string
	Crit   string
	Border string
}

// SelectTheme returns a terminal palette by name ("light", "latte", "dark", "mono").
func SelectTheme(name string) Theme {
	switch strings.ToLower(name) {
	case "mono", "none", "plain":
		return Theme{}
	case "dark", "tokyo-night":
		return Theme{
			Reset:  "\033[0m",
			Bold:   "\033[1m",
			Muted:  "\033[38;5;103m",
			Brand:  "\033[1;38;5;111m",
			OK:     "\033[1;38;5;114m",
			Warn:   "\033[1;38;5;221m",
			Crit:   "\033[1;38;5;203m",
			Border: "\033[38;5;60m",
		}
	default: // "light" / "latte" (Soft Alabaster / Catppuccin Latte friendly)
		return Theme{
			Reset:  "\033[0m",
			Bold:   "\033[1m",
			Muted:  "\033[38;5;244m",
			Brand:  "\033[1;38;5;26m",
			OK:     "\033[1;38;5;29m",
			Warn:   "\033[1;38;5;130m",
			Crit:   "\033[1;38;5;160m",
			Border: "\033[38;5;248m",
		}
	}
}

// RenderDoctor formats the complete mesh-doctor diagnostic report for terminal output.
func RenderDoctor(report model.DoctorReport, themeName, lang string) string {
	th := SelectTheme(themeName)
	var b strings.Builder

	modeTag := "LIVE"
	if report.DemoMode {
		modeTag = "DEMO"
	}
	title := fmt.Sprintf("mesh-doctor [%s] · Mesh & Proxy Diagnostic Suite", modeTag)
	if lang == "zh" {
		title = fmt.Sprintf("mesh-doctor [%s] · 全球异构组网与代理防冲突体检报告", modeTag)
	}

	b.WriteString(renderHeaderBox(th, title, report, lang))
	b.WriteString("\n")
	b.WriteString(RenderMatrix(report.Matrix, themeName, lang))
	b.WriteString("\n")
	b.WriteString(RenderConflicts(report.Conflicts, themeName, lang, false))
	b.WriteString("\n")
	b.WriteString(RenderProbes(report.Probes, themeName, lang))
	return b.String()
}

func renderHeaderBox(th Theme, title string, r model.DoctorReport, lang string) string {
	gradeColor := th.OK
	if r.OverallScore < 65 {
		gradeColor = th.Crit
	} else if r.OverallScore < 85 {
		gradeColor = th.Warn
	}

	var b strings.Builder
	b.WriteString(th.Border + "╭" + strings.Repeat("─", 90) + "╮" + th.Reset + "\n")
	b.WriteString(fmt.Sprintf("%s│%s %s%s%s\n", th.Border, th.Reset, th.Brand, title, th.Reset))
	if lang == "zh" {
		b.WriteString(fmt.Sprintf(
			"%s│%s 综合健康分: %s%d/100 [%s]%s  |  直连率: %s%.1f%%%s  |  延迟 P50/P95: %.1f / %.1f ms  |  冲突告警: %d\n",
			th.Border, th.Reset, gradeColor, r.OverallScore, r.OverallGrade, th.Reset,
			th.Brand, r.Matrix.DirectRatioPct, th.Reset,
			r.Matrix.P50LatencyMs, r.Matrix.P95LatencyMs, len(r.Conflicts.Issues),
		))
	} else {
		b.WriteString(fmt.Sprintf(
			"%s│%s Health Score: %s%d/100 [%s]%s  |  Direct Ratio: %s%.1f%%%s  |  RTT P50/P95: %.1f / %.1f ms  |  Conflicts: %d\n",
			th.Border, th.Reset, gradeColor, r.OverallScore, r.OverallGrade, th.Reset,
			th.Brand, r.Matrix.DirectRatioPct, th.Reset,
			r.Matrix.P50LatencyMs, r.Matrix.P95LatencyMs, len(r.Conflicts.Issues),
		))
	}
	b.WriteString(fmt.Sprintf(
		"%s│%s %sSelf: %s (%s)  |  Preferred DERP: %s  |  Sources: %s%s\n",
		th.Border, th.Reset, th.Muted,
		r.Snapshot.Self.Name, r.Snapshot.Self.MeshIP,
		emptyDash(r.Snapshot.NAT.PreferredDERPName),
		strings.Join(r.Snapshot.Sources, ", "), th.Reset,
	))
	b.WriteString(th.Border + "╰" + strings.Repeat("─", 90) + "╯" + th.Reset + "\n")
	return b.String()
}

// RenderMatrix renders the Direct vs DERP latency matrix with Unicode heatbars.
func RenderMatrix(m model.MatrixSummary, themeName, lang string) string {
	th := SelectTheme(themeName)
	var b strings.Builder

	heading := "1. Full-Mesh Topology Matrix (Direct vs DERP)"
	if lang == "zh" {
		heading = "1. 全链路拓扑矩阵（Direct 直连 vs DERP 中继）"
	}
	b.WriteString(th.Brand + "▸ " + heading + th.Reset + "\n")
	b.WriteString(fmt.Sprintf(
		"  %sTotal: %d  |  Direct: %d  |  DERP: %d  |  Offline: %d  |  Hijacked: %d  |  Direct Ratio: %.1f%%%s\n",
		th.Muted, m.TotalPeers, m.DirectPeers, m.DERPPeers, m.OfflinePeers, m.HijackedPeers, m.DirectRatioPct, th.Reset,
	))

	if len(m.Rows) == 0 {
		b.WriteString("  (no peers discovered — run with --demo to preview multi-cloud topology)\n")
		return b.String()
	}

	b.WriteString(th.Border + "  " + strings.Repeat("─", 88) + th.Reset + "\n")
	b.WriteString(fmt.Sprintf("  %-20s %-10s %-15s %-26s %s\n", "PEER", "PROVIDER", "MESH IP", "PATH", "RTT / HEATBAR"))
	b.WriteString(th.Border + "  " + strings.Repeat("─", 88) + th.Reset + "\n")

	for _, row := range m.Rows {
		c := linkColor(th, row.LinkMode)
		bar := latencyBar(row.LatencyMs, row.LinkMode)
		rttText := "       -"
		if row.LatencyMs > 0 {
			rttText = fmt.Sprintf("%6.1fms", row.LatencyMs)
		}
		b.WriteString(fmt.Sprintf(
			"  %-20s %-10s %-15s %s%-26s%s %s %s\n",
			trimCols(row.PeerName, 20),
			trimCols(row.Provider, 10),
			trimCols(emptyDash(row.MeshIP), 15),
			c, trimCols(row.PathDetail, 26), th.Reset,
			rttText, bar,
		))
	}
	return b.String()
}

// RenderConflicts renders Proxy / Fake-IP / TUN / WSL2 / MTU findings and optional fix snippets.
func RenderConflicts(rep model.ConflictReport, themeName, lang string, includeFixes bool) string {
	th := SelectTheme(themeName)
	var b strings.Builder

	heading := "2. Proxy / WSL2 / Route / MTU Conflict Diagnostics"
	if lang == "zh" {
		heading = "2. WSL2 / 本地代理（Fake-IP · TUN）与 MTU 防冲突诊断"
	}
	b.WriteString(th.Brand + "▸ " + heading + th.Reset + "\n")
	b.WriteString(fmt.Sprintf(
		"  %sOS: %s (WSL2=%t)  |  Proxy: %s  |  MTU: %s (%d -> path %d, rec %d)%s\n",
		th.Muted, rep.Env.OS, rep.Env.IsWSL2, emptyDash(rep.Env.DetectedProxy),
		rep.MTU.Interface, rep.MTU.InterfaceMTU, rep.MTU.PathMTU, rep.MTU.RecommendedMTU, th.Reset,
	))

	if len(rep.Issues) == 0 {
		msg := "No Fake-IP, TUN routing, WSL2 DNS, or MTU blackhole conflicts detected."
		if lang == "zh" {
			msg = "未检测到 Fake-IP 劫持、TUN 抢占 100.64/10、WSL2 DNS 或 MTU 黑洞冲突。"
		}
		b.WriteString("  " + th.OK + "✓ " + msg + th.Reset + "\n")
	} else {
		for _, iss := range rep.Issues {
			sc := sevColor(th, iss.Severity)
			title := iss.TitleEN
			detail := iss.DetailEN
			if lang == "zh" {
				title = iss.TitleZH
				detail = iss.DetailZH
			}
			b.WriteString(fmt.Sprintf("  %s[%s %s]%s %s\n", sc, iss.Code, strings.ToUpper(string(iss.Severity)), th.Reset, title))
			b.WriteString(fmt.Sprintf("    %s%s%s\n", th.Muted, detail, th.Reset))
			b.WriteString(fmt.Sprintf("    %sEvidence: %s%s\n", th.Muted, iss.Evidence, th.Reset))
		}
	}

	if includeFixes && len(rep.Fixes) > 0 {
		b.WriteString("\n" + th.Brand + "▸ Ready-to-Paste Fix Snippets" + th.Reset + "\n")
		for _, fx := range rep.Fixes {
			ft := fx.TitleEN
			if lang == "zh" {
				ft = fx.TitleZH
			}
			b.WriteString(fmt.Sprintf("\n  %s[%s]%s %s\n", th.Bold, fx.Tool, th.Reset, ft))
			for _, ln := range strings.Split(strings.TrimRight(fx.Code, "\n"), "\n") {
				b.WriteString("    " + ln + "\n")
			}
		}
	}
	return b.String()
}

// RenderProbes renders precise offline / degraded node root-cause classifications.
func RenderProbes(probes []model.ProbeResult, themeName, lang string) string {
	th := SelectTheme(themeName)
	var b strings.Builder

	heading := "3. Peer Reachability & Offline Root-Cause Classification"
	if lang == "zh" {
		heading = "3. 节点离线与异常精准定性（宿主机关机 / WSL2 休眠 / 外网断内网活）"
	}
	b.WriteString(th.Brand + "▸ " + heading + th.Reset + "\n")
	if len(probes) == 0 {
		b.WriteString("  (no peers to probe)\n")
		return b.String()
	}

	for _, pr := range probes {
		sc := sevColor(th, pr.Severity)
		title := pr.TitleEN
		action := pr.ActionEN
		if lang == "zh" {
			title = pr.TitleZH
			action = pr.ActionZH
		}
		b.WriteString(fmt.Sprintf(
			"  %s%-24s%s %-19s %s\n",
			sc, string(pr.Reason), th.Reset, trimCols(pr.PeerName, 19), title,
		))
		if pr.Severity != model.SevOK {
			b.WriteString(fmt.Sprintf("    %sSignals: [%s]  |  Action: %s%s\n",
				th.Muted, strings.Join(pr.Signals, ", "), action, th.Reset))
		}
	}
	return b.String()
}

// RenderDERPPlan formats generated private DERP deployment artifacts.
func RenderDERPPlan(plan model.DERPPlan, themeName, lang string) string {
	th := SelectTheme(themeName)
	var b strings.Builder
	heading := fmt.Sprintf("Private Authenticated DERP Plan — %s (Region %d / %s)", plan.Host, plan.RegionID, plan.RegionCode)
	if lang == "zh" {
		heading = fmt.Sprintf("私有鉴权 DERP 部署方案 — %s（Region %d / %s）", plan.Host, plan.RegionID, plan.RegionCode)
	}
	b.WriteString(th.Brand + "▸ " + heading + th.Reset + "\n\n")
	b.WriteString(th.Bold + "--- docker-compose.yml ---" + th.Reset + "\n" + plan.DockerComposeYML + "\n")
	b.WriteString(th.Bold + "--- Tailscale ACL derpMap JSON ---" + th.Reset + "\n" + plan.TailscaleACLJSON + "\n")
	b.WriteString(th.Bold + "--- Firewall Rules ---" + th.Reset + "\n" + plan.FirewallCommands + "\n")
	b.WriteString(th.OK + "Verify: " + th.Reset + plan.VerifyCommand + "\n")
	return b.String()
}

// RenderDERPVerify formats live HTTPS + RFC 5389 UDP STUN verification results.
func RenderDERPVerify(res model.DERPVerifyResult, themeName string) string {
	th := SelectTheme(themeName)
	var b strings.Builder
	b.WriteString(fmt.Sprintf("%s▸ Private DERP Verification (%s)%s\n", th.Brand, res.Host, th.Reset))
	if res.HTTPSOK {
		b.WriteString(fmt.Sprintf("  %s✓ HTTPS :%d%s  status=%d  rtt=%.1fms  cert=%s\n",
			th.OK, res.HTTPSPort, th.Reset, res.HTTPSStatus, res.HTTPSMs, emptyDash(res.TLSCommon)))
	} else {
		b.WriteString(fmt.Sprintf("  %s✗ HTTPS :%d%s  error=%s\n", th.Crit, res.HTTPSPort, th.Reset, res.HTTPSError))
	}
	if res.STUNOK {
		b.WriteString(fmt.Sprintf("  %s✓ STUN  :%d/udp%s  rtt=%.1fms  mapped=%s\n",
			th.OK, res.STUNPort, th.Reset, res.STUNMs, res.STUNMappedIP))
	} else {
		b.WriteString(fmt.Sprintf("  %s✗ STUN  :%d/udp%s  error=%s\n", th.Crit, res.STUNPort, th.Reset, res.STUNError))
	}
	return b.String()
}

func linkColor(th Theme, mode model.LinkMode) string {
	switch mode {
	case model.LinkDirect:
		return th.OK
	case model.LinkDERP:
		return th.Warn
	case model.LinkHijacked:
		return th.Crit
	default:
		return th.Muted
	}
}

func sevColor(th Theme, sev model.Severity) string {
	switch sev {
	case model.SevCritical:
		return th.Crit
	case model.SevWarning:
		return th.Warn
	case model.SevOK:
		return th.OK
	default:
		return th.Brand
	}
}

func latencyBar(ms float64, mode model.LinkMode) string {
	if mode == model.LinkOffline || mode == model.LinkHijacked || ms <= 0 {
		return "░░░░░░░░░░"
	}
	blocks := int(ms / 32.0)
	if blocks < 1 {
		blocks = 1
	}
	if blocks > 10 {
		blocks = 10
	}
	return strings.Repeat("█", blocks) + strings.Repeat("░", 10-blocks)
}

func trimCols(s string, maxW int) string {
	var b strings.Builder
	w := 0
	for _, r := range s {
		rw := 1
		if unicode.Is(unicode.Han, r) || r >= 0x1F300 {
			rw = 2
		}
		if w+rw > maxW {
			break
		}
		b.WriteRune(r)
		w += rw
	}
	return b.String()
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
