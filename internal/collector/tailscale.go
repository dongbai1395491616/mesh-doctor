// Package collector gathers live Tailscale, WireGuard, and demo mesh snapshots.
package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dongbai1395491616/mesh-doctor/internal/model"
)

type tsStatusPayload struct {
	Self *tsPeerPayload            `json:"Self"`
	Peer map[string]*tsPeerPayload `json:"Peer"`
}

type tsPeerPayload struct {
	ID            string   `json:"ID"`
	HostName      string   `json:"HostName"`
	DNSName       string   `json:"DNSName"`
	OS            string   `json:"OS"`
	TailscaleIPs  []string `json:"TailscaleIPs"`
	Addrs         []string `json:"Addrs"`
	CurAddr       string   `json:"CurAddr"`
	Relay         string   `json:"Relay"`
	RxBytes       int64    `json:"RxBytes"`
	TxBytes       int64    `json:"TxBytes"`
	Online        bool     `json:"Online"`
	Active        bool     `json:"Active"`
	LastSeen      string   `json:"LastSeen"`
	LastHandshake string   `json:"LastHandshake"`
	Tags          []string `json:"Tags"`
}

type tsNetcheckPayload struct {
	UDP                   bool               `json:"UDP"`
	IPv4                  bool               `json:"IPv4"`
	IPv6                  bool               `json:"IPv6"`
	MappingVariesByDestIP bool               `json:"MappingVariesByDestIP"`
	HairPinning           bool               `json:"HairPinning"`
	PreferredDERP         int                `json:"PreferredDERP"`
	GlobalV4              string             `json:"GlobalV4"`
	RegionLatency         map[string]float64 `json:"RegionLatency"`
}

var (
	pingViaDERPRe   = regexp.MustCompile(`via DERP\(([^)]+)\) in ([0-9.]+)\s*(ms|µs|us|s)`)
	pingViaDirectRe = regexp.MustCompile(`via ([0-9a-fA-F.:[\]]+:[0-9]+) in ([0-9.]+)\s*(ms|µs|us|s)`)
)

// FindTailscaleBinary locates tailscale natively or via WSL2 Windows interop.
func FindTailscaleBinary() string {
	candidates := []string{
		"tailscale",
		"tailscale.exe",
		"/mnt/c/Program Files/Tailscale/tailscale.exe",
	}
	for _, bin := range candidates {
		if strings.HasPrefix(bin, "/") {
			if _, err := os.Stat(bin); err == nil {
				return bin
			}
			continue
		}
		if path, err := exec.LookPath(bin); err == nil {
			return path
		}
	}
	return ""
}

// CollectTailscale queries tailscale status and netcheck from the local node.
func CollectTailscale(ctx context.Context) (*model.MeshSnapshot, error) {
	bin := FindTailscaleBinary()
	if bin == "" {
		return nil, fmt.Errorf("tailscale binary not found in PATH or WSL interop")
	}

	tctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	statusRaw, err := exec.CommandContext(tctx, bin, "status", "--json").Output()
	if err != nil {
		return nil, fmt.Errorf("tailscale status --json failed: %w", err)
	}

	snap, err := ParseTailscaleStatusJSON(statusRaw)
	if err != nil {
		return nil, err
	}
	snap.Sources = append(snap.Sources, "tailscale:"+bin)

	nctx, ncancel := context.WithTimeout(ctx, 8*time.Second)
	defer ncancel()
	if ncRaw, ncErr := exec.CommandContext(nctx, bin, "netcheck", "--format=json").Output(); ncErr == nil {
		nat, regions := ParseTailscaleNetcheckJSON(ncRaw)
		snap.NAT = nat
		snap.DERPRegions = regions
	}
	return snap, nil
}

// ParseTailscaleStatusJSON decodes `tailscale status --json` into a MeshSnapshot.
func ParseTailscaleStatusJSON(raw []byte) (*model.MeshSnapshot, error) {
	var payload tsStatusPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("parse tailscale status: %w", err)
	}
	snap := &model.MeshSnapshot{
		CollectedAt: time.Now(),
		Peers:       make([]model.PeerNode, 0, len(payload.Peer)),
		DERPRegions: make([]model.DERPRegion, 0),
		Sources:     make([]string, 0),
	}
	if payload.Self != nil {
		snap.Self = convertTSPeer(payload.Self, true)
	}
	for _, p := range payload.Peer {
		if p == nil {
			continue
		}
		snap.Peers = append(snap.Peers, convertTSPeer(p, false))
	}
	sort.Slice(snap.Peers, func(i, j int) bool {
		return snap.Peers[i].Name < snap.Peers[j].Name
	})
	return snap, nil
}

func convertTSPeer(p *tsPeerPayload, isSelf bool) model.PeerNode {
	meshIP := ""
	if len(p.TailscaleIPs) > 0 {
		meshIP = p.TailscaleIPs[0]
	}
	lanIP := extractPrivateLANIP(p.Addrs)
	mode := model.LinkOffline
	if p.Online || isSelf {
		if p.CurAddr != "" {
			mode = model.LinkDirect
		} else if p.Relay != "" {
			mode = model.LinkDERP
		} else {
			mode = model.LinkDirect
		}
	}
	name := p.HostName
	if name == "" {
		name = strings.TrimSuffix(strings.Split(p.DNSName, ".")[0], ".")
	}
	lowName := strings.ToLower(name + " " + p.DNSName)
	return model.PeerNode{
		ID:               p.ID,
		Name:             name,
		DNSName:          strings.TrimSuffix(p.DNSName, "."),
		Provider:         "tailscale",
		MeshIP:           meshIP,
		LANIP:            lanIP,
		OS:               p.OS,
		Online:           p.Online || isSelf,
		Active:           p.Active,
		LinkMode:         mode,
		DirectAddr:       p.CurAddr,
		Relay:            p.Relay,
		RxBytes:          p.RxBytes,
		TxBytes:          p.TxBytes,
		LastSeen:         p.LastSeen,
		LastHandshakeSec: parseHandshakeAge(p.LastHandshake),
		IsSelf:           isSelf,
		IsWSLHint:        strings.Contains(lowName, "wsl") || strings.Contains(lowName, "ubuntu"),
		Tags:             p.Tags,
	}
}

func extractPrivateLANIP(addrs []string) string {
	for _, raw := range addrs {
		host, _, err := net.SplitHostPort(raw)
		if err != nil {
			host = raw
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.To4() == nil {
			continue
		}
		if ip.IsPrivate() && !isCGNAT(ip) {
			return ip.String()
		}
	}
	return ""
}

func isCGNAT(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
}

func parseHandshakeAge(ts string) int64 {
	if ts == "" || strings.HasPrefix(ts, "0001-") {
		return -1
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return -1
	}
	age := int64(time.Since(t).Seconds())
	if age < 0 {
		return 0
	}
	return age
}

// ParseTailscaleNetcheckJSON decodes `tailscale netcheck --format=json` into NAT and DERP data.
func ParseTailscaleNetcheckJSON(raw []byte) (model.NATProfile, []model.DERPRegion) {
	var nc tsNetcheckPayload
	if err := json.Unmarshal(raw, &nc); err != nil {
		return model.NATProfile{}, nil
	}
	nat := model.NATProfile{
		UDP:                   nc.UDP,
		IPv4:                  nc.IPv4,
		IPv6:                  nc.IPv6,
		MappingVariesByDestIP: nc.MappingVariesByDestIP,
		HairPinning:           nc.HairPinning,
		PreferredDERP:         nc.PreferredDERP,
		PreferredDERPName:     fmt.Sprintf("region-%d", nc.PreferredDERP),
		GlobalV4:              nc.GlobalV4,
	}
	regions := make([]model.DERPRegion, 0, len(nc.RegionLatency))
	for k, sec := range nc.RegionLatency {
		id, err := strconv.Atoi(k)
		if err != nil {
			continue
		}
		ms := sec * 1000.0
		if ms > 10000 {
			ms = sec / 1e6
		}
		regions = append(regions, model.DERPRegion{
			ID:        id,
			Code:      fmt.Sprintf("derp-%d", id),
			Name:      fmt.Sprintf("DERP Region %d", id),
			LatencyMs: round1(ms),
			Preferred: id == nc.PreferredDERP,
			Custom:    id >= 900,
		})
	}
	sort.Slice(regions, func(i, j int) bool {
		return regions[i].LatencyMs < regions[j].LatencyMs
	})
	return nat, regions
}

// PingTailscalePeer runs `tailscale ping` to determine live Direct vs DERP RTT.
func PingTailscalePeer(ctx context.Context, bin, target string) (model.LinkMode, string, float64, error) {
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(pctx, bin, "ping", "--c=2", "--timeout=3s", target).CombinedOutput()
	mode, via, rtt, ok := ParseTailscalePingOutput(string(out))
	if !ok {
		if err != nil {
			return model.LinkOffline, "", 0, err
		}
		return model.LinkOffline, "", 0, fmt.Errorf("no pong response from %s", target)
	}
	return mode, via, rtt, nil
}

// ParseTailscalePingOutput parses `tailscale ping` stdout lines for direct/DERP path and RTT.
func ParseTailscalePingOutput(output string) (model.LinkMode, string, float64, bool) {
	var mode model.LinkMode
	var via string
	var rtt float64
	found := false

	for _, line := range strings.Split(output, "\n") {
		if m := pingViaDirectRe.FindStringSubmatch(line); m != nil {
			mode = model.LinkDirect
			via = m[1]
			rtt = convertDurationToMs(m[2], m[3])
			found = true
		} else if m := pingViaDERPRe.FindStringSubmatch(line); m != nil {
			mode = model.LinkDERP
			via = m[1]
			rtt = convertDurationToMs(m[2], m[3])
			found = true
		}
	}
	return mode, via, round1(rtt), found
}

func convertDurationToMs(valStr, unit string) float64 {
	v, err := strconv.ParseFloat(valStr, 64)
	if err != nil {
		return 0
	}
	switch unit {
	case "s":
		return v * 1000.0
	case "µs", "us":
		return v / 1000.0
	default:
		return v
	}
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10.0
}
