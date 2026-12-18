package collector

import (
	"context"
	"time"

	"github.com/dongbai1395491616/mesh-doctor/internal/model"
)

// BuildDemoSnapshot returns a realistic multi-cloud + Homelab + WSL2 scenario for --demo mode.
func BuildDemoSnapshot() *model.MeshSnapshot {
	now := time.Now()
	return &model.MeshSnapshot{
		CollectedAt: now,
		DemoMode:    true,
		Sources:     []string{"demo:tailscale", "demo:wireguard"},
		Self: model.PeerNode{
			ID:        "self-wsl2",
			Name:      "dev-win11-wsl2",
			DNSName:   "dev-win11-wsl2.tailnet.ts.net",
			Provider:  "tailscale",
			MeshIP:    "100.64.0.10",
			LANIP:     "192.168.1.42",
			OS:        "linux (WSL2)",
			Online:    true,
			Active:    true,
			LinkMode:  model.LinkDirect,
			IsSelf:    true,
			IsWSLHint: true,
			Region:    "CN-East",
		},
		NAT: model.NATProfile{
			UDP:                   true,
			IPv4:                  true,
			IPv6:                  false,
			MappingVariesByDestIP: true,
			HairPinning:           false,
			PreferredDERP:         901,
			PreferredDERPName:     "CN-SH Private DERP",
			GlobalV4:              "203.0.113.42:51820",
		},
		DERPRegions: []model.DERPRegion{
			{ID: 901, Code: "cn-sh", Name: "CN-SH Private DERP (Aliyun)", LatencyMs: 12.4, Preferred: true, Custom: true},
			{ID: 20, Code: "hkg", Name: "Hong Kong (Official)", LatencyMs: 42.8},
			{ID: 8, Code: "tok", Name: "Tokyo (Official)", LatencyMs: 74.5},
			{ID: 9, Code: "sin", Name: "Singapore (Official)", LatencyMs: 91.2},
			{ID: 12, Code: "sfo", Name: "San Francisco (Official)", LatencyMs: 218.6},
			{ID: 4, Code: "fra", Name: "Frankfurt (Official)", LatencyMs: 245.1},
		},
		Peers: []model.PeerNode{
			{
				ID: "p1", Name: "homelab-pve-nas", DNSName: "homelab-pve-nas.tailnet.ts.net",
				Provider: "tailscale", MeshIP: "100.64.0.12", LANIP: "192.168.1.10",
				OS: "linux", Online: true, Active: true, LinkMode: model.LinkDirect,
				DirectAddr: "192.168.1.10:41641", LatencyMs: 1.8, RxBytes: 482091200, TxBytes: 129843100,
				LastHandshakeSec: 12, Region: "Home LAN",
			},
			{
				ID: "p2", Name: "shanghai-ecs-derp", DNSName: "shanghai-ecs-derp.tailnet.ts.net",
				Provider: "tailscale", MeshIP: "100.64.0.21", OS: "linux",
				Online: true, Active: true, LinkMode: model.LinkDirect,
				DirectAddr: "118.25.0.21:41641", LatencyMs: 11.4, RxBytes: 98210440, TxBytes: 44120800,
				LastHandshakeSec: 8, Region: "Aliyun CN-SH", Tags: []string{"tag:derp"},
			},
			{
				ID: "p3", Name: "tokyo-gpu-a100", DNSName: "tokyo-gpu-a100.tailnet.ts.net",
				Provider: "tailscale", MeshIP: "100.64.0.45", OS: "linux",
				Online: true, Active: true, LinkMode: model.LinkDERP,
				Relay: "sfo", LatencyMs: 318.6, RxBytes: 61029300, TxBytes: 18421000,
				LastHandshakeSec: 21, Region: "AWS Tokyo",
			},
			{
				ID: "p4", Name: "frankfurt-wg-gw", DNSName: "frankfurt-wg-gw.wg.local",
				Provider: "wireguard", MeshIP: "10.200.0.1", OS: "wireguard",
				Online: true, Active: true, LinkMode: model.LinkDirect,
				DirectAddr: "198.51.100.14:51820", LatencyMs: 164.2, RxBytes: 24019200, TxBytes: 11092400,
				LastHandshakeSec: 34, Region: "Hetzner EU-DE",
			},
			{
				ID: "p5", Name: "lab-win11-wsl2", DNSName: "lab-win11-wsl2.tailnet.ts.net",
				Provider: "tailscale", MeshIP: "100.64.0.58", LANIP: "192.168.1.88",
				OS: "linux", Online: true, Active: false, LinkMode: model.LinkDirect,
				DirectAddr: "192.168.1.88:41641", LatencyMs: 3.1, LastHandshakeSec: 95,
				IsWSLHint: true, Region: "Lab LAN",
			},
			{
				ID: "p6", Name: "gpu-rig-dorm", DNSName: "gpu-rig-dorm.tailnet.ts.net",
				Provider: "tailscale", MeshIP: "100.64.0.63", LANIP: "192.168.1.120",
				OS: "linux", Online: false, Active: false, LinkMode: model.LinkOffline,
				LastSeen: now.Add(-18 * time.Minute).Format(time.RFC3339), LastHandshakeSec: 1080,
				Region: "Dorm LAN",
			},
			{
				ID: "p7", Name: "backup-pi4-rack", DNSName: "backup-pi4-rack.tailnet.ts.net",
				Provider: "tailscale", MeshIP: "100.64.0.77", LANIP: "192.168.1.150",
				OS: "linux", Online: false, Active: false, LinkMode: model.LinkOffline,
				LastSeen: now.Add(-14 * time.Hour).Format(time.RFC3339), LastHandshakeSec: 50400,
				Region: "Home Rack",
			},
			{
				ID: "p8", Name: "singapore-edge-ssh", DNSName: "singapore-edge-ssh.tailnet.ts.net",
				Provider: "tailscale", MeshIP: "100.64.0.89", OS: "linux",
				Online: true, Active: false, LinkMode: model.LinkHijacked,
				Relay: "sin", LatencyMs: 92.4, LastHandshakeSec: 45,
				Region: "SG Cloud",
			},
		},
	}
}

// CollectLive merges Tailscale and WireGuard local snapshots gracefully.
func CollectLive(ctx context.Context) *model.MeshSnapshot {
	snap, err := CollectTailscale(ctx)
	if err != nil {
		snap = &model.MeshSnapshot{
			CollectedAt: time.Now(),
			Self:        model.PeerNode{Name: "localhost", OS: "linux", Online: true, IsSelf: true, LinkMode: model.LinkDirect},
			Peers:       make([]model.PeerNode, 0),
			DERPRegions: make([]model.DERPRegion, 0),
			Sources:     []string{"tailscale:unavailable"},
		}
	}
	if wgPeers, wgErr := CollectWireGuard(ctx); wgErr == nil && len(wgPeers) > 0 {
		snap.Peers = append(snap.Peers, wgPeers...)
		snap.Sources = append(snap.Sources, "wireguard:wg")
	}
	return snap
}
