package matrix

import (
	"context"
	"testing"

	"github.com/dongbai1395491616/mesh-doctor/internal/model"
)

func TestAnalyzeEmptyAndMixedPeers(t *testing.T) {
	empty := Analyze(context.Background(), &model.MeshSnapshot{}, false)
	if empty.TotalPeers != 0 || empty.HealthScore != 100 || empty.Grade != "A+" {
		t.Fatalf("unexpected empty matrix summary: %+v", empty)
	}

	snap := &model.MeshSnapshot{
		Peers: []model.PeerNode{
			{Name: "nas", Provider: "tailscale", MeshIP: "100.64.0.12", Online: true, LinkMode: model.LinkDirect, DirectAddr: "192.168.1.10:41641", LatencyMs: 2.0},
			{Name: "ecs", Provider: "tailscale", MeshIP: "100.64.0.21", Online: true, LinkMode: model.LinkDirect, DirectAddr: "118.25.0.21:41641", LatencyMs: 12.0},
			{Name: "tokyo", Provider: "tailscale", MeshIP: "100.64.0.45", Online: true, LinkMode: model.LinkDERP, Relay: "sfo", LatencyMs: 310.0},
			{Name: "sg-hijack", Provider: "tailscale", MeshIP: "100.64.0.89", Online: false, LinkMode: model.LinkHijacked, LatencyMs: 90.0},
			{Name: "pi4-off", Provider: "tailscale", MeshIP: "100.64.0.77", Online: false, LinkMode: model.LinkOffline},
		},
	}

	sum := Analyze(context.Background(), snap, false)
	if sum.TotalPeers != 5 || sum.DirectPeers != 2 || sum.DERPPeers != 1 || sum.HijackedPeers != 1 || sum.OfflinePeers != 1 {
		t.Fatalf("unexpected counts: %+v", sum)
	}
	if sum.P50LatencyMs != 12.0 || sum.P95LatencyMs != 310.0 {
		t.Fatalf("unexpected percentiles: p50=%.1f p95=%.1f", sum.P50LatencyMs, sum.P95LatencyMs)
	}
	// Rows must sort critical issues first: hijacked -> DERP -> offline -> direct
	if sum.Rows[0].PeerName != "sg-hijack" || sum.Rows[1].PeerName != "tokyo" || sum.Rows[2].PeerName != "pi4-off" {
		t.Fatalf("unexpected row ordering: %+v", sum.Rows)
	}
}

func TestScoreGrades(t *testing.T) {
	cases := map[int]string{98: "A+", 85: "A", 70: "B", 55: "C", 20: "D"}
	for score, want := range cases {
		if got := ScoreGrade(score); got != want {
			t.Fatalf("ScoreGrade(%d) = %q, want %q", score, got, want)
		}
	}
}
