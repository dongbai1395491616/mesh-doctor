// Package matrix analyzes Direct vs DERP paths, RTT percentiles, and mesh health scoring.
package matrix

import (
	"context"
	"fmt"
	"math"
	"sort"
	"sync"

	"github.com/dongbai1395491616/mesh-doctor/internal/collector"
	"github.com/dongbai1395491616/mesh-doctor/internal/model"
)

// Analyze evaluates peer link quality and optionally runs live Tailscale pings.
func Analyze(ctx context.Context, snap *model.MeshSnapshot, livePing bool) model.MatrixSummary {
	peers := make([]model.PeerNode, len(snap.Peers))
	copy(peers, snap.Peers)

	if livePing && !snap.DemoMode {
		enrichWithLivePings(ctx, peers)
	}

	rows := make([]model.MatrixRow, 0, len(peers))
	var onlineRTTs []float64
	online, direct, derpCount, offline, hijacked := 0, 0, 0, 0, 0

	for _, p := range peers {
		row := buildMatrixRow(p)
		rows = append(rows, row)
		switch p.LinkMode {
		case model.LinkDirect:
			online++
			direct++
			if p.LatencyMs > 0 {
				onlineRTTs = append(onlineRTTs, p.LatencyMs)
			}
		case model.LinkDERP:
			online++
			derpCount++
			if p.LatencyMs > 0 {
				onlineRTTs = append(onlineRTTs, p.LatencyMs)
			}
		case model.LinkHijacked:
			hijacked++
		default:
			offline++
		}
	}

	sort.Slice(rows, func(i, j int) bool {
		if rowOrder(rows[i].LinkMode) != rowOrder(rows[j].LinkMode) {
			return rowOrder(rows[i].LinkMode) < rowOrder(rows[j].LinkMode)
		}
		return rows[i].LatencyMs > rows[j].LatencyMs
	})

	directRatio := 100.0
	if online > 0 {
		directRatio = round1(float64(direct) * 100.0 / float64(online))
	} else if len(peers) > 0 {
		directRatio = 0.0
	}

	p50, p95 := percentiles(onlineRTTs)
	score := computeMatrixScore(len(peers), direct, derpCount, offline, hijacked, p95)

	return model.MatrixSummary{
		TotalPeers:     len(peers),
		OnlinePeers:    online,
		DirectPeers:    direct,
		DERPPeers:      derpCount,
		OfflinePeers:   offline,
		HijackedPeers:  hijacked,
		DirectRatioPct: directRatio,
		P50LatencyMs:   p50,
		P95LatencyMs:   p95,
		HealthScore:    score,
		Grade:          ScoreGrade(score),
		Rows:           rows,
	}
}

func enrichWithLivePings(ctx context.Context, peers []model.PeerNode) {
	bin := collector.FindTailscaleBinary()
	if bin == "" {
		return
	}
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i := range peers {
		if peers[i].Provider != "tailscale" || !peers[i].Online || peers[i].MeshIP == "" {
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			mode, via, rtt, err := collector.PingTailscalePeer(ctx, bin, peers[idx].MeshIP)
			if err != nil {
				return
			}
			peers[idx].LinkMode = mode
			peers[idx].LatencyMs = rtt
			if mode == model.LinkDirect {
				peers[idx].DirectAddr = via
			} else if mode == model.LinkDERP {
				peers[idx].Relay = via
			}
		}(i)
	}
	wg.Wait()
}

func buildMatrixRow(p model.PeerNode) model.MatrixRow {
	row := model.MatrixRow{
		PeerName:  p.Name,
		Provider:  p.Provider,
		MeshIP:    p.MeshIP,
		OS:        p.OS,
		LinkMode:  p.LinkMode,
		LatencyMs: p.LatencyMs,
		Online:    p.Online,
		Region:    p.Region,
	}

	switch p.LinkMode {
	case model.LinkDirect:
		row.PathDetail = "DIRECT"
		if p.DirectAddr != "" {
			row.PathDetail = "DIRECT " + p.DirectAddr
		}
		row.Quality = latencyQuality(p.LatencyMs, false)
	case model.LinkDERP:
		relay := p.Relay
		if relay == "" {
			relay = "public"
		}
		row.PathDetail = fmt.Sprintf("DERP(%s)", relay)
		row.Quality = latencyQuality(p.LatencyMs, true)
		row.RecommendZH = "链路已退化为中继，建议部署区域私有 DERP 或放行 UDP 41641/3478 恢复直连。"
		row.RecommendEN = "Traffic fell back to DERP relay; deploy a regional private DERP or open UDP 41641/3478."
	case model.LinkHijacked:
		row.PathDetail = "FAKE-IP (198.18.x.x)"
		row.Quality = "critical"
		row.RecommendZH = "DNS/路由疑似被本地代理 Fake-IP 劫持，运行 mesh-doctor conflict 获取一键分流规则。"
		row.RecommendEN = "DNS/route hijacked by local proxy Fake-IP; run 'mesh-doctor conflict' for bypass snippets."
	default:
		row.PathDetail = "OFFLINE"
		row.Quality = "offline"
		row.RecommendZH = "节点离线，运行 mesh-doctor probe 区分宿主机关机 / WSL2 休眠 / 外网断内网活。"
		row.RecommendEN = "Peer offline; run 'mesh-doctor probe' to distinguish host off vs WSL2 sleep vs WAN drop."
	}
	return row
}

func rowOrder(m model.LinkMode) int {
	switch m {
	case model.LinkHijacked:
		return 0
	case model.LinkDERP:
		return 1
	case model.LinkOffline:
		return 2
	default:
		return 3
	}
}

func latencyQuality(ms float64, isDERP bool) string {
	if isDERP {
		if ms >= 200 {
			return "poor"
		}
		return "degraded"
	}
	if ms <= 0 {
		return "good"
	}
	if ms < 40 {
		return "excellent"
	}
	if ms < 120 {
		return "good"
	}
	return "fair"
}

func percentiles(vals []float64) (float64, float64) {
	if len(vals) == 0 {
		return 0, 0
	}
	sorted := make([]float64, len(vals))
	copy(sorted, vals)
	sort.Float64s(sorted)
	p50 := sorted[int(math.Floor(0.50*float64(len(sorted)-1)))]
	p95 := sorted[int(math.Ceil(0.95*float64(len(sorted)-1)))]
	return round1(p50), round1(p95)
}

func computeMatrixScore(total, direct, derpCount, offline, hijacked int, p95 float64) int {
	if total == 0 {
		return 100
	}
	penalty := derpCount*12 + offline*8 + hijacked*20
	if p95 > 250 {
		penalty += 10
	} else if p95 > 150 {
		penalty += 5
	}
	if direct == 0 && total > 0 {
		penalty += 15
	}
	score := 100 - penalty
	if score < 0 {
		return 0
	}
	return score
}

// ScoreGrade maps a 0-100 diagnostic health score to a letter grade.
func ScoreGrade(score int) string {
	switch {
	case score >= 92:
		return "A+"
	case score >= 80:
		return "A"
	case score >= 68:
		return "B"
	case score >= 50:
		return "C"
	default:
		return "D"
	}
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}
