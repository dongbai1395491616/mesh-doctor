package collector

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/dongbai1395491616/mesh-doctor/internal/model"
)

// CollectWireGuard gathers peers from `wg show all dump` if WireGuard is installed.
func CollectWireGuard(ctx context.Context) ([]model.PeerNode, error) {
	bin, err := exec.LookPath("wg")
	if err != nil {
		return nil, fmt.Errorf("wg binary not found")
	}
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(tctx, bin, "show", "all", "dump").Output()
	if err != nil {
		return nil, fmt.Errorf("wg show all dump failed: %w", err)
	}
	return ParseWGShowDump(string(raw), time.Now()), nil
}

// ParseWGShowDump parses tab-separated `wg show all dump` output without retaining private keys.
func ParseWGShowDump(raw string, now time.Time) []model.PeerNode {
	var peers []model.PeerNode
	idx := 0
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 9 {
			continue
		}
		idx++
		iface := fields[0]
		pubKey := fields[1]
		endpoint := fields[3]
		allowedIPs := fields[4]
		hsUnix, _ := strconv.ParseInt(fields[5], 10, 64)
		rxBytes, _ := strconv.ParseInt(fields[6], 10, 64)
		txBytes, _ := strconv.ParseInt(fields[7], 10, 64)

		hsAge := int64(-1)
		online := false
		if hsUnix > 0 {
			hsAge = now.Unix() - hsUnix
			if hsAge < 0 {
				hsAge = 0
			}
			online = hsAge <= 180
		}

		meshIP := firstAllowedHostIP(allowedIPs)
		shortKey := pubKey
		if len(shortKey) > 8 {
			shortKey = shortKey[:8]
		}
		mode := model.LinkOffline
		if online {
			mode = model.LinkDirect
		}
		if endpoint == "(none)" {
			endpoint = ""
		}

		peers = append(peers, model.PeerNode{
			ID:               fmt.Sprintf("wg-%s-%d", iface, idx),
			Name:             fmt.Sprintf("%s-peer-%s", iface, shortKey),
			Provider:         "wireguard",
			MeshIP:           meshIP,
			OS:               "wireguard",
			Online:           online,
			Active:           online,
			LinkMode:         mode,
			DirectAddr:       endpoint,
			RxBytes:          rxBytes,
			TxBytes:          txBytes,
			LastHandshakeSec: hsAge,
		})
	}
	return peers
}

func firstAllowedHostIP(allowed string) string {
	for _, part := range strings.Split(allowed, ",") {
		cidr := strings.TrimSpace(part)
		if cidr == "" || strings.HasPrefix(cidr, "0.0.0.0/0") || strings.HasPrefix(cidr, "::/0") {
			continue
		}
		ip, _, _ := strings.Cut(cidr, "/")
		if ip != "" {
			return ip
		}
	}
	return ""
}
