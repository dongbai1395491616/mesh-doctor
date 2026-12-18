// Package conflict detects Fake-IP, TUN routing, WSL2 DNS, and MTU blackhole interference.
package conflict

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/dongbai1395491616/mesh-doctor/internal/model"
)

// DetectPrimaryInterfaceMTU inspects local interfaces preferring tailscale0, wg0, or eth0.
func DetectPrimaryInterfaceMTU(preferred string) (string, int) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "eth0", 1500
	}
	if preferred != "" {
		for _, iface := range ifaces {
			if iface.Name == preferred {
				return iface.Name, iface.MTU
			}
		}
	}
	for _, want := range []string{"tailscale0", "Tailscale", "wg0", "eth0", "en0"} {
		for _, iface := range ifaces {
			if iface.Name == want && (iface.Flags&net.FlagUp) != 0 {
				return iface.Name, iface.MTU
			}
		}
	}
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) != 0 && (iface.Flags&net.FlagLoopback) == 0 && iface.MTU > 0 {
			return iface.Name, iface.MTU
		}
	}
	return "eth0", 1500
}

// ProbePathMTU runs a DF-bit binary search to detect Path MTU blackholes toward target.
func ProbePathMTU(ctx context.Context, target, ifaceName string) model.MTUResult {
	ifName, ifaceMTU := DetectPrimaryInterfaceMTU(ifaceName)
	if target == "" {
		return EvaluateMTU(ifName, ifaceMTU, ifaceMTU, "local")
	}

	low, high := 1200, 1472
	if !pingDF(ctx, target, low) {
		return model.MTUResult{
			Target:         target,
			Interface:      ifName,
			InterfaceMTU:   ifaceMTU,
			PathMTU:        0,
			Blackhole:      false,
			RecommendedMTU: 1280,
			Note:           "ICMP DF probe timed out (target may block ICMP); clamp MTU to 1280-1360 if SSH/git stalls.",
		}
	}
	best := low
	for low <= high {
		mid := (low + high) / 2
		if pingDF(ctx, target, mid) {
			best = mid
			low = mid + 1
		} else {
			high = mid - 1
		}
	}
	return EvaluateMTU(ifName, ifaceMTU, best+28, target)
}

// EvaluateMTU decides whether an interface MTU vs discovered Path MTU risks fragmentation blackholes.
func EvaluateMTU(ifaceName string, ifaceMTU, pathMTU int, target string) model.MTUResult {
	blackhole := pathMTU > 0 && (ifaceMTU > pathMTU || pathMTU < 1360)
	recommended := 1360
	if pathMTU > 0 && pathMTU < recommended {
		recommended = pathMTU
	}
	if recommended < 1280 {
		recommended = 1280
	}
	note := fmt.Sprintf("Interface %s MTU=%d matches path MTU=%d cleanly.", ifaceName, ifaceMTU, pathMTU)
	if blackhole {
		note = fmt.Sprintf(
			"MTU mismatch detected on %s (interface=%d > safe path=%d): large SSH/TLS/git packets may stall.",
			ifaceName, ifaceMTU, pathMTU,
		)
	}
	return model.MTUResult{
		Target:         target,
		Interface:      ifaceName,
		InterfaceMTU:   ifaceMTU,
		PathMTU:        pathMTU,
		Blackhole:      blackhole,
		RecommendedMTU: recommended,
		Note:           note,
	}
}

func pingDF(ctx context.Context, target string, payload int) bool {
	pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(pctx, "ping", "-n", "1", "-w", "1000", "-f", "-l", fmt.Sprintf("%d", payload), target)
	} else {
		cmd = exec.CommandContext(pctx, "ping", "-c", "1", "-W", "1", "-M", "do", "-s", fmt.Sprintf("%d", payload), target)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false
	}
	low := strings.ToLower(string(out))
	return !strings.Contains(low, "frag needed") && !strings.Contains(low, "needs to be fragmented")
}
