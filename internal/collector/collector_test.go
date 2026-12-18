package collector

import (
	"testing"
	"time"

	"github.com/dongbai1395491616/mesh-doctor/internal/model"
)

func TestParseTailscaleStatusAndNetcheck(t *testing.T) {
	statusJSON := []byte(`{
		"Self": {"ID": "self1", "HostName": "win11-wsl", "DNSName": "win11-wsl.tail.ts.net.", "OS": "linux", "TailscaleIPs": ["100.64.0.10"], "Online": true},
		"Peer": {
			"k1": {"ID": "p1", "HostName": "shanghai-ecs", "DNSName": "shanghai-ecs.tail.ts.net.", "OS": "linux", "TailscaleIPs": ["100.64.0.21"], "Addrs": ["192.168.1.21:41641"], "CurAddr": "118.25.0.21:41641", "Online": true},
			"k2": {"ID": "p2", "HostName": "tokyo-node", "DNSName": "tokyo-node.tail.ts.net.", "OS": "linux", "TailscaleIPs": ["100.64.0.45"], "Relay": "sfo", "Online": true}
		}
	}`)
	snap, err := ParseTailscaleStatusJSON(statusJSON)
	if err != nil {
		t.Fatalf("ParseTailscaleStatusJSON error: %v", err)
	}
	if snap.Self.MeshIP != "100.64.0.10" || len(snap.Peers) != 2 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if snap.Peers[0].LinkMode != model.LinkDirect || snap.Peers[0].LANIP != "192.168.1.21" {
		t.Fatalf("expected shanghai-ecs direct + LAN IP, got %+v", snap.Peers[0])
	}
	if snap.Peers[1].LinkMode != model.LinkDERP || snap.Peers[1].Relay != "sfo" {
		t.Fatalf("expected tokyo-node DERP sfo, got %+v", snap.Peers[1])
	}

	ncJSON := []byte(`{"UDP": true, "IPv4": true, "IPv6": false, "MappingVariesByDestIP": true, "PreferredDERP": 901, "RegionLatency": {"901": 0.0124, "12": 0.218}}`)
	nat, regions := ParseTailscaleNetcheckJSON(ncJSON)
	if !nat.UDP || !nat.MappingVariesByDestIP || len(regions) != 2 || !regions[0].Custom || regions[0].LatencyMs != 12.4 {
		t.Fatalf("unexpected netcheck parse: nat=%+v regions=%+v", nat, regions)
	}
}

func TestParseTailscalePingAndWireGuardDump(t *testing.T) {
	pingOut := "pong from tokyo (100.64.0.45) via DERP(sfo) in 215.4ms\npong from tokyo (100.64.0.45) via 203.0.113.9:41641 in 44.2ms\n"
	mode, via, rtt, ok := ParseTailscalePingOutput(pingOut)
	if !ok || mode != model.LinkDirect || via != "203.0.113.9:41641" || rtt != 44.2 {
		t.Fatalf("unexpected ping parse: mode=%s via=%s rtt=%v ok=%v", mode, via, rtt, ok)
	}

	now := time.Unix(1700000100, 0)
	wgRaw := "wg0\tprivkey\tpubkey\t51820\toff\nwg0\tABCDEF1234567890\t(none)\t198.51.100.5:51820\t10.200.0.2/32\t1700000050\t1024\t2048\t25\n"
	peers := ParseWGShowDump(wgRaw, now)
	if len(peers) != 1 || !peers[0].Online || peers[0].MeshIP != "10.200.0.2" || peers[0].LastHandshakeSec != 50 {
		t.Fatalf("unexpected wg peers: %+v", peers)
	}
}
