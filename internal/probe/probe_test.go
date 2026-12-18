package probe

import (
	"testing"

	"github.com/dongbai1395491616/mesh-doctor/internal/model"
)

func TestParseARPTable(t *testing.T) {
	raw := "" +
		"IP address       HW type     Flags       HW address            Mask     Device\n" +
		"192.168.1.120    0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0\n" +
		"192.168.1.150    0x1         0x0         00:00:00:00:00:00     *        eth0\n"
	seen := ParseARPTable(raw)
	if !seen["192.168.1.120"] || seen["192.168.1.150"] {
		t.Fatalf("unexpected ARP parse result: %+v", seen)
	}
}

func TestClassifyNodeRootCauses(t *testing.T) {
	cases := []struct {
		name string
		sig  Signals
		want model.OfflineReason
	}{
		{
			name: "fake-ip hijack",
			sig:  Signals{Peer: model.PeerNode{Name: "sg", MeshIP: "100.64.0.89"}, ControlOnline: true, FakeIPDetected: true, ResolvedIP: "198.18.0.47"},
			want: model.ReasonProxyFakeIPHijack,
		},
		{
			name: "wan down lan alive",
			sig:  Signals{Peer: model.PeerNode{Name: "dorm", LANIP: "192.168.1.120"}, ControlOnline: false, ARPSeen: true},
			want: model.ReasonWANDownLANAlive,
		},
		{
			name: "host powered off",
			sig:  Signals{Peer: model.PeerNode{Name: "pi4", LANIP: "192.168.1.150"}, ControlOnline: false, ARPSeen: false, LANReachable: false},
			want: model.ReasonHostPoweredOff,
		},
		{
			name: "wsl2 asleep or sshd stopped",
			sig:  Signals{Peer: model.PeerNode{Name: "win11-wsl2", IsWSLHint: true, LinkMode: model.LinkDirect}, ControlOnline: true, SSHPortOpen: false},
			want: model.ReasonWSLAsleepSSHDDown,
		},
		{
			name: "derp fallback",
			sig:  Signals{Peer: model.PeerNode{Name: "tokyo", LinkMode: model.LinkDERP, Relay: "sfo"}, ControlOnline: true, SSHPortOpen: true, LatencyMs: 318.6},
			want: model.ReasonDegradedDERP,
		},
		{
			name: "healthy direct",
			sig:  Signals{Peer: model.PeerNode{Name: "nas", LinkMode: model.LinkDirect}, ControlOnline: true, SSHPortOpen: true, LatencyMs: 1.8},
			want: model.ReasonOnlineDirect,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyNode(tc.sig)
			if got.Reason != tc.want {
				t.Fatalf("got %s, want %s", got.Reason, tc.want)
			}
		})
	}
}
