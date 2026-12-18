package conflict

import "testing"

func TestFakeIPAndCGNATRouteHijackDetection(t *testing.T) {
	if !IsFakeIP("198.18.0.47") || !IsFakeIP("198.19.255.1") {
		t.Fatalf("expected RFC 2544 198.18.0.0/15 to be detected as Fake-IP")
	}
	if IsFakeIP("100.64.0.10") || IsFakeIP("192.168.1.1") {
		t.Fatalf("unexpected Fake-IP false positive")
	}

	hijackedTable := "" +
		"0.0.0.0/1 dev Meta scope link\n" +
		"128.0.0.0/1 dev Meta scope link\n" +
		"default via 192.168.1.1 dev eth0\n"
	routes := ParseIPRouteTable(hijackedTable)
	owner, conflict := FindCGNATRouteConflict(routes)
	if !conflict || owner != "Meta" {
		t.Fatalf("expected Meta TUN conflict, got owner=%q conflict=%v", owner, conflict)
	}

	cleanTable := hijackedTable + "100.64.0.0/10 dev tailscale0 scope link\n"
	if owner, conflict := FindCGNATRouteConflict(ParseIPRouteTable(cleanTable)); conflict {
		t.Fatalf("expected no conflict when tailscale0 owns 100.64.0.0/10, got owner=%q", owner)
	}
}

func TestEvaluateMTUBlackhole(t *testing.T) {
	res := EvaluateMTU("eth0", 1500, 1360, "100.64.0.21")
	if !res.Blackhole || res.RecommendedMTU != 1360 {
		t.Fatalf("expected blackhole + 1360 recommendation, got %+v", res)
	}
	okRes := EvaluateMTU("tailscale0", 1280, 1280, "100.64.0.21")
	if okRes.RecommendedMTU != 1280 {
		t.Fatalf("expected 1280 recommendation, got %+v", okRes)
	}
}
