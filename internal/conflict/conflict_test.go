package conflict

import (
	"testing"

	"github.com/dongbai1395491616/mesh-doctor/internal/model"
)

func TestFakeIPAndCGNATRouteHijackDetection(t *testing.T) {
	if !IsFakeIP("198.18.0.47") || !IsFakeIP("198.19.255.254") {
		t.Fatalf("expected RFC 2544 198.18.0.0/15 to be detected as Fake-IP")
	}
	for _, nonFake := range []string{"198.17.255.255", "198.20.0.1", "100.64.0.10", "192.168.1.1", "", "not-an-ip"} {
		if IsFakeIP(nonFake) {
			t.Fatalf("unexpected Fake-IP false positive for %q", nonFake)
		}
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

	// Regression test: sing-box / Mihomo auto-route using `default dev Meta` without 0.0.0.0/1 split
	defaultTunTable := "default dev Meta proto static scope link\n192.168.1.0/24 dev eth0\n"
	owner, conflict = FindCGNATRouteConflict(ParseIPRouteTable(defaultTunTable))
	if !conflict || owner != "Meta" {
		t.Fatalf("expected default dev Meta conflict, got owner=%q conflict=%v", owner, conflict)
	}

	cleanTable := hijackedTable + "100.64.0.0/10 dev tailscale0 scope link\n"
	if owner, conflict := FindCGNATRouteConflict(ParseIPRouteTable(cleanTable)); conflict {
		t.Fatalf("expected no conflict when tailscale0 owns 100.64.0.0/10, got owner=%q", owner)
	}
}

func TestWSL2ResolvAndFixSnippets(t *testing.T) {
	env := model.EnvProfile{
		IsWSL2:            true,
		DetectedProxy:     "Mihomo TUN",
		ResolvNameservers: []string{"198.18.0.2", "10.255.255.254"},
	}
	var issues []model.ConflictIssue
	checkWSL2Resolv(&env, &issues)
	if len(issues) != 1 || issues[0].Code != "CNF003" {
		t.Fatalf("expected CNF003 when MagicDNS missing, got %+v", issues)
	}

	env.ResolvNameservers = append(env.ResolvNameservers, "100.100.100.100")
	issues = nil
	checkWSL2Resolv(&env, &issues)
	if len(issues) != 0 {
		t.Fatalf("expected 0 issues when MagicDNS present, got %+v", issues)
	}

	fixes := BuildFixSnippets(env, EvaluateMTU("eth0", 1500, 1360, "100.64.0.21"))
	if len(fixes) < 4 {
		t.Fatalf("expected >=4 fix snippets (mihomo/sing-box/wsl2/mtu), got %d", len(fixes))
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
