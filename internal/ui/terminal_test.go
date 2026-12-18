package ui

import (
	"context"
	"strings"
	"testing"

	"github.com/dongbai1395491616/mesh-doctor/internal/collector"
	"github.com/dongbai1395491616/mesh-doctor/internal/conflict"
	"github.com/dongbai1395491616/mesh-doctor/internal/derp"
	"github.com/dongbai1395491616/mesh-doctor/internal/matrix"
	"github.com/dongbai1395491616/mesh-doctor/internal/model"
	"github.com/dongbai1395491616/mesh-doctor/internal/probe"
)

func TestRenderAllViews(t *testing.T) {
	snap := collector.BuildDemoSnapshot()
	mat := matrix.Analyze(context.Background(), snap, false)
	conf := conflict.Diagnose(context.Background(), snap, "", false)
	probes := probe.ProbePeers(context.Background(), snap, 22)
	rep := model.DoctorReport{
		DemoMode:     true,
		OverallScore: mat.HealthScore,
		OverallGrade: mat.Grade,
		Snapshot:     *snap,
		Matrix:       mat,
		Conflicts:    conf,
		Probes:       probes,
	}

	for _, lang := range []string{"en", "zh"} {
		for _, theme := range []string{"light", "dark"} {
			if out := RenderDoctor(rep, theme, lang); !strings.Contains(out, "singapore-edge-ssh") {
				t.Fatalf("RenderDoctor(%s/%s) missing peer", theme, lang)
			}
			if out := RenderConflicts(conf, theme, lang, true); !strings.Contains(out, "CNF001") {
				t.Fatalf("RenderConflicts(%s/%s) missing CNF001", theme, lang)
			}
			if out := RenderProbes(probes, theme, lang); !strings.Contains(out, "WSL_ASLEEP_OR_SSHD_DOWN") {
				t.Fatalf("RenderProbes(%s/%s) missing probe state", theme, lang)
			}
		}
	}

	plan, err := derp.BuildPlan(derp.PlanOptions{Host: "118.25.0.21", RegionID: 901, RegionCode: "cn-sh", HTTPSPort: 8443, STUNPort: 3478, VerifyClients: true})
	if err != nil {
		t.Fatalf("derp.BuildPlan failed: %v", err)
	}
	if out := RenderDERPPlan(plan, "light", "en"); !strings.Contains(out, "8443") {
		t.Fatalf("RenderDERPPlan missing port: %s", out)
	}
	if out := RenderDERPVerify(model.DERPVerifyResult{Host: "118.25.0.21", HTTPSPort: 8443, STUNPort: 3478, HTTPSOK: true, STUNOK: true, Healthy: true}, "dark"); !strings.Contains(out, "118.25.0.21") {
		t.Fatalf("RenderDERPVerify missing host: %s", out)
	}
}
