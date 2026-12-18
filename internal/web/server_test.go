package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebDashboardAndAPIs(t *testing.T) {
	srv := NewServer(ServerOptions{DemoMode: true})
	h := srv.Handler()

	// Embedded Soft-White UI index.html
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `data-theme="light"`) {
		t.Fatalf("expected Soft-White index.html (200), got code=%d", rec.Code)
	}

	// Demo report endpoint
	req = httptest.NewRequest(http.MethodGet, "/api/report", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/report returned %d", rec.Code)
	}
	var rep map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("invalid report JSON: %v", err)
	}
	if rep["demo_mode"] != true {
		t.Fatalf("expected demo_mode=true, got %+v", rep["demo_mode"])
	}

	// DERP plan API
	body := bytes.NewBufferString(`{"host":"118.25.0.21","region_id":901,"verify_clients":true}`)
	req = httptest.NewRequest(http.MethodPost, "/api/derp/plan", body)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "DERP_VERIFY_CLIENTS=true") {
		t.Fatalf("unexpected /api/derp/plan response: code=%d body=%s", rec.Code, rec.Body.String())
	}
}
