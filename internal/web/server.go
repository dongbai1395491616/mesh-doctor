package web

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"sync"
	"time"

	"github.com/dongbai1395491616/mesh-doctor/internal/collector"
	"github.com/dongbai1395491616/mesh-doctor/internal/conflict"
	"github.com/dongbai1395491616/mesh-doctor/internal/derp"
	"github.com/dongbai1395491616/mesh-doctor/internal/matrix"
	"github.com/dongbai1395491616/mesh-doctor/internal/model"
	"github.com/dongbai1395491616/mesh-doctor/internal/probe"
	"github.com/dongbai1395491616/mesh-doctor/internal/version"
)

// ServerOptions configures the embedded dashboard HTTP server.
type ServerOptions struct {
	DemoMode bool
	LivePing bool
	SSHPort  int
}

// Server serves the embedded dashboard UI and live diagnostic JSON APIs.
type Server struct {
	opts   ServerOptions
	mu     sync.RWMutex
	cached *model.DoctorReport
}

// NewServer constructs a dashboard Server instance.
func NewServer(opts ServerOptions) *Server {
	if opts.SSHPort <= 0 {
		opts.SSHPort = 22
	}
	return &Server{opts: opts}
}

// BuildDoctorReport runs a full unified mesh diagnostic cycle (demo or live).
func BuildDoctorReport(ctx context.Context, demoMode, livePing bool, sshPort int) model.DoctorReport {
	var snap *model.MeshSnapshot
	if demoMode {
		snap = collector.BuildDemoSnapshot()
	} else {
		snap = collector.CollectLive(ctx)
	}
	mat := matrix.Analyze(ctx, snap, livePing)
	cnf := conflict.Diagnose(ctx, snap, "", false)
	probes := probe.ProbePeers(ctx, snap, sshPort)

	overall := mat.HealthScore
	for _, iss := range cnf.Issues {
		if iss.Severity == model.SevCritical {
			overall -= 10
		} else if iss.Severity == model.SevWarning {
			overall -= 5
		}
	}
	if overall < 0 {
		overall = 0
	}

	return model.DoctorReport{
		GeneratedAt:  time.Now(),
		DemoMode:     demoMode,
		Snapshot:     *snap,
		Matrix:       mat,
		Conflicts:    cnf,
		Probes:       probes,
		OverallScore: overall,
		OverallGrade: matrix.ScoreGrade(overall),
	}
}

// Handler builds the HTTP ServeMux for the embedded dashboard and APIs.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/report", s.handleReport)
	mux.HandleFunc("/api/refresh", s.handleRefresh)
	mux.HandleFunc("/api/derp/plan", s.handleDERPPlan)
	mux.HandleFunc("/api/derp/verify", s.handleDERPVerify)

	sub, err := fs.Sub(StaticFS, "static")
	if err == nil {
		mux.Handle("/", http.FileServer(http.FS(sub)))
	}
	return mux
}

func (s *Server) getOrCompute(ctx context.Context, force bool) model.DoctorReport {
	if !force {
		s.mu.RLock()
		if s.cached != nil {
			rep := *s.cached
			s.mu.RUnlock()
			return rep
		}
		s.mu.RUnlock()
	}
	rep := BuildDoctorReport(ctx, s.opts.DemoMode, s.opts.LivePing, s.opts.SSHPort)
	s.mu.Lock()
	s.cached = &rep
	s.mu.Unlock()
	return rep
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": version.Version,
		"demo":    s.opts.DemoMode,
	})
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	rep := s.getOrCompute(r.Context(), false)
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	rep := s.getOrCompute(r.Context(), true)
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleDERPPlan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Host          string `json:"host"`
		RegionID      int    `json:"region_id"`
		RegionCode    string `json:"region_code"`
		RegionName    string `json:"region_name"`
		HTTPSPort     int    `json:"https_port"`
		STUNPort      int    `json:"stun_port"`
		VerifyClients bool   `json:"verify_clients"`
		IPMode        bool   `json:"ip_mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	plan, err := derp.BuildPlan(derp.PlanOptions{
		Host:          req.Host,
		RegionID:      req.RegionID,
		RegionCode:    req.RegionCode,
		RegionName:    req.RegionName,
		HTTPSPort:     req.HTTPSPort,
		STUNPort:      req.STUNPort,
		VerifyClients: req.VerifyClients,
		IPMode:        req.IPMode,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

func (s *Server) handleDERPVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Host      string `json:"host"`
		HTTPSPort int    `json:"https_port"`
		STUNPort  int    `json:"stun_port"`
		Insecure  bool   `json:"insecure"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	if req.Host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host is required"})
		return
	}
	res := derp.Verify(r.Context(), req.Host, req.HTTPSPort, req.STUNPort, req.Insecure)
	writeJSON(w, http.StatusOK, res)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}
