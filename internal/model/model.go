// Package model defines structured diagnostic models for mesh-doctor.
package model

import "time"

// LinkMode classifies how traffic currently reaches a mesh peer.
type LinkMode string

const (
	LinkDirect   LinkMode = "direct"
	LinkDERP     LinkMode = "derp"
	LinkOffline  LinkMode = "offline"
	LinkHijacked LinkMode = "hijacked"
)

// Severity represents diagnostic finding criticality.
type Severity string

const (
	SevCritical Severity = "critical"
	SevWarning  Severity = "warning"
	SevInfo     Severity = "info"
	SevOK       Severity = "ok"
)

// OfflineReason classifies the root cause of a peer's reachability state.
type OfflineReason string

const (
	ReasonOnlineDirect      OfflineReason = "ONLINE_DIRECT"
	ReasonDegradedDERP      OfflineReason = "DEGRADED_DERP"
	ReasonProxyFakeIPHijack OfflineReason = "PROXY_FAKEIP_HIJACK"
	ReasonWSLAsleepSSHDDown OfflineReason = "WSL_ASLEEP_OR_SSHD_DOWN"
	ReasonWANDownLANAlive   OfflineReason = "WAN_DOWN_LAN_ALIVE"
	ReasonHostPoweredOff    OfflineReason = "HOST_POWERED_OFF"
	ReasonUnknown           OfflineReason = "UNKNOWN"
)

// PeerNode represents a Tailscale or WireGuard node in the mesh.
type PeerNode struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	DNSName          string   `json:"dns_name"`
	Provider         string   `json:"provider"`
	MeshIP           string   `json:"mesh_ip"`
	LANIP            string   `json:"lan_ip,omitempty"`
	OS               string   `json:"os"`
	Online           bool     `json:"online"`
	Active           bool     `json:"active"`
	LinkMode         LinkMode `json:"link_mode"`
	DirectAddr       string   `json:"direct_addr,omitempty"`
	Relay            string   `json:"relay,omitempty"`
	LatencyMs        float64  `json:"latency_ms"`
	RxBytes          int64    `json:"rx_bytes"`
	TxBytes          int64    `json:"tx_bytes"`
	LastSeen         string   `json:"last_seen,omitempty"`
	LastHandshakeSec int64    `json:"last_handshake_sec"`
	IsSelf           bool     `json:"is_self,omitempty"`
	IsWSLHint        bool     `json:"is_wsl_hint,omitempty"`
	Region           string   `json:"region,omitempty"`
	Tags             []string `json:"tags,omitempty"`
}

// DERPRegion captures latency and preference for a Tailscale DERP relay region.
type DERPRegion struct {
	ID        int     `json:"id"`
	Code      string  `json:"code"`
	Name      string  `json:"name"`
	LatencyMs float64 `json:"latency_ms"`
	Preferred bool    `json:"preferred"`
	Custom    bool    `json:"custom,omitempty"`
}

// NATProfile describes local UDP/NAT traversal conditions from netcheck.
type NATProfile struct {
	UDP                   bool   `json:"udp"`
	IPv4                  bool   `json:"ipv4"`
	IPv6                  bool   `json:"ipv6"`
	MappingVariesByDestIP bool   `json:"mapping_varies_by_dest_ip"`
	HairPinning           bool   `json:"hair_pinning"`
	PreferredDERP         int    `json:"preferred_derp"`
	PreferredDERPName     string `json:"preferred_derp_name"`
	GlobalV4              string `json:"global_v4,omitempty"`
}

// MeshSnapshot holds a point-in-time inventory collected from mesh backends.
type MeshSnapshot struct {
	CollectedAt time.Time    `json:"collected_at"`
	DemoMode    bool         `json:"demo_mode"`
	Self        PeerNode     `json:"self"`
	Peers       []PeerNode   `json:"peers"`
	DERPRegions []DERPRegion `json:"derp_regions"`
	NAT         NATProfile   `json:"nat"`
	Sources     []string     `json:"sources"`
}

// MatrixRow summarizes path quality and diagnosis for one peer.
type MatrixRow struct {
	PeerName    string   `json:"peer_name"`
	Provider    string   `json:"provider"`
	MeshIP      string   `json:"mesh_ip"`
	OS          string   `json:"os"`
	LinkMode    LinkMode `json:"link_mode"`
	PathDetail  string   `json:"path_detail"`
	LatencyMs   float64  `json:"latency_ms"`
	Quality     string   `json:"quality"`
	Online      bool     `json:"online"`
	Region      string   `json:"region,omitempty"`
	RecommendZH string   `json:"recommend_zh,omitempty"`
	RecommendEN string   `json:"recommend_en,omitempty"`
}

// MatrixSummary aggregates Direct vs DERP topology metrics.
type MatrixSummary struct {
	TotalPeers     int         `json:"total_peers"`
	OnlinePeers    int         `json:"online_peers"`
	DirectPeers    int         `json:"direct_peers"`
	DERPPeers      int         `json:"derp_peers"`
	OfflinePeers   int         `json:"offline_peers"`
	HijackedPeers  int         `json:"hijacked_peers"`
	DirectRatioPct float64     `json:"direct_ratio_pct"`
	P50LatencyMs   float64     `json:"p50_latency_ms"`
	P95LatencyMs   float64     `json:"p95_latency_ms"`
	HealthScore    int         `json:"health_score"`
	Grade          string      `json:"grade"`
	Rows           []MatrixRow `json:"rows"`
}

// ConflictIssue represents one proxy / routing / WSL2 / MTU interference finding.
type ConflictIssue struct {
	Code       string   `json:"code"`
	Severity   Severity `json:"severity"`
	Category   string   `json:"category"`
	TitleEN    string   `json:"title_en"`
	TitleZH    string   `json:"title_zh"`
	DetailEN   string   `json:"detail_en"`
	DetailZH   string   `json:"detail_zh"`
	Evidence   string   `json:"evidence"`
	FixTarget  string   `json:"fix_target"`
	FixSnippet string   `json:"fix_snippet,omitempty"`
}

// FixSnippet is a ready-to-paste remediation block for a proxy or OS layer.
type FixSnippet struct {
	ID       string `json:"id"`
	TitleEN  string `json:"title_en"`
	TitleZH  string `json:"title_zh"`
	Tool     string `json:"tool"`
	Language string `json:"language"`
	Code     string `json:"code"`
}

// MTUResult captures Path MTU Discovery and blackhole analysis.
type MTUResult struct {
	Target         string `json:"target"`
	Interface      string `json:"interface"`
	InterfaceMTU   int    `json:"interface_mtu"`
	PathMTU        int    `json:"path_mtu"`
	Blackhole      bool   `json:"blackhole"`
	RecommendedMTU int    `json:"recommended_mtu"`
	Note           string `json:"note"`
}

// EnvProfile summarizes host networking and proxy context.
type EnvProfile struct {
	OS                  string   `json:"os"`
	IsWSL2              bool     `json:"is_wsl2"`
	DetectedProxy       string   `json:"detected_proxy,omitempty"`
	FakeIPActive        bool     `json:"fake_ip_active"`
	ResolvNameservers   []string `json:"resolv_nameservers"`
	TailscaleRouteOwner string   `json:"tailscale_route_owner,omitempty"`
}

// ConflictReport groups all detected networking conflicts and remediation snippets.
type ConflictReport struct {
	Env    EnvProfile      `json:"env"`
	MTU    MTUResult       `json:"mtu"`
	Issues []ConflictIssue `json:"issues"`
	Fixes  []FixSnippet    `json:"fixes"`
}

// ProbeResult gives a precise root-cause classification for one peer.
type ProbeResult struct {
	PeerName       string        `json:"peer_name"`
	MeshIP         string        `json:"mesh_ip"`
	LANIP          string        `json:"lan_ip,omitempty"`
	Reason         OfflineReason `json:"reason"`
	Severity       Severity      `json:"severity"`
	TitleEN        string        `json:"title_en"`
	TitleZH        string        `json:"title_zh"`
	SummaryEN      string        `json:"summary_en"`
	SummaryZH      string        `json:"summary_zh"`
	ActionEN       string        `json:"action_en"`
	ActionZH       string        `json:"action_zh"`
	ControlOnline  bool          `json:"control_online"`
	LANReachable   bool          `json:"lan_reachable"`
	ARPSeen        bool          `json:"arp_seen"`
	SSHPortOpen    bool          `json:"ssh_port_open"`
	SSHBanner      string        `json:"ssh_banner,omitempty"`
	ResolvedIP     string        `json:"resolved_ip,omitempty"`
	FakeIPDetected bool          `json:"fake_ip_detected"`
	LatencyMs      float64       `json:"latency_ms"`
	Signals        []string      `json:"signals"`
}

// DERPPlan holds generated artifacts for deploying a private authenticated DERP server.
type DERPPlan struct {
	Host             string `json:"host"`
	RegionID         int    `json:"region_id"`
	RegionCode       string `json:"region_code"`
	RegionName       string `json:"region_name"`
	HTTPSPort        int    `json:"https_port"`
	STUNPort         int    `json:"stun_port"`
	VerifyClients    bool   `json:"verify_clients"`
	IPMode           bool   `json:"ip_mode"`
	DockerComposeYML string `json:"docker_compose_yml"`
	TailscaleACLJSON string `json:"tailscale_acl_json"`
	FirewallCommands string `json:"firewall_commands"`
	VerifyCommand    string `json:"verify_command"`
}

// DERPVerifyResult reports live verification of a private DERP node (HTTPS/TLS + UDP STUN).
type DERPVerifyResult struct {
	Host         string  `json:"host"`
	HTTPSPort    int     `json:"https_port"`
	STUNPort     int     `json:"stun_port"`
	HTTPSOK      bool    `json:"https_ok"`
	HTTPSStatus  int     `json:"https_status"`
	HTTPSMs      float64 `json:"https_ms"`
	HTTPSError   string  `json:"https_error,omitempty"`
	TLSCommon    string  `json:"tls_common_name,omitempty"`
	STUNOK       bool    `json:"stun_ok"`
	STUNMs       float64 `json:"stun_ms"`
	STUNMappedIP string  `json:"stun_mapped_ip,omitempty"`
	STUNError    string  `json:"stun_error,omitempty"`
	Healthy      bool    `json:"healthy"`
}

// DoctorReport is the full unified diagnostic output rendered by CLI and Web UI.
type DoctorReport struct {
	GeneratedAt  time.Time      `json:"generated_at"`
	DemoMode     bool           `json:"demo_mode"`
	Snapshot     MeshSnapshot   `json:"snapshot"`
	Matrix       MatrixSummary  `json:"matrix"`
	Conflicts    ConflictReport `json:"conflicts"`
	Probes       []ProbeResult  `json:"probes"`
	OverallScore int            `json:"overall_score"`
	OverallGrade string         `json:"overall_grade"`
}
