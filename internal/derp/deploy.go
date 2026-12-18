// Package derp orchestrates authenticated private DERP deployment and live TLS/STUN verification.
package derp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/dongbai1395491616/mesh-doctor/internal/model"
)

// PlanOptions configures generation of a private authenticated DERP deployment plan.
type PlanOptions struct {
	Host          string
	RegionID      int
	RegionCode    string
	RegionName    string
	HTTPSPort     int
	STUNPort      int
	VerifyClients bool
	IPMode        bool
}

var safeRemoteDirRe = regexp.MustCompile(`^[a-zA-Z0-9._/\-~]+$`)

// BuildPlan produces docker-compose.yml, Tailscale ACL derpMap JSON, firewall rules, and verify CLI.
func BuildPlan(opts PlanOptions) (model.DERPPlan, error) {
	host := strings.TrimSpace(opts.Host)
	if host == "" {
		return model.DERPPlan{}, fmt.Errorf("host (public IP or domain) is required")
	}
	if opts.RegionID < 900 || opts.RegionID > 999 {
		if opts.RegionID == 0 {
			opts.RegionID = 901
		} else {
			return model.DERPPlan{}, fmt.Errorf("region-id must be between 900 and 999 for Tailscale custom DERP")
		}
	}
	if opts.HTTPSPort <= 0 {
		opts.HTTPSPort = 8443
	}
	if opts.STUNPort <= 0 {
		opts.STUNPort = 3478
	}
	if opts.RegionCode == "" {
		opts.RegionCode = fmt.Sprintf("custom-%d", opts.RegionID)
	}
	if opts.RegionName == "" {
		opts.RegionName = "Private DERP (" + host + ")"
	}
	ipMode := opts.IPMode || net.ParseIP(host) != nil

	compose := renderDockerCompose(host, opts.HTTPSPort, opts.STUNPort, opts.VerifyClients, ipMode)
	aclJSON := renderACLMap(host, opts.RegionID, opts.RegionCode, opts.RegionName, opts.HTTPSPort, opts.STUNPort, ipMode)
	fwCmds := renderFirewallCommands(opts.HTTPSPort, opts.STUNPort)
	verifyCmd := fmt.Sprintf("mesh-doctor derp verify --host %s --port %d --stun-port %d", host, opts.HTTPSPort, opts.STUNPort)
	if ipMode {
		verifyCmd += " --insecure"
	}

	return model.DERPPlan{
		Host:             host,
		RegionID:         opts.RegionID,
		RegionCode:       opts.RegionCode,
		RegionName:       opts.RegionName,
		HTTPSPort:        opts.HTTPSPort,
		STUNPort:         opts.STUNPort,
		VerifyClients:    opts.VerifyClients,
		IPMode:           ipMode,
		DockerComposeYML: compose,
		TailscaleACLJSON: aclJSON,
		FirewallCommands: fwCmds,
		VerifyCommand:    verifyCmd,
	}, nil
}

func renderDockerCompose(host string, httpsPort, stunPort int, verifyClients, ipMode bool) string {
	certMode := "letsencrypt"
	if ipMode {
		certMode = "manual"
	}
	verifyFlag := "false"
	if verifyClients {
		verifyFlag = "true"
	}

	var b strings.Builder
	b.WriteString("services:\n")
	b.WriteString("  derper:\n")
	b.WriteString("    image: ghcr.io/yangchuansheng/ip_derper:latest\n")
	b.WriteString("    container_name: mesh-doctor-derper\n")
	b.WriteString("    restart: unless-stopped\n")
	b.WriteString("    ports:\n")
	fmt.Fprintf(&b, "      - \"%d:%d/tcp\"\n", httpsPort, httpsPort)
	fmt.Fprintf(&b, "      - \"%d:%d/udp\"\n", stunPort, stunPort)
	b.WriteString("    environment:\n")
	fmt.Fprintf(&b, "      - DERP_DOMAIN=%s\n", host)
	fmt.Fprintf(&b, "      - DERP_ADDR=:%d\n", httpsPort)
	fmt.Fprintf(&b, "      - DERP_STUN=true\n")
	fmt.Fprintf(&b, "      - DERP_STUN_PORT=%d\n", stunPort)
	fmt.Fprintf(&b, "      - DERP_CERT_MODE=%s\n", certMode)
	fmt.Fprintf(&b, "      - DERP_HTTP_PORT=-1\n")
	fmt.Fprintf(&b, "      - DERP_VERIFY_CLIENTS=%s\n", verifyFlag)
	b.WriteString("    volumes:\n")
	b.WriteString("      - ./certs:/app/certs\n")
	if verifyClients {
		b.WriteString("      # Mount local tailscaled socket so ONLY nodes in YOUR tailnet can relay traffic\n")
		b.WriteString("      - /var/run/tailscale/tailscaled.sock:/var/run/tailscale/tailscaled.sock:ro\n")
	}
	return b.String()
}

func renderACLMap(host string, regionID int, code, name string, httpsPort, stunPort int, ipMode bool) string {
	node := map[string]any{
		"Name":     fmt.Sprintf("%da", regionID),
		"RegionID": regionID,
		"HostName": host,
		"DERPPort": httpsPort,
		"STUNPort": stunPort,
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() != nil {
			node["IPv4"] = host
		} else {
			node["IPv6"] = host
		}
	}
	if ipMode {
		node["InsecureForTests"] = true
	}
	payload := map[string]any{
		"derpMap": map[string]any{
			"OmitDefaultRegions": false,
			"Regions": map[string]any{
				fmt.Sprintf("%d", regionID): map[string]any{
					"RegionID":   regionID,
					"RegionCode": code,
					"RegionName": name,
					"Nodes":      []any{node},
				},
			},
		},
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(raw) + "\n"
}

func renderFirewallCommands(httpsPort, stunPort int) string {
	return fmt.Sprintf(
		"# UFW (Ubuntu / Debian)\nsudo ufw allow %d/tcp comment 'Tailscale Private DERP'\nsudo ufw allow %d/udp comment 'Tailscale DERP STUN'\n\n# firewalld (CentOS / RHEL / Rocky)\nsudo firewall-cmd --permanent --add-port=%d/tcp --add-port=%d/udp\nsudo firewall-cmd --reload\n",
		httpsPort, stunPort, httpsPort, stunPort,
	)
}

// DeploySSH uploads docker-compose.yml to a remote cloud host and starts the DERP container over SSH.
func DeploySSH(ctx context.Context, sshTarget, remoteDir string, plan model.DERPPlan) (string, error) {
	if strings.TrimSpace(sshTarget) == "" {
		return "", fmt.Errorf("ssh target (e.g. root@1.2.3.4) is required")
	}
	if remoteDir == "" {
		remoteDir = "~/mesh-doctor-derp"
	}
	if !safeRemoteDirRe.MatchString(remoteDir) {
		return "", fmt.Errorf("unsafe remote directory path: %q", remoteDir)
	}

	remoteCmd := fmt.Sprintf("mkdir -p %s && cat > %s/docker-compose.yml && cd %s && docker compose up -d", remoteDir, remoteDir, remoteDir)
	tctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	cmd := exec.CommandContext(tctx, "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", sshTarget, remoteCmd)
	cmd.Stdin = bytes.NewBufferString(plan.DockerComposeYML)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("ssh deploy failed: %w", err)
	}
	return string(out), nil
}
