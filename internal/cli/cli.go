// Package cli implements the command-line router for mesh-doctor (mdoc).
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dongbai1395491616/mesh-doctor/internal/collector"
	"github.com/dongbai1395491616/mesh-doctor/internal/conflict"
	"github.com/dongbai1395491616/mesh-doctor/internal/derp"
	"github.com/dongbai1395491616/mesh-doctor/internal/matrix"
	"github.com/dongbai1395491616/mesh-doctor/internal/model"
	"github.com/dongbai1395491616/mesh-doctor/internal/probe"
	"github.com/dongbai1395491616/mesh-doctor/internal/ui"
	"github.com/dongbai1395491616/mesh-doctor/internal/version"
	"github.com/dongbai1395491616/mesh-doctor/internal/web"
)

// Run executes mesh-doctor CLI commands and returns an exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}
	switch args[0] {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "-V", "--version", "version":
		fmt.Fprintf(stdout, "mesh-doctor, version %s\n", version.Version)
		return 0
	case "doctor":
		return runDoctor(args[1:], stdout, stderr)
	case "matrix":
		return runMatrix(args[1:], stdout, stderr)
	case "conflict":
		return runConflict(args[1:], stdout, stderr)
	case "probe":
		return runProbe(args[1:], stdout, stderr)
	case "derp":
		return runDERP(args[1:], stdout, stderr)
	case "serve":
		return runServe(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "Unknown command %q. Run 'mesh-doctor --help' for usage.\n", args[0])
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `mesh-doctor (mdoc) %s — Tailscale / WireGuard Mesh Diagnostics, Proxy Conflict Fixer & Private DERP Orchestrator.

Usage:
  mesh-doctor <command> [options]

Commands:
  doctor      Run full-mesh topology, proxy/WSL2/MTU conflict audit, and offline classification
  matrix      Show Direct vs DERP peer path matrix & latency heatbars
  conflict    Diagnose Fake-IP (198.18/15), TUN 100.64/10 hijacking, WSL2 DNS, and MTU blackholes
  probe       Classify unreachable peers (Host Off vs WSL2 Sleep/sshd Down vs WAN Down/LAN Alive)
  derp        Orchestrate & verify authenticated private DERP relays (init | deploy | verify)
  serve       Launch embedded Soft-White Alabaster Web Dashboard (default http://127.0.0.1:8787)
  version     Print version info

Tip: Pass --demo to doctor / matrix / conflict / probe / serve to preview a full multi-cloud + WSL2 topology.
`, version.Version)
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	demo := fs.Bool("demo", false, "Use realistic multi-cloud + Homelab + WSL2 demo scenario.")
	ping := fs.Bool("ping", false, "Run live tailscale ping probes against online peers.")
	format := fs.String("format", "rich", "Output format: rich, json.")
	theme := fs.String("theme", "light", "Terminal color theme: light, latte, dark, mono.")
	lang := fs.String("lang", "zh", "Language: zh, en.")
	sshPort := fs.Int("ssh-port", 22, "SSH port for reachability banner checks.")

	if code, ok := parseFlagSet(fs, args, map[string]bool{"format": true, "theme": true, "lang": true, "ssh-port": true}); !ok {
		return code
	}

	report := web.BuildDoctorReport(context.Background(), *demo, *ping, *sshPort)
	if strings.ToLower(*format) == "json" {
		return writeJSONOut(stdout, stderr, report)
	}
	fmt.Fprint(stdout, ui.RenderDoctor(report, *theme, strings.ToLower(*lang)))
	return 0
}

func runMatrix(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("matrix", flag.ContinueOnError)
	fs.SetOutput(stderr)
	demo := fs.Bool("demo", false, "Use realistic demo topology.")
	ping := fs.Bool("ping", true, "Run live tailscale ping checks.")
	format := fs.String("format", "rich", "Output format: rich, json.")
	theme := fs.String("theme", "light", "Terminal theme: light, latte, dark, mono.")
	lang := fs.String("lang", "zh", "Language: zh, en.")

	if code, ok := parseFlagSet(fs, args, map[string]bool{"format": true, "theme": true, "lang": true}); !ok {
		return code
	}

	snap := collectSnapshot(context.Background(), *demo)
	summary := matrix.Analyze(context.Background(), snap, *ping)
	if strings.ToLower(*format) == "json" {
		return writeJSONOut(stdout, stderr, summary)
	}
	fmt.Fprint(stdout, ui.RenderMatrix(summary, *theme, strings.ToLower(*lang)))
	return 0
}

func runConflict(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("conflict", flag.ContinueOnError)
	fs.SetOutput(stderr)
	demo := fs.Bool("demo", false, "Preview WSL2 + Mihomo Fake-IP + MTU conflict report.")
	target := fs.String("target", "", "Target IP/host for DNS Fake-IP & Path MTU checks.")
	probeMTU := fs.Bool("mtu", false, "Run active DF-bit binary-search Path MTU discovery.")
	fixes := fs.Bool("fixes", true, "Print ready-to-paste Mihomo/sing-box/WSL2/MTU remediation snippets.")
	format := fs.String("format", "rich", "Output format: rich, json.")
	theme := fs.String("theme", "light", "Terminal theme: light, latte, dark, mono.")
	lang := fs.String("lang", "zh", "Language: zh, en.")

	if code, ok := parseFlagSet(fs, args, map[string]bool{"target": true, "format": true, "theme": true, "lang": true}); !ok {
		return code
	}

	snap := collectSnapshot(context.Background(), *demo)
	rep := conflict.Diagnose(context.Background(), snap, *target, *probeMTU)
	if strings.ToLower(*format) == "json" {
		return writeJSONOut(stdout, stderr, rep)
	}
	fmt.Fprint(stdout, ui.RenderConflicts(rep, *theme, strings.ToLower(*lang), *fixes))
	return 0
}

func runProbe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	demo := fs.Bool("demo", false, "Preview offline root-cause classifications.")
	sshPort := fs.Int("ssh-port", 22, "SSH port to probe.")
	format := fs.String("format", "rich", "Output format: rich, json.")
	theme := fs.String("theme", "light", "Terminal theme: light, latte, dark, mono.")
	lang := fs.String("lang", "zh", "Language: zh, en.")

	if code, ok := parseFlagSet(fs, args, map[string]bool{"ssh-port": true, "format": true, "theme": true, "lang": true}); !ok {
		return code
	}

	snap := collectSnapshot(context.Background(), *demo)
	results := probe.ProbePeers(context.Background(), snap, *sshPort)
	if strings.ToLower(*format) == "json" {
		return writeJSONOut(stdout, stderr, results)
	}
	fmt.Fprint(stdout, ui.RenderProbes(results, *theme, strings.ToLower(*lang)))
	return 0
}

func runDERP(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: mesh-doctor derp <init|deploy|verify> [options]")
		return 2
	}
	switch args[0] {
	case "init":
		return runDERPInit(args[1:], stdout, stderr)
	case "deploy":
		return runDERPDeploy(args[1:], stdout, stderr)
	case "verify":
		return runDERPVerify(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "Unknown derp subcommand %q (expected init, deploy, or verify).\n", args[0])
		return 2
	}
}

func runDERPInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("derp init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", "", "Public IP or domain of your cloud DERP server.")
	regionID := fs.Int("region-id", 901, "Custom Tailscale DERP Region ID (900-999).")
	code := fs.String("code", "cn-sh", "Short region code (e.g. cn-sh, hk, sg).")
	name := fs.String("name", "", "Human-readable region name.")
	port := fs.Int("port", 8443, "HTTPS DERP TCP port.")
	stunPort := fs.Int("stun-port", 3478, "UDP STUN port.")
	verifyClients := fs.Bool("verify-clients", true, "Require local tailscaled client verification.")
	outDir := fs.String("out", "", "Optional directory to write docker-compose.yml and derp-acl.json.")
	format := fs.String("format", "rich", "Output format: rich, json.")
	theme := fs.String("theme", "light", "Terminal theme.")
	lang := fs.String("lang", "zh", "Language: zh, en.")

	valFlags := map[string]bool{"host": true, "region-id": true, "code": true, "name": true, "port": true, "stun-port": true, "out": true, "format": true, "theme": true, "lang": true}
	if exitCode, ok := parseFlagSet(fs, args, valFlags); !ok {
		return exitCode
	}

	plan, err := derp.BuildPlan(derp.PlanOptions{
		Host:          *host,
		RegionID:      *regionID,
		RegionCode:    *code,
		RegionName:    *name,
		HTTPSPort:     *port,
		STUNPort:      *stunPort,
		VerifyClients: *verifyClients,
	})
	if err != nil {
		fmt.Fprintf(stderr, "DERP plan error: %v\n", err)
		return 1
	}

	if *outDir != "" {
		if err := writeDERPFiles(*outDir, plan); err != nil {
			fmt.Fprintf(stderr, "Write files error: %v\n", err)
			return 1
		}
	}
	if strings.ToLower(*format) == "json" {
		return writeJSONOut(stdout, stderr, plan)
	}
	fmt.Fprint(stdout, ui.RenderDERPPlan(plan, *theme, strings.ToLower(*lang)))
	return 0
}

func writeDERPFiles(dir string, plan model.DERPPlan) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(plan.DockerComposeYML), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "derp-acl.json"), []byte(plan.TailscaleACLJSON), 0o644)
}

func runDERPDeploy(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("derp deploy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sshTarget := fs.String("ssh", "", "SSH target (e.g. root@118.25.0.21).")
	host := fs.String("host", "", "Public IP or domain for the DERP server.")
	remoteDir := fs.String("dir", "~/mesh-doctor-derp", "Remote directory for docker-compose.yml.")
	regionID := fs.Int("region-id", 901, "Custom Region ID (900-999).")
	port := fs.Int("port", 8443, "HTTPS DERP port.")
	stunPort := fs.Int("stun-port", 3478, "UDP STUN port.")
	verifyClients := fs.Bool("verify-clients", true, "Enable client auth verification.")

	valFlags := map[string]bool{"ssh": true, "host": true, "dir": true, "region-id": true, "port": true, "stun-port": true}
	if exitCode, ok := parseFlagSet(fs, args, valFlags); !ok {
		return exitCode
	}

	plan, err := derp.BuildPlan(derp.PlanOptions{
		Host:          *host,
		RegionID:      *regionID,
		HTTPSPort:     *port,
		STUNPort:      *stunPort,
		VerifyClients: *verifyClients,
	})
	if err != nil {
		fmt.Fprintf(stderr, "DERP plan error: %v\n", err)
		return 1
	}

	out, err := derp.DeploySSH(context.Background(), *sshTarget, *remoteDir, plan)
	if out != "" {
		fmt.Fprintln(stdout, out)
	}
	if err != nil {
		fmt.Fprintf(stderr, "Deploy error: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Deployed private DERP to %s:%s\nNext: %s\n", *sshTarget, *remoteDir, plan.VerifyCommand)
	return 0
}

func runDERPVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("derp verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", "", "DERP host IP or domain to verify.")
	port := fs.Int("port", 8443, "HTTPS DERP port.")
	stunPort := fs.Int("stun-port", 3478, "UDP STUN port.")
	insecure := fs.Bool("insecure", false, "Allow self-signed TLS certificates (IP-only DERP mode).")
	format := fs.String("format", "rich", "Output format: rich, json.")
	theme := fs.String("theme", "light", "Terminal theme.")

	valFlags := map[string]bool{"host": true, "port": true, "stun-port": true, "format": true, "theme": true}
	if exitCode, ok := parseFlagSet(fs, args, valFlags); !ok {
		return exitCode
	}
	if strings.TrimSpace(*host) == "" {
		fmt.Fprintln(stderr, "--host is required for 'derp verify'.")
		return 2
	}

	res := derp.Verify(context.Background(), *host, *port, *stunPort, *insecure)
	if strings.ToLower(*format) == "json" {
		if code := writeJSONOut(stdout, stderr, res); code != 0 {
			return code
		}
	} else {
		fmt.Fprint(stdout, ui.RenderDERPVerify(res, *theme))
	}
	if !res.Healthy {
		return 1
	}
	return 0
}

func runServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "127.0.0.1:8787", "HTTP listen address (default localhost only).")
	demo := fs.Bool("demo", false, "Serve realistic multi-cloud + WSL2 demo scenario.")
	ping := fs.Bool("ping", false, "Enable live Tailscale pings on refresh.")
	sshPort := fs.Int("ssh-port", 22, "SSH port for reachability checks.")

	if code, ok := parseFlagSet(fs, args, map[string]bool{"addr": true, "ssh-port": true}); !ok {
		return code
	}

	srv := web.NewServer(web.ServerOptions{DemoMode: *demo, LivePing: *ping, SSHPort: *sshPort})
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	fmt.Fprintf(stdout, "mesh-doctor Web Dashboard (Soft-White Alabaster UI) listening on http://%s\n", *addr)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(stderr, "Server error: %v\n", err)
		return 1
	}
	return 0
}

func collectSnapshot(ctx context.Context, demo bool) *model.MeshSnapshot {
	if demo {
		return collector.BuildDemoSnapshot()
	}
	return collector.CollectLive(ctx)
}

func parseFlagSet(fs *flag.FlagSet, args []string, valueFlags map[string]bool) (int, bool) {
	if err := fs.Parse(reorderFlags(args, valueFlags)); err != nil {
		if err == flag.ErrHelp {
			return 0, false
		}
		return 2, false
	}
	return 0, true
}

func reorderFlags(args []string, valueFlags map[string]bool) []string {
	var flagsOut, posOut []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posOut = append(posOut, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flagsOut = append(flagsOut, arg)
			if !strings.Contains(arg, "=") {
				name := strings.TrimLeft(arg, "-")
				if valueFlags[name] && i+1 < len(args) {
					i++
					flagsOut = append(flagsOut, args[i])
				}
			}
		} else {
			posOut = append(posOut, arg)
		}
	}
	return append(flagsOut, posOut...)
}

func writeJSONOut(stdout, stderr io.Writer, v any) int {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(stderr, "JSON encode error: %v\n", err)
		return 1
	}
	fmt.Fprint(stdout, buf.String())
	return 0
}
