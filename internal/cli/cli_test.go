package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestCLIDemoDoctorMatrixConflictProbeAndDERPInit(t *testing.T) {
	var out, errBuf bytes.Buffer

	code := Run([]string{"doctor", "--demo", "--theme", "mono", "--lang", "zh"}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "WSL_ASLEEP_OR_SSHD_DOWN") || !strings.Contains(out.String(), "WAN_DOWN_LAN_ALIVE") {
		t.Fatalf("doctor --demo failed (code=%d): err=%s out=%s", code, errBuf.String(), out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = Run([]string{"doctor", "--demo", "--format", "json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("doctor json failed: %s", errBuf.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("invalid JSON from doctor: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	code = Run([]string{"derp", "init", "--host", "118.25.0.21", "--region-id", "901", "--theme", "mono"}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "docker-compose.yml") || !strings.Contains(out.String(), "tailscaled.sock") {
		t.Fatalf("derp init failed (code=%d): %s %s", code, errBuf.String(), out.String())
	}
}
