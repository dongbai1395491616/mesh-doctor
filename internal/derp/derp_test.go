package derp

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestBuildDERPPlanIPAndDomainModes(t *testing.T) {
	plan, err := BuildPlan(PlanOptions{
		Host:          "118.25.0.21",
		RegionID:      901,
		RegionCode:    "cn-sh",
		HTTPSPort:     8443,
		STUNPort:      3478,
		VerifyClients: true,
	})
	if err != nil {
		t.Fatalf("BuildPlan failed: %v", err)
	}
	if !plan.IPMode || !strings.Contains(plan.DockerComposeYML, "DERP_VERIFY_CLIENTS=true") || !strings.Contains(plan.DockerComposeYML, "tailscaled.sock") {
		t.Fatalf("unexpected compose output:\n%s", plan.DockerComposeYML)
	}
	if !strings.Contains(plan.TailscaleACLJSON, `"InsecureForTests": true`) || !strings.Contains(plan.TailscaleACLJSON, `"DERPPort": 8443`) {
		t.Fatalf("unexpected ACL JSON:\n%s", plan.TailscaleACLJSON)
	}
}

func TestSTUNPacketAndLiveLoopbackVerify(t *testing.T) {
	// Start local HTTPS /generate_204 mock DERP server
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()
	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	httpsPort, _ := strconv.Atoi(u.Port())

	// Start local RFC 5389 UDP STUN mock responder
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	stunPort := pc.LocalAddr().(*net.UDPAddr).Port

	go func() {
		buf := make([]byte, 512)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil || n < 20 {
			return
		}
		resp := make([]byte, 32)
		binary.BigEndian.PutUint16(resp[0:2], 0x0101)
		binary.BigEndian.PutUint16(resp[2:4], 12)
		binary.BigEndian.PutUint32(resp[4:8], stunMagicCookie)
		copy(resp[8:20], buf[8:20])
		binary.BigEndian.PutUint16(resp[20:22], 0x0020) // XOR-MAPPED-ADDRESS
		binary.BigEndian.PutUint16(resp[22:24], 8)
		resp[25] = 0x01
		udpAddr := addr.(*net.UDPAddr)
		binary.BigEndian.PutUint16(resp[26:28], uint16(udpAddr.Port)^uint16(stunMagicCookie>>16))
		v4 := udpAddr.IP.To4()
		cookieBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(cookieBytes, stunMagicCookie)
		for i := 0; i < 4; i++ {
			resp[28+i] = v4[i] ^ cookieBytes[i]
		}
		_, _ = pc.WriteTo(resp, addr)
	}()

	res := Verify(context.Background(), "127.0.0.1", httpsPort, stunPort, true)
	if !res.Healthy || !res.HTTPSOK || !res.STUNOK || !strings.HasPrefix(res.STUNMappedIP, "127.0.0.1:") {
		t.Fatalf("expected healthy loopback DERP+STUN verify, got %+v", res)
	}
}
