package derp

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/dongbai1395491616/mesh-doctor/internal/model"
)

const stunMagicCookie uint32 = 0x2112A442

// Verify probes both HTTPS DERP availability and RFC 5389 UDP STUN binding on a private DERP node.
func Verify(ctx context.Context, host string, httpsPort, stunPort int, insecure bool) model.DERPVerifyResult {
	if httpsPort <= 0 {
		httpsPort = 8443
	}
	if stunPort <= 0 {
		stunPort = 3478
	}
	res := model.DERPVerifyResult{
		Host:      host,
		HTTPSPort: httpsPort,
		STUNPort:  stunPort,
	}

	probeHTTPS(ctx, &res, insecure)
	probeSTUN(ctx, &res)
	res.Healthy = res.HTTPSOK && res.STUNOK
	return res
}

func probeHTTPS(ctx context.Context, res *model.DERPVerifyResult, insecure bool) {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: insecure, // # noqa: ASG006 intentional for IP-only self-signed DERP verification
			MinVersion:         tls.VersionTLS12,
		},
		DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
	}
	client := &http.Client{Transport: tr, Timeout: 6 * time.Second}
	targetURL := fmt.Sprintf("https://%s/generate_204", net.JoinHostPort(res.Host, fmt.Sprintf("%d", res.HTTPSPort)))

	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		res.HTTPSError = err.Error()
		return
	}
	resp, err := client.Do(req)
	res.HTTPSMs = round1(float64(time.Since(start).Microseconds()) / 1000.0)
	if err != nil {
		res.HTTPSError = err.Error()
		return
	}
	defer resp.Body.Close()

	res.HTTPSStatus = resp.StatusCode
	res.HTTPSOK = resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusUpgradeRequired
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		res.TLSCommon = resp.TLS.PeerCertificates[0].Subject.CommonName
	}
}

func probeSTUN(ctx context.Context, res *model.DERPVerifyResult) {
	addr := net.JoinHostPort(res.Host, fmt.Sprintf("%d", res.STUNPort))
	var d net.Dialer
	d.Timeout = 4 * time.Second
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		res.STUNError = err.Error()
		return
	}
	defer conn.Close()

	reqBytes, txID, err := BuildSTUNBindingRequest()
	if err != nil {
		res.STUNError = err.Error()
		return
	}
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	start := time.Now()
	if _, err := conn.Write(reqBytes); err != nil {
		res.STUNError = err.Error()
		return
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	res.STUNMs = round1(float64(time.Since(start).Microseconds()) / 1000.0)
	if err != nil {
		res.STUNError = err.Error()
		return
	}
	mapped, err := ParseSTUNBindingResponse(buf[:n], txID)
	if err != nil {
		res.STUNError = err.Error()
		return
	}
	res.STUNOK = true
	res.STUNMappedIP = mapped
}

// BuildSTUNBindingRequest constructs a 20-byte RFC 5389 STUN Binding Request packet.
func BuildSTUNBindingRequest() ([]byte, [12]byte, error) {
	var txID [12]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return nil, txID, err
	}
	pkt := make([]byte, 20)
	binary.BigEndian.PutUint16(pkt[0:2], 0x0001)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0000)
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])
	return pkt, txID, nil
}

// ParseSTUNBindingResponse validates an RFC 5389 Binding Success Response and extracts mapped IP:port.
func ParseSTUNBindingResponse(pkt []byte, expectedTxID [12]byte) (string, error) {
	if len(pkt) < 20 {
		return "", fmt.Errorf("short STUN response (%d bytes)", len(pkt))
	}
	msgType := binary.BigEndian.Uint16(pkt[0:2])
	if msgType != 0x0101 {
		return "", fmt.Errorf("unexpected STUN message type 0x%04x", msgType)
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != stunMagicCookie {
		return "", fmt.Errorf("invalid STUN magic cookie")
	}
	for i := 0; i < 12; i++ {
		if pkt[8+i] != expectedTxID[i] {
			return "", fmt.Errorf("STUN transaction ID mismatch")
		}
	}

	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	end := 20 + msgLen
	if end > len(pkt) {
		end = len(pkt)
	}
	for off := 20; off+4 <= end; {
		attrType := binary.BigEndian.Uint16(pkt[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		valStart := off + 4
		valEnd := valStart + attrLen
		if valEnd > end {
			break
		}
		if attrType == 0x0020 {
			if addr, ok := decodeXorMappedAddr(pkt[valStart:valEnd], expectedTxID); ok {
				return addr, nil
			}
		} else if attrType == 0x0001 {
			if addr, ok := decodeMappedAddr(pkt[valStart:valEnd]); ok {
				return addr, nil
			}
		}
		padded := (attrLen + 3) &^ 3
		off = valStart + padded
	}
	return "ok", nil
}

func decodeXorMappedAddr(val []byte, txID [12]byte) (string, bool) {
	if len(val) < 8 {
		return "", false
	}
	family := val[1]
	port := binary.BigEndian.Uint16(val[2:4]) ^ uint16(stunMagicCookie>>16)
	if family == 0x01 {
		var ip [4]byte
		cookieBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(cookieBytes, stunMagicCookie)
		for i := 0; i < 4; i++ {
			ip[i] = val[4+i] ^ cookieBytes[i]
		}
		return net.JoinHostPort(net.IP(ip[:]).String(), fmt.Sprintf("%d", port)), true
	}
	if family == 0x02 && len(val) >= 20 {
		var mask [16]byte
		binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
		copy(mask[4:16], txID[:])
		var ip [16]byte
		for i := 0; i < 16; i++ {
			ip[i] = val[4+i] ^ mask[i]
		}
		return net.JoinHostPort(net.IP(ip[:]).String(), fmt.Sprintf("%d", port)), true
	}
	return "", false
}

func decodeMappedAddr(val []byte) (string, bool) {
	if len(val) < 8 || val[1] != 0x01 {
		return "", false
	}
	port := binary.BigEndian.Uint16(val[2:4])
	ip := net.IP(val[4:8])
	return net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port)), true
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10.0
}
