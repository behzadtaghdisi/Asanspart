package outbound

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestRealCores feeds every generated outbound to real Xray and sing-box
// binaries. It is skipped unless XRAY_BIN and/or SINGBOX_BIN point to them:
//
//	XRAY_BIN=/path/to/xray SINGBOX_BIN=/path/to/sing-box go test ./internal/outbound -run RealCores
//
// sing-box must be built with with_quic, with_utls and with_wireguard; Naive
// outbounds are left out because they need a special build.
func TestRealCores(t *testing.T) {
	xrayBin, singboxBin := os.Getenv("XRAY_BIN"), os.Getenv("SINGBOX_BIN")
	if xrayBin == "" && singboxBin == "" {
		t.Skip("set XRAY_BIN and/or SINGBOX_BIN to check generated configs with real cores")
	}

	var xrayOut, sbOut, sbEndpoints []any
	for i, tc := range linkCases() {
		s, err := ParseLink(tc.link)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		tag := fmt.Sprintf("out-%d", i)
		if x, err := s.ToXray(tag); err == nil {
			xrayOut = append(xrayOut, x)
		}
		if s.Protocol == Naive {
			continue
		}
		if sb, err := s.ToSingbox(tag); err == nil {
			if sb.Endpoint {
				sbEndpoints = append(sbEndpoints, sb.Value)
			} else {
				sbOut = append(sbOut, sb.Value)
			}
		}
	}
	dir := t.TempDir()

	if xrayBin != "" {
		cfg := map[string]any{
			"log":       map[string]any{"loglevel": "warning"},
			"outbounds": append(xrayOut, map[string]any{"tag": "direct", "protocol": "freedom"}),
		}
		path := writeJSON(t, dir, "xray.json", cfg)
		if out, err := exec.Command(xrayBin, "run", "-test", "-c", path).CombinedOutput(); err != nil {
			t.Errorf("xray rejected %d outbounds: %v\n%s", len(xrayOut), err, out)
		}
	}
	if singboxBin != "" {
		cfg := map[string]any{
			"log":       map[string]any{"level": "warn"},
			"outbounds": append(sbOut, map[string]any{"type": "direct", "tag": "direct"}),
			"endpoints": sbEndpoints,
		}
		path := writeJSON(t, dir, "singbox.json", cfg)
		if out, err := exec.Command(singboxBin, "check", "-c", path).CombinedOutput(); err != nil {
			t.Errorf("sing-box rejected %d outbounds and %d endpoints: %v\n%s", len(sbOut), len(sbEndpoints), err, out)
		}
	}
}

func writeJSON(t *testing.T, dir, name string, v any) string {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
