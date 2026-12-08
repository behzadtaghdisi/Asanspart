package singbox

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"strings"
	"testing"
)

func TestBuildConfig(t *testing.T) {
	cfg, err := BuildConfig([]Inbound{
		{Tag: "hy2", Port: 8443, Bridge: 40001,
			Options: json.RawMessage(`{"type":"hysteria2","up_mbps":100,"_asp":{"x":1},"tls":{"enabled":true,"_aspCertId":3}}`),
			Users: []User{
				{Name: "7", UUID: "u-7", JSON: json.RawMessage(`{"name":"7","password":"p7"}`)},
				{Name: "8", UUID: "u-8", JSON: json.RawMessage(`{"name":"8","password":"p8"}`)},
			}},
		{Tag: "wg-sb", Port: 51820, Bridge: 40002, WireGuard: &WireGuard{PrivateKey: "k", Address: "10.66.0.1/16"},
			Users: []User{{UUID: "u-7", Source: "10.66.0.9", JSON: json.RawMessage(`{"public_key":"pk","allowed_ips":["10.66.0.9/32"]}`)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Inbounds  []map[string]any `json:"inbounds"`
		Endpoints []map[string]any `json:"endpoints"`
		Outbounds []map[string]any `json:"outbounds"`
		Route     struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(cfg, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Inbounds) != 1 || c.Inbounds[0]["tag"] != "hy2" || c.Inbounds[0]["listen_port"] != float64(8443) {
		t.Fatalf("inbounds: %v", c.Inbounds)
	}
	if _, ok := c.Inbounds[0]["_asp"]; ok || strings.Contains(string(cfg), "_aspCertId") {
		t.Fatal("panel keys reached sing-box")
	}
	if n := len(c.Inbounds[0]["users"].([]any)); n != 2 {
		t.Fatalf("%d users", n)
	}
	if len(c.Endpoints) != 1 || c.Endpoints[0]["type"] != "wireguard" || len(c.Endpoints[0]["peers"].([]any)) != 1 {
		t.Fatalf("endpoints: %v", c.Endpoints)
	}
	if len(c.Outbounds) != 3 {
		t.Fatalf("outbounds: %v", c.Outbounds)
	}
	for _, o := range c.Outbounds {
		if o["type"] != "vless" || o["server"] != "127.0.0.1" || o["packet_encoding"] != "xudp" {
			t.Fatalf("outbound %v", o)
		}
	}
	// One rule per user, then the catch-all refusal.
	if len(c.Route.Rules) != 4 || c.Route.Rules[3]["action"] != "reject" {
		t.Fatalf("rules: %v", c.Route.Rules)
	}
	if r := c.Route.Rules[0]; r["outbound"] != "hy2|7" {
		t.Fatalf("first rule %v", r)
	}
	if _, err := BuildConfig([]Inbound{{Tag: "x", Port: 1, Bridge: 2, Options: json.RawMessage(`{"type":"vmess"}`)}}); err == nil {
		t.Fatal("unknown type accepted")
	}
}

func TestProgram(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("\x7fELF fake")
	tw.WriteHeader(&tar.Header{Name: "sing-box-1.13.4-linux-amd64/LICENSE", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
	tw.Write([]byte("hi"))
	tw.WriteHeader(&tar.Header{Name: "sing-box-1.13.4-linux-amd64/sing-box", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
	tw.Write(body)
	tw.Close()
	gz.Close()
	got, err := program(buf.Bytes())
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("archive: %q %v", got, err)
	}
	if got, err := program(body); err != nil || !bytes.Equal(got, body) {
		t.Fatal("plain program not taken")
	}
	if _, err := program([]byte("hello")); err == nil {
		t.Fatal("junk taken")
	}
}

func TestVersions(t *testing.T) {
	for v, ok := range map[string]bool{"1.13.4": true, "1.14.0-beta.2": true, "1.13": false, "v1.13.4": false, "1.2.3;rm": false} {
		if validVersion(v) != ok {
			t.Errorf("%s", v)
		}
	}
	if u := ArchiveURL("1.13.4", "arm64"); u != "https://github.com/SagerNet/sing-box/releases/download/v1.13.4/sing-box-1.13.4-linux-arm64.tar.gz" {
		t.Fatal(u)
	}
}
