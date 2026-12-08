package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/node/singbox"
	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
)

// fakeSingBox installs a stand-in for the sing-box program that accepts
// every config and keeps running.
func fakeSingBox(t *testing.T, dataDir string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell")
	}
	dir := filepath.Join(dataDir, "singbox")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\ncase \"$1\" in\n  version) echo 'sing-box version 1.14.8';;\n  check) exit 0;;\n  run) exec sleep 300;;\nesac\n"
	if err := os.WriteFile(filepath.Join(dir, "sing-box"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

// TestSingBoxBridge checks the Xray side of a sing-box inbound: its users
// arrive on a local VLESS inbound with the inbound's tag, as themselves,
// and are counted; sing-box gets a config with them.
func TestSingBoxBridge(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("through the bridge")) }))
	defer target.Close()

	data := t.TempDir()
	fakeSingBox(t, data)
	sb := singbox.New(data, nil)
	e := New()
	e.SetSingBox(sb)
	defer e.Close()

	port := freePort(t)
	config := []byte(fmt.Sprintf(`{
		"inbounds": [
			{"tag": "vless-in", "listen": "127.0.0.1", "port": %d, "protocol": "vless", "settings": {"decryption": "none"}},
			{"tag": "hy2", "port": 8443, "protocol": "singbox",
			 "settings": {"type": "hysteria2", "tls": {"enabled": true, "certificate": ["x"], "key": ["y"]}}}
		],
		"outbounds": [{"protocol": "freedom", "tag": "direct"}]
	}`, port))
	clients := map[string][]xrayconf.Client{"hy2": {{ID: 7, UUID: uuidA, Password: "p7"}}}
	if _, err := e.Apply(context.Background(), State{Config: config, Clients: clients}); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	bridge := e.sbPorts["hy2"]
	r := e.inbounds["hy2"]
	e.mu.Unlock()
	if bridge == 0 || r == nil || r.sb == nil || r.in.Protocol != xrayconf.VLESS {
		t.Fatalf("no bridge for the sing-box inbound: port %d, %+v", bridge, r)
	}
	if body, err := fetch(startClient(t, bridge, uuidA), target.URL); err != nil || string(body) != "through the bridge" {
		t.Fatalf("user through the bridge: %q %v", body, err)
	}
	if _, err := fetch(startClient(t, bridge, uuidB), target.URL); err == nil {
		t.Fatal("a stranger was let through the bridge")
	}
	if tr := e.TakeTraffic()[7]; tr.Down == 0 {
		t.Fatalf("bridge traffic not counted: %+v", tr)
	}

	// sing-box got the inbound with the user and a way to Xray.
	var cfg struct {
		Inbounds []struct {
			Tag   string            `json:"tag"`
			Users []json.RawMessage `json:"users"`
		} `json:"inbounds"`
		Outbounds []struct {
			UUID string `json:"uuid"`
			Port int    `json:"server_port"`
		} `json:"outbounds"`
	}
	var b []byte
	for i := 0; i < 50; i++ {
		if b, _ = os.ReadFile(filepath.Join(data, "singbox", "config.json")); len(b) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatalf("sing-box config: %v (%s)", err, b)
	}
	if len(cfg.Inbounds) != 1 || cfg.Inbounds[0].Tag != "hy2" || len(cfg.Inbounds[0].Users) != 1 {
		t.Fatalf("sing-box inbounds: %s", b)
	}
	if len(cfg.Outbounds) != 1 || cfg.Outbounds[0].UUID != uuidA || cfg.Outbounds[0].Port != bridge {
		t.Fatalf("sing-box outbounds: %s", b)
	}
	if st := sb.Status(); !st.Installed || st.Version != "1.14.8" {
		t.Fatalf("status %+v", st)
	}

	// A new user goes live on the bridge without restarting Xray.
	clients["hy2"] = append(clients["hy2"], xrayconf.Client{ID: 8, UUID: uuidB, Password: "p8"})
	res, err := e.Apply(context.Background(), State{Config: config, Clients: clients})
	if err != nil || res.Restarted || res.Added != 1 {
		t.Fatalf("adding a user: %+v %v", res, err)
	}
	if _, err := fetch(startClient(t, bridge, uuidB), target.URL); err != nil {
		t.Fatalf("new user through the bridge: %v", err)
	}
}

// TestSingBoxMissing: without sing-box its inbounds do not run, and the rest
// of the node works.
func TestSingBoxMissing(t *testing.T) {
	e := New()
	e.SetSingBox(singbox.New(t.TempDir(), nil))
	defer e.Close()
	port := freePort(t)
	config := []byte(fmt.Sprintf(`{
		"inbounds": [
			{"tag": "vless-in", "listen": "127.0.0.1", "port": %d, "protocol": "vless", "settings": {"decryption": "none"}},
			{"tag": "hy2", "port": 8443, "protocol": "singbox",
			 "settings": {"type": "hysteria2", "tls": {"enabled": true}}}
		],
		"outbounds": [{"protocol": "freedom", "tag": "direct"}]
	}`, port))
	if _, err := e.Apply(context.Background(), State{Config: config, Clients: map[string][]xrayconf.Client{"hy2": {{ID: 7, UUID: uuidA}}}}); err != nil {
		t.Fatal(err)
	}
	if e.SingBoxError() == "" {
		t.Fatal("no word that sing-box is missing")
	}
}
