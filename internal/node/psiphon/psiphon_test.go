package psiphon

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// fakeClient stands in for psiphon-tunnel-core: it reports one tunnel and
// waits to be stopped.
const fakeClient = `#!/bin/sh
echo '{"noticeType":"ListeningSocksProxyPort","data":{"port":1}}' >&2
echo '{"noticeType":"Tunnels","data":{"count":1}}' >&2
exec sleep 60
`

func TestManager(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs a shell")
	}
	m := New(t.TempDir(), nil)
	os.MkdirAll(filepath.Dir(m.Binary()), 0o755)        //nolint:errcheck
	os.WriteFile(m.Binary(), []byte(fakeClient), 0o755) //nolint:errcheck
	defer m.Close()

	m.Sync([]Spec{{Country: "DE", Port: Port("DE")}})
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := m.Status()
		if len(st) == 1 && st[0].State == "connected" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("status %+v", st)
		}
		time.Sleep(50 * time.Millisecond)
	}
	cfg, _ := os.ReadFile(filepath.Join(m.dir, "psiphon", "DE-41008", "config.json"))
	if len(cfg) == 0 {
		t.Fatal("no client config written")
	}

	// A tunnel the panel wants is used as it is; another country gets a
	// temporary one that ends with stop.
	if port, stop, err := m.Tunnel(context.Background(), "DE", 5*time.Second); err != nil || port != Port("DE") {
		t.Fatalf("existing tunnel %d %v", port, err)
	} else {
		stop()
	}
	port, stop, err := m.Tunnel(context.Background(), "NL", 5*time.Second)
	if err != nil || port == 0 {
		t.Fatalf("temporary tunnel %d %v", port, err)
	}
	stop()
	if st := m.Status(); len(st) != 1 {
		t.Fatalf("temporary tunnel left in the list: %+v", st)
	}
	m.Sync(nil)
	if st := m.Status(); len(st) != 0 {
		t.Fatalf("tunnels after stopping all: %+v", st)
	}
}

func TestSpecs(t *testing.T) {
	cfg := []byte(`{"outbounds":[
		{"tag":"direct","protocol":"freedom"},
		{"tag":"ps-us","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":41031}]},"_asp":{"kind":"psiphon","country":"us"}},
		{"tag":"ps-us2","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":41031}]},"_asp":{"kind":"psiphon","country":"US"}},
		{"tag":"ps-de","protocol":"socks","_aspDisabled":true,"_asp":{"kind":"psiphon","country":"DE"}}]}`)
	got := Specs(cfg)
	if len(got) != 1 || got[0].Country != "US" || got[0].Port != 41031 {
		t.Fatalf("specs %+v", got)
	}
	if Port("US") != 41031 || Port("") != BasePort {
		t.Fatalf("ports %d %d", Port("US"), Port(""))
	}
}
