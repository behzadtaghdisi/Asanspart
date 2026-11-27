package engine

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"

	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

const (
	uuidA = "d342d11e-d424-4583-b36e-524ab1f0afa4"
	uuidB = "b831381d-6324-4d53-ad4f-8cda48b30811"
)

func serverConfig(port int, extra string) []byte {
	return []byte(fmt.Sprintf(`{
		"log": {"loglevel": "warning"},
		"inbounds": [
			{"tag": "vless-in", "listen": "127.0.0.1", "port": %d, "protocol": "vless",
			 "settings": {"decryption": "none", "clients": [{"id": "ffffffff-ffff-ffff-ffff-ffffffffffff"}]}}
			%s
		],
		"outbounds": [{"protocol": "freedom", "tag": "direct"}]
	}`, port, extra))
}

// startClient runs a second Xray as a client: SOCKS in, VLESS out.
func startClient(t *testing.T, serverPort int, uuid string) int {
	t.Helper()
	socks := freePort(t)
	cfg := fmt.Sprintf(`{
		"log": {"loglevel": "warning"},
		"inbounds": [{"listen": "127.0.0.1", "port": %d, "protocol": "socks", "settings": {"udp": false}}],
		"outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": "127.0.0.1", "port": %d,
			"users": [{"id": "%s", "encryption": "none"}]}]}}]
	}`, socks, serverPort, uuid)
	c, err := serial.LoadJSONConfig(strings.NewReader(cfg))
	if err != nil {
		t.Fatal(err)
	}
	inst, err := core.New(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inst.Close() })
	return socks
}

func fetch(socksPort int, target string) ([]byte, error) {
	proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", socksPort))
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	res, err := client.Get(target)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	return io.ReadAll(res.Body)
}

func TestRealConnectionTrafficAndLiveUserChanges(t *testing.T) {
	payload := bytes.Repeat([]byte("asanspart"), 20000) // 180 KB
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(payload) }))
	defer target.Close()

	port := freePort(t)
	e := New()
	defer e.Close()
	ctx := context.Background()
	both := map[string][]xrayconf.Client{"vless-in": {{ID: 1, UUID: uuidA}, {ID: 2, UUID: uuidB}}}

	res, err := e.Apply(ctx, State{Config: serverConfig(port, ""), Clients: both})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Restarted || !e.Running() {
		t.Fatalf("first apply should start Xray: %+v", res)
	}

	socksA := startClient(t, port, uuidA)
	body, err := fetch(socksA, target.URL)
	if err != nil || len(body) != len(payload) {
		t.Fatalf("fetch through the node: %d bytes, %v", len(body), err)
	}
	traffic := e.TakeTraffic()
	if a := traffic[1]; a.Down < int64(len(payload)) || a.Up == 0 {
		t.Fatalf("user 1 traffic %+v", a)
	}
	if _, ok := traffic[2]; ok {
		t.Fatalf("user 2 moved no traffic: %+v", traffic)
	}
	if again := e.TakeTraffic(); len(again) != 0 {
		t.Fatalf("traffic counted twice: %+v", again)
	}

	// The placeholder client in the panel's config never reaches Xray.
	if _, err := fetch(startClient(t, port, "ffffffff-ffff-ffff-ffff-ffffffffffff"), target.URL); err == nil {
		t.Fatal("a client written in the config was accepted")
	}

	// Removing user 1 works without a restart and locks it out.
	res, err = e.Apply(ctx, State{Config: serverConfig(port, ""), Clients: map[string][]xrayconf.Client{"vless-in": {{ID: 2, UUID: uuidB}}}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Restarted || res.Removed != 1 || res.Added != 0 {
		t.Fatalf("live removal: %+v", res)
	}
	if _, err := fetch(socksA, target.URL); err == nil {
		t.Fatal("removed user still connects")
	}
	socksB := startClient(t, port, uuidB)
	if _, err := fetch(socksB, target.URL); err != nil {
		t.Fatalf("remaining user cut off: %v", err)
	}

	// Adding it back is live too.
	res, err = e.Apply(ctx, State{Config: serverConfig(port, ""), Clients: both})
	if err != nil || res.Restarted || res.Added != 1 {
		t.Fatalf("live add: %+v %v", res, err)
	}
	if _, err := fetch(socksA, target.URL); err != nil {
		t.Fatalf("re-added user cannot connect: %v", err)
	}

	// A config change restarts Xray and keeps the counted traffic.
	ssPort := freePort(t)
	extra := fmt.Sprintf(`, {"tag": "ss-in", "listen": "127.0.0.1", "port": %d, "protocol": "shadowsocks",
		"settings": {"method": "2022-blake3-aes-256-gcm", "password": "YctPZ6U7xPPcU+gp3u+0tx/tRizJN9K8y+uKlW2qjlI=", "network": "tcp"}}`, ssPort)
	withSS := map[string][]xrayconf.Client{
		"vless-in": both["vless-in"],
		"ss-in":    {{ID: 1, SSKey: "c29tZS1rZXktdGhhdC1pcy10aGlydHktdHdvLWJ5dGVzIQ=="}},
	}
	res, err = e.Apply(ctx, State{Config: serverConfig(port, extra), Clients: withSS})
	if err != nil || !res.Restarted {
		t.Fatalf("config change: %+v %v", res, err)
	}
	if tr := e.TakeTraffic(); tr[1].Down == 0 || tr[2].Down == 0 {
		t.Fatalf("traffic before the restart was lost: %+v", tr)
	}
	// Shadowsocks 2022 users are added live as well.
	withSS["ss-in"] = append(withSS["ss-in"], xrayconf.Client{ID: 2, SSKey: "b3RoZXIta2V5LXRoYXQtaXMtdGhpcnR5LXR3by1ieXRlcyE="})
	if res, err = e.Apply(ctx, State{Config: serverConfig(port, extra), Clients: withSS}); err != nil || res.Added != 1 {
		t.Fatalf("live add to Shadowsocks 2022: %+v %v", res, err)
	}

	// A broken config is refused and the old one keeps running.
	if _, err := e.Apply(ctx, State{Config: []byte(`{"inbounds": [{"protocol": "vless", "port": 1}]}`), Clients: both}); err == nil {
		t.Fatal("broken config accepted")
	}
	if _, err := fetch(socksB, target.URL); err != nil {
		t.Fatalf("node stopped serving after a refused config: %v", err)
	}
}

func TestTrojanUsersBuild(t *testing.T) {
	port := freePort(t)
	e := New()
	defer e.Close()
	cfg := fmt.Sprintf(`{"inbounds": [{"tag": "tj", "listen": "127.0.0.1", "port": %d, "protocol": "trojan", "settings": {}}],
		"outbounds": [{"protocol": "freedom"}]}`, port)
	ctx := context.Background()
	if _, err := e.Apply(ctx, State{Config: []byte(cfg), Clients: map[string][]xrayconf.Client{"tj": {{ID: 7, Password: "secret-a"}}}}); err != nil {
		t.Fatal(err)
	}
	res, err := e.Apply(ctx, State{Config: []byte(cfg), Clients: map[string][]xrayconf.Client{"tj": {{ID: 7, Password: "secret-b"}, {ID: 8, Password: "secret-c"}}}})
	if err != nil {
		t.Fatal(err)
	}
	// User 7's password changed: removed and added again; user 8 is new.
	if res.Restarted || res.Removed != 1 || res.Added != 2 {
		t.Fatalf("trojan sync %+v", res)
	}
}
