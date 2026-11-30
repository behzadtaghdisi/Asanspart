package syncer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	xcore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"

	"github.com/behzadtaghdisi/asanspart/internal/auth"
	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/internal/db/dbtest"
	"github.com/behzadtaghdisi/asanspart/internal/node/agent"
	"github.com/behzadtaghdisi/asanspart/internal/node/nodeapi"
	"github.com/behzadtaghdisi/asanspart/internal/outbound"
	"github.com/behzadtaghdisi/asanspart/internal/probe"
)

func TestMain(m *testing.M) {
	auth.PasswordParams = auth.Argon2Params{Memory: 1024, Time: 1, Threads: 1}
	os.Exit(m.Run())
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// clientFromLink runs Xray as a client app would, from a subscription link,
// with a local SOCKS port.
func clientFromLink(t *testing.T, link string) int {
	t.Helper()
	spec, err := outbound.ParseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	out, err := spec.ToXray("proxy")
	if err != nil {
		t.Fatal(err)
	}
	// A WireGuard client run as root would use a kernel TUN, and traffic to
	// 127.0.0.1 would then skip the tunnel; phones use a userspace one.
	if out["protocol"] == "wireguard" {
		if st, ok := out["settings"].(map[string]any); ok {
			st["noKernelTun"] = true
		}
	}
	socks := freePort(t)
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  []any{map[string]any{"listen": "127.0.0.1", "port": socks, "protocol": "socks", "settings": map[string]any{}}},
		"outbounds": []any{out},
	}
	b, _ := json.Marshal(cfg)
	c, err := serial.LoadJSONConfig(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	inst, err := xcore.New(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inst.Close() })
	return socks
}

func fetch(socks int, target string) (int, error) {
	proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", socks))
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	res, err := hc.Get(target)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	return len(b), err
}

// TestEndToEnd runs the whole chain: a panel with a real database and a real
// node with Xray. The syncer pushes the user to the node, a client connects
// with the link from the user's subscription, the traffic comes back to the
// panel, and disabling the user cuts it off.
func TestEndToEnd(t *testing.T) {
	pool := dbtest.New(t)
	box, _ := auth.NewSecretBox(make([]byte, 32))
	svc := core.New(pool, box)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.EnsureBuiltinRoles(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateOwner(ctx, "owner", "owner-password-1"); err != nil {
		t.Fatal(err)
	}
	var ownerID int64
	pool.QueryRow(ctx, "SELECT id FROM admins").Scan(&ownerID) //nolint:errcheck
	owner, err := svc.ActorFor(ctx, ownerID)
	if err != nil {
		t.Fatal(err)
	}

	// The node.
	dir, apiPort := t.TempDir(), freePort(t)
	key, err := agent.Init(dir, apiPort)
	if err != nil {
		t.Fatal(err)
	}
	node, err := agent.New(agent.Config{Listen: fmt.Sprintf("127.0.0.1:%d", apiPort), DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- node.Run(ctx) }()
	defer func() { cancel(); <-done }()
	time.Sleep(200 * time.Millisecond)

	// The panel's setup: a profile with a VLESS inbound, the node, a user.
	vlessPort := freePort(t)
	profile, err := svc.CreateProfile(ctx, owner, core.ProfileInput{Name: "e2e", Config: json.RawMessage(fmt.Sprintf(`{
		"log": {"loglevel": "warning"},
		"inbounds": [{"tag": "vless-tcp", "listen": "127.0.0.1", "port": %d, "protocol": "vless", "settings": {"decryption": "none"}}],
		"outbounds": [{"protocol": "freedom", "tag": "direct"}]}`, vlessPort))})
	if err != nil {
		t.Fatal(err)
	}
	n, err := svc.CreateNode(ctx, owner, core.NodeInput{Name: "local", Address: "127.0.0.1", Key: key.Encode(), ProfileID: &profile.ID})
	if err != nil {
		t.Fatal(err)
	}
	user, err := svc.CreateUser(ctx, owner, core.UserInput{Username: "e2e-user", TrafficLimitBytes: 1 << 30, Days: 30})
	if err != nil {
		t.Fatal(err)
	}

	s := New(svc, nil)
	s.Tick(ctx)
	got, _ := svc.GetNode(ctx, owner, n.ID)
	if !got.Connected || got.LastError != "" || got.XrayVersion == "" {
		t.Fatalf("node after sync: %+v", got)
	}

	sub, err := svc.Subscription(ctx, user.SubToken)
	if err != nil || len(sub.Links) != 1 {
		t.Fatalf("subscription %v %v", sub, err)
	}
	if !strings.Contains(sub.Links[0], fmt.Sprintf("@127.0.0.1:%d", vlessPort)) {
		t.Fatalf("link %s", sub.Links[0])
	}

	payload := bytes.Repeat([]byte("x"), 300_000)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(payload) }))
	defer target.Close()

	socks := clientFromLink(t, sub.Links[0])
	if size, err := fetch(socks, target.URL); err != nil || size != len(payload) {
		t.Fatalf("browse through the node: %d bytes, %v", size, err)
	}

	s.Tick(ctx) // collect traffic
	u, _ := svc.GetUser(ctx, owner, user.ID)
	if u.TrafficUsedBytes < int64(len(payload)) || u.LastOnlineAt == nil {
		t.Fatalf("traffic not counted: used %d", u.TrafficUsedBytes)
	}
	got, _ = svc.GetNode(ctx, owner, n.ID)
	if got.TrafficDownBytes < int64(len(payload)) {
		t.Fatalf("node traffic %d", got.TrafficDownBytes)
	}

	// An outbound tested from the node.
	trace := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ip=192.0.2.44\nloc=NL\n")) }))
	defer trace.Close()
	probe.TraceURL = trace.URL
	pr, err := s.Probe(ctx, n.ID, nodeapi.ProbeRequest{Outbound: json.RawMessage(`{"protocol":"freedom"}`)})
	if err != nil || !pr.OK || pr.ExitIP != "192.0.2.44" || pr.Country != "NL" {
		t.Fatalf("probe from the node: %+v %v", pr, err)
	}

	// Disabling the user takes it off the node at the next sync.
	if _, err := svc.UpdateUser(ctx, owner, user.ID, core.UserPatch{Enabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	s.Tick(ctx)
	if _, err := fetch(socks, target.URL); err == nil {
		t.Fatal("a disabled user still connects")
	}
	// And enabling brings it back.
	if _, err := svc.UpdateUser(ctx, owner, user.ID, core.UserPatch{Enabled: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	s.Tick(ctx)
	if _, err := fetch(socks, target.URL); err != nil {
		t.Fatalf("re-enabled user cannot connect: %v", err)
	}

	// A user whose traffic runs out is cut off too.
	if _, err := pool.Exec(ctx, "UPDATE users SET traffic_limit_bytes = traffic_used_bytes + 1000 WHERE id = $1", user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fetch(socks, target.URL); err != nil {
		t.Fatalf("fetch before the limit: %v", err)
	}
	s.Tick(ctx) // counts the traffic: over the limit
	if u, _ := svc.GetUser(ctx, owner, user.ID); u.Status != "limited" {
		t.Fatalf("status %s", u.Status)
	}
	s.Tick(ctx) // removes the user
	if _, err := fetch(socks, target.URL); err == nil {
		t.Fatal("a user over its limit still connects")
	}
}

func ptr[T any](v T) *T { return &v }
