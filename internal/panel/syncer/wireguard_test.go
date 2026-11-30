package syncer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/auth"
	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/internal/db/dbtest"
	"github.com/behzadtaghdisi/asanspart/internal/node/agent"
	"github.com/behzadtaghdisi/asanspart/internal/warp"
)

// TestWireGuardEndToEnd runs WireGuard through a real node: the client uses
// the wireguard:// link from the subscription, its traffic is counted for
// the user (Xray knows WireGuard peers only by key; the node maps the tunnel
// address back to the user), a second user is added without dropping the
// first, and a disabled user is cut off.
func TestWireGuardEndToEnd(t *testing.T) {
	pool := dbtest.New(t)
	box, _ := auth.NewSecretBox(make([]byte, 32))
	svc := core.New(pool, box)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.EnsureBuiltinRoles(ctx)                       //nolint:errcheck
	svc.CreateOwner(ctx, "owner", "owner-password-1") //nolint:errcheck
	var ownerID int64
	pool.QueryRow(ctx, "SELECT id FROM admins").Scan(&ownerID) //nolint:errcheck
	owner, _ := svc.ActorFor(ctx, ownerID)

	dir, apiPort := t.TempDir(), freePort(t)
	key, _ := agent.Init(dir, apiPort)
	node, err := agent.New(agent.Config{Listen: fmt.Sprintf("127.0.0.1:%d", apiPort), DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- node.Run(ctx) }()
	defer func() { cancel(); <-done }()
	time.Sleep(200 * time.Millisecond)

	serverKey, _, _ := warp.NewKey()
	wgPort := freePort(t)
	profile, err := svc.CreateProfile(ctx, owner, core.ProfileInput{Name: "wg", Config: json.RawMessage(fmt.Sprintf(`{
		"log": {"loglevel": "warning"},
		"inbounds": [{"tag": "wg", "listen": "127.0.0.1", "port": %d, "protocol": "wireguard",
			"settings": {"secretKey": %q, "mtu": 1420}, "_asp": {"subnet": "10.77.0.0/16"}}],
		"outbounds": [{"protocol": "freedom", "tag": "direct"}]}`, wgPort, serverKey))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateNode(ctx, owner, core.NodeInput{Name: "local", Address: "127.0.0.1", Key: key.Encode(), ProfileID: &profile.ID}); err != nil {
		t.Fatal(err)
	}
	user, err := svc.CreateUser(ctx, owner, core.UserInput{Username: "wg-user", TrafficLimitBytes: 1 << 30, Days: 30})
	if err != nil {
		t.Fatal(err)
	}
	s := New(svc, nil)
	s.Tick(ctx)
	sub, err := svc.Subscription(ctx, user.SubToken)
	if err != nil || len(sub.Links) != 1 || !strings.HasPrefix(sub.Links[0], "wireguard://") {
		t.Fatalf("subscription %v %v", sub, err)
	}
	if !strings.Contains(sub.Links[0], "10.77.") {
		t.Fatalf("the link does not use the inbound's subnet: %s", sub.Links[0])
	}

	payload := bytes.Repeat([]byte("w"), 200_000)
	// The tunnel's stack refuses loopback destinations, as a real one
	// should; the target listens on this machine's own address.
	ln, err := net.Listen("tcp", localIP(t)+":0")
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(payload) }))
	target.Listener.Close()
	target.Listener = ln
	target.Start()
	defer target.Close()
	socks := clientFromLink(t, sub.Links[0])
	if n, err := fetch(socks, target.URL); err != nil || n != len(payload) {
		t.Fatalf("through WireGuard: %d bytes, %v", n, err)
	}

	// A second user joins; the first keeps working.
	second, _ := svc.CreateUser(ctx, owner, core.UserInput{Username: "wg-second", TrafficLimitBytes: 1 << 30, Days: 30})
	s.Tick(ctx)
	if n, err := fetch(socks, target.URL); err != nil || n != len(payload) {
		t.Fatalf("after another user was added: %d bytes, %v", n, err)
	}
	sub2, _ := svc.Subscription(ctx, second.SubToken)
	socks2 := clientFromLink(t, sub2.Links[0])
	if n, err := fetch(socks2, target.URL); err != nil || n != len(payload) {
		t.Fatalf("the second user: %d bytes, %v", n, err)
	}

	s.Tick(ctx)
	u, _ := svc.GetUser(ctx, owner, user.ID)
	if u.TrafficUsedBytes < 2*int64(len(payload)) {
		t.Fatalf("WireGuard traffic not counted for the user: %d", u.TrafficUsedBytes)
	}
	u2, _ := svc.GetUser(ctx, owner, second.ID)
	if u2.TrafficUsedBytes < int64(len(payload)) || u2.TrafficUsedBytes > u.TrafficUsedBytes {
		t.Fatalf("second user's traffic %d (first %d)", u2.TrafficUsedBytes, u.TrafficUsedBytes)
	}

	// Disabled: the peer is removed and the tunnel stops working.
	if _, err := svc.UpdateUser(ctx, owner, user.ID, core.UserPatch{Enabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	s.Tick(ctx)
	if _, err := fetch(socks, target.URL); err == nil {
		t.Fatal("a disabled WireGuard user still gets through")
	}
	if n, err := fetch(socks2, target.URL); err != nil || n != len(payload) {
		t.Fatalf("the other user lost the tunnel: %d %v", n, err)
	}
}

func localIP(t *testing.T) string {
	t.Helper()
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil {
			return n.IP.String()
		}
	}
	t.Skip("no non-loopback IPv4 address")
	return ""
}
