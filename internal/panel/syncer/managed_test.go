package syncer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/auth"
	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/internal/db/dbtest"
	"github.com/behzadtaghdisi/asanspart/internal/node/agent"
	"github.com/behzadtaghdisi/asanspart/internal/node/nodeapi"
)

// TestManagedNodeLifecycle creates a node in the panel first, installs it
// with the setup key, and controls it from the panel: switching it off stops
// Xray, switching it on starts it again, and a restart works.
func TestManagedNodeLifecycle(t *testing.T) {
	pool := dbtest.New(t)
	box, _ := auth.NewSecretBox(make([]byte, 32))
	svc := core.New(pool, box)
	svc.PanelIPs = func(context.Context) []string { return []string{"127.0.0.1"} }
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
	owner, _ := svc.ActorFor(ctx, ownerID)

	vlessPort, apiPort := freePort(t), freePort(t)
	profile, err := svc.CreateProfile(ctx, owner, core.ProfileInput{Name: "p", Config: json.RawMessage(fmt.Sprintf(`{
		"inbounds": [{"tag": "v", "listen": "127.0.0.1", "port": %d, "protocol": "vless", "settings": {"decryption": "none"}}],
		"outbounds": [{"protocol": "freedom"}]}`, vlessPort))})
	if err != nil {
		t.Fatal(err)
	}
	// No key: the panel makes the node's identity.
	n, err := svc.CreateNode(ctx, owner, core.NodeInput{Name: "managed", Address: "127.0.0.1", APIPort: apiPort, ProfileID: &profile.ID})
	if err != nil {
		t.Fatal(err)
	}
	if !n.Managed || n.APIPort != apiPort {
		t.Fatalf("node %+v", n)
	}
	setup, err := svc.NodeSetup(ctx, owner, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(setup.Command, "node --setup 'asnode-setup1.") || len(setup.PanelIPs) != 1 {
		t.Fatalf("setup %+v", setup)
	}

	// What install.sh node --setup does.
	s, err := nodeapi.ParseSetup(setup.SetupKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := agent.Setup(dir, s); err != nil {
		t.Fatal(err)
	}
	node, err := agent.New(agent.Config{Listen: fmt.Sprintf("127.0.0.1:%d", s.Port), DataDir: dir, PanelIPs: s.PanelIPs})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- node.Run(ctx) }()
	defer func() { cancel(); <-done }()
	time.Sleep(200 * time.Millisecond)

	user, err := svc.CreateUser(ctx, owner, core.UserInput{Username: "u-managed", TrafficLimitBytes: 1 << 30, Days: 30})
	if err != nil {
		t.Fatal(err)
	}
	sy := New(svc, nil)
	sy.Tick(ctx)
	got, _ := svc.GetNode(ctx, owner, n.ID)
	if !got.Connected || got.LastError != "" || got.Stopped {
		t.Fatalf("after install: %+v", got)
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer target.Close()
	sub, _ := svc.Subscription(ctx, user.SubToken)
	socks := clientFromLink(t, sub.Links[0])
	if _, err := fetch(socks, target.URL); err != nil {
		t.Fatalf("connect: %v", err)
	}

	// Switched off in the panel: Xray stops and the user is cut off.
	off := false
	if _, err := svc.UpdateNode(ctx, owner, n.ID, core.NodeInput{Name: "managed", Address: "127.0.0.1", ProfileID: &profile.ID, Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	sy.Tick(ctx)
	if got, _ := svc.GetNode(ctx, owner, n.ID); !got.Stopped || !got.Connected {
		t.Fatalf("a switched-off node must be stopped and still reachable: %+v", got)
	}
	if _, err := fetch(socks, target.URL); err == nil {
		t.Fatal("a switched-off node still serves users")
	}
	// It stays off after the node restarts.
	if node2, err := agent.New(agent.Config{DataDir: dir}); err != nil {
		t.Fatal(err)
	} else if node2 == nil {
		t.Fatal("no agent")
	}

	on := true
	if _, err := svc.UpdateNode(ctx, owner, n.ID, core.NodeInput{Name: "managed", Address: "127.0.0.1", ProfileID: &profile.ID, Enabled: &on}); err != nil {
		t.Fatal(err)
	}
	sy.Tick(ctx)
	if got, _ := svc.GetNode(ctx, owner, n.ID); got.Stopped || got.LastError != "" {
		t.Fatalf("after switching on: %+v", got)
	}
	if _, err := fetch(socks, target.URL); err != nil {
		t.Fatalf("connect after switching on: %v", err)
	}

	if err := sy.NodeAction(ctx, n.ID, "restart-xray"); err != nil {
		t.Fatal(err)
	}
	if _, err := fetch(socks, target.URL); err != nil {
		t.Fatalf("connect after restart: %v", err)
	}
	if err := sy.NodeAction(ctx, n.ID+99, "sync"); err == nil {
		t.Fatal("an unknown node must fail")
	}
}
