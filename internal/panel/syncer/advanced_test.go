// This test is left out of -race builds: Xray's VLESS Vision client does
// pointer arithmetic that the race detector's checkptr rejects (not an issue in
// normal builds). "make check" runs it separately without -race.

//go:build !race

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
	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
	"github.com/behzadtaghdisi/asanspart/internal/xraytool"
)

// TestAdvancedInbounds builds inbounds the way the inbound form does, with
// keys from the generators, and connects through each one with the link the
// subscription gives: VLESS Encryption, and REALITY with client settings
// (fingerprint, spiderX). A rule switched off in the panel must not reach
// Xray.
func TestAdvancedInbounds(t *testing.T) {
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
	owner, _ := svc.ActorFor(ctx, ownerID)

	enc, _, err := xraytool.VLESSEncryption()
	if err != nil {
		t.Fatal(err)
	}
	priv, _, err := xrayconf.NewRealityKeys()
	if err != nil {
		t.Fatal(err)
	}
	// REALITY borrows the handshake of a real TLS 1.3 server.
	decoy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer decoy.Close()
	decoyAddr := strings.TrimPrefix(decoy.URL, "https://")

	encPort, realityPort, apiPort := freePort(t), freePort(t), freePort(t)
	cfg := fmt.Sprintf(`{
	  "inbounds": [
	    {"tag": "enc", "listen": "127.0.0.1", "port": %d, "protocol": "vless",
	     "settings": {"decryption": %q}, "_asp": {"encryption": %q}},
	    {"tag": "reality", "listen": "127.0.0.1", "port": %d, "protocol": "vless", "settings": {"decryption": "none"},
	     "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {"target": %q,
	       "serverNames": ["example.com"], "privateKey": %q, "shortIds": ["", "0123abcd"]}},
	     "_asp": {"fingerprint": "chrome", "spiderX": "/x"}}
	  ],
	  "outbounds": [{"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}],
	  "routing": {"rules": [{"type": "field", "ip": ["127.0.0.0/8"], "outboundTag": "block", "_aspDisabled": true, "ruleTag": "off"}]}
	}`, encPort, enc.Decryption, enc.Encryption, realityPort, decoyAddr, priv)
	profile, err := svc.CreateProfile(ctx, owner, core.ProfileInput{Name: "adv", Config: json.RawMessage(cfg)})
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	key, _ := agent.Init(dir, apiPort)
	node, err := agent.New(agent.Config{Listen: fmt.Sprintf("127.0.0.1:%d", apiPort), DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- node.Run(ctx) }()
	defer func() { cancel(); <-done }()
	time.Sleep(200 * time.Millisecond)
	if _, err := svc.CreateNode(ctx, owner, core.NodeInput{Name: "n", Address: "127.0.0.1", Key: key.Encode(), ProfileID: &profile.ID}); err != nil {
		t.Fatal(err)
	}
	user, err := svc.CreateUser(ctx, owner, core.UserInput{Username: "adv-user", TrafficLimitBytes: 1 << 30, Days: 30})
	if err != nil {
		t.Fatal(err)
	}
	New(svc, nil).Tick(ctx)

	sub, err := svc.Subscription(ctx, user.SubToken)
	if err != nil || len(sub.Links) != 2 {
		t.Fatalf("links %v %v", sub, err)
	}
	if !strings.Contains(sub.Links[0], "encryption=mlkem768x25519plus") {
		t.Fatalf("encryption link %s", sub.Links[0])
	}
	if !strings.Contains(sub.Links[1], "fp=chrome") || !strings.Contains(sub.Links[1], "spx=%2Fx") {
		t.Fatalf("reality link %s", sub.Links[1])
	}

	// The rule switched off would block 127.0.0.1; it must not be active.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hello")) }))
	defer target.Close()
	for _, l := range sub.Links {
		socks := clientFromLink(t, l)
		if n, err := fetch(socks, target.URL); err != nil || n != 5 {
			t.Fatalf("through %s: %d bytes, %v", l[:40], n, err)
		}
	}
}
