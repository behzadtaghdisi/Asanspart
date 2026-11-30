package syncer

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/auth"
	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/internal/db/dbtest"
	"github.com/behzadtaghdisi/asanspart/internal/node/agent"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// stream opens a long download through the proxy and reports when it ends
// before the server finishes (the connection was cut).
func stream(t *testing.T, socks int, target string) <-chan error {
	t.Helper()
	proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", socks))
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	ended := make(chan error, 1)
	started := make(chan struct{})
	go func() {
		res, err := hc.Get(target)
		if err != nil {
			close(started)
			ended <- err
			return
		}
		defer res.Body.Close()
		buf := make([]byte, 1024)
		first := true
		for {
			_, err := res.Body.Read(buf)
			if first {
				close(started)
				first = false
			}
			if err != nil {
				if err == io.EOF {
					err = io.ErrUnexpectedEOF // the server never ends the stream by itself
				}
				ended <- err
				return
			}
		}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream did not start")
	}
	return ended
}

func cutWithin(t *testing.T, ended <-chan error, d time.Duration, what string) {
	t.Helper()
	select {
	case <-ended:
	case <-time.After(d):
		t.Fatalf("%s: the open connection was not cut", what)
	}
}

// TestFullLifecycle walks one user of a reseller through everything the
// panel does to users, with a real node and real clients: VLESS and Trojan
// links, traffic counted for the user, the node (with its traffic
// multiplier) and the reseller's usage pool, a reset, a new link (the old
// link and the old open connection stop working), disable, enable, and
// delete.
func TestFullLifecycle(t *testing.T) {
	pool := dbtest.New(t)
	box, _ := auth.NewSecretBox(make([]byte, 32))
	svc := core.New(pool, box)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.EnsureBuiltinRoles(ctx)                       //nolint:errcheck
	svc.CreateOwner(ctx, "owner", "owner-password-1") //nolint:errcheck
	var ownerID, resellerRole int64
	pool.QueryRow(ctx, "SELECT id FROM admins").Scan(&ownerID)                             //nolint:errcheck
	pool.QueryRow(ctx, "SELECT id FROM roles WHERE name = 'reseller'").Scan(&resellerRole) //nolint:errcheck
	owner, _ := svc.ActorFor(ctx, ownerID)

	usage := policy.PoolUsage
	resAdmin, err := svc.CreateAdmin(ctx, owner, core.AdminInput{Username: "shop", Password: "reseller-password-1", RoleID: resellerRole,
		PoolBytes: ptr(int64(1 << 30)), Limits: policy.Limits{PoolMode: &usage, Groups: &policy.IDSet{1}}})
	if err != nil {
		t.Fatal(err)
	}
	reseller, _ := svc.ActorFor(ctx, resAdmin.ID)
	poolUsed := func() int64 {
		var n int64
		pool.QueryRow(ctx, "SELECT pool_used_bytes FROM admins WHERE id = $1", resAdmin.ID).Scan(&n) //nolint:errcheck
		return n
	}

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

	vlessPort, trojanPort := freePort(t), freePort(t)
	profile, err := svc.CreateProfile(ctx, owner, core.ProfileInput{Name: "life", Config: json.RawMessage(fmt.Sprintf(`{
		"log": {"loglevel": "warning"},
		"inbounds": [
			{"tag": "vless", "listen": "127.0.0.1", "port": %d, "protocol": "vless", "settings": {"decryption": "none"}},
			{"tag": "trojan", "listen": "127.0.0.1", "port": %d, "protocol": "trojan", "settings": {}}],
		"outbounds": [{"protocol": "freedom", "tag": "direct"}]}`, vlessPort, trojanPort))})
	if err != nil {
		t.Fatal(err)
	}
	n, err := svc.CreateNode(ctx, owner, core.NodeInput{Name: "x2", Address: "127.0.0.1", Key: key.Encode(), ProfileID: &profile.ID, TrafficMultiplier: ptr(2.0)})
	if err != nil {
		t.Fatal(err)
	}
	user, err := svc.CreateUser(ctx, reseller, core.UserInput{Username: "life-user", TrafficLimitBytes: 100 << 20, Days: 30, GroupIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	if poolUsed() != 0 {
		t.Fatalf("usage mode charged %d up front", poolUsed())
	}
	s := New(svc, nil)
	s.Tick(ctx)

	sub, err := svc.Subscription(ctx, user.SubToken)
	if err != nil || len(sub.Links) != 2 {
		t.Fatalf("subscription: %+v %v", sub, err)
	}
	var vlessLink, trojanLink string
	for _, l := range sub.Links {
		switch {
		case strings.HasPrefix(l, "vless://"):
			vlessLink = l
		case strings.HasPrefix(l, "trojan://"):
			trojanLink = l
		}
	}
	if vlessLink == "" || trojanLink == "" {
		t.Fatalf("links %v", sub.Links)
	}

	payload := strings.Repeat("p", 500_000)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			for i := 0; i < 600 && r.Context().Err() == nil; i++ {
				w.Write([]byte(strings.Repeat("s", 1024))) //nolint:errcheck
				w.(http.Flusher).Flush()
				time.Sleep(50 * time.Millisecond)
			}
			return
		}
		w.Write([]byte(payload)) //nolint:errcheck
	}))
	defer target.Close()

	vless := clientFromLink(t, vlessLink)
	trojan := clientFromLink(t, trojanLink)
	for _, socks := range []int{vless, trojan} {
		if got, err := fetch(socks, target.URL); err != nil || got != len(payload) {
			t.Fatalf("download: %d %v", got, err)
		}
	}
	s.Tick(ctx)

	// Two downloads, counted twice over because of the node's multiplier.
	u, _ := svc.GetUser(ctx, owner, user.ID)
	min, max := int64(4*len(payload)), int64(4*len(payload))+200_000
	if u.TrafficUsedBytes < min || u.TrafficUsedBytes > max {
		t.Fatalf("user used %d, want about %d", u.TrafficUsedBytes, min)
	}
	if got := poolUsed(); got != u.TrafficUsedBytes {
		t.Fatalf("reseller pool charged %d, user used %d", got, u.TrafficUsedBytes)
	}
	nd, _ := svc.GetNode(ctx, owner, n.ID)
	if nd.TrafficDownBytes < int64(2*len(payload)) {
		t.Fatalf("node traffic %d", nd.TrafficDownBytes)
	}
	// Nothing is counted twice when nothing new happens.
	s.Tick(ctx)
	if u2, _ := svc.GetUser(ctx, owner, user.ID); u2.TrafficUsedBytes != u.TrafficUsedBytes {
		t.Fatalf("traffic changed without use: %d -> %d", u.TrafficUsedBytes, u2.TrafficUsedBytes)
	}

	// Reset: the user's counter starts again; the pool keeps what was used.
	if u, err = svc.ResetUserTraffic(ctx, reseller, user.ID); err != nil || u.TrafficUsedBytes != 0 {
		t.Fatalf("reset: %+v %v", u, err)
	}
	if poolUsed() < min {
		t.Fatalf("the reset gave back pool traffic: %d", poolUsed())
	}
	if got, err := fetch(vless, target.URL); err != nil || got != len(payload) {
		t.Fatalf("after reset: %d %v", got, err)
	}
	s.Tick(ctx)
	if u, _ = svc.GetUser(ctx, owner, user.ID); u.TrafficUsedBytes < int64(2*len(payload)) || u.TrafficUsedBytes > int64(2*len(payload))+100_000 {
		t.Fatalf("after reset used %d", u.TrafficUsedBytes)
	}

	// A new link: the old link, the old credentials and the open connection
	// all stop working; the new ones work.
	open := stream(t, vless, target.URL+"/stream")
	revoked, err := svc.RevokeUser(ctx, reseller, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Subscription(ctx, user.SubToken); core.KindOf(err) != core.KindNotFound {
		t.Fatalf("the old subscription link still works: %v", err)
	}
	s.Tick(ctx)
	cutWithin(t, open, 5*time.Second, "after a new link")
	if _, err := fetch(vless, target.URL); err == nil {
		t.Fatal("the old VLESS link still connects")
	}
	if _, err := fetch(trojan, target.URL); err == nil {
		t.Fatal("the old Trojan link still connects")
	}
	newSub, err := svc.Subscription(ctx, revoked.SubToken)
	if err != nil || len(newSub.Links) != 2 {
		t.Fatalf("new subscription %+v %v", newSub, err)
	}
	fresh := clientFromLink(t, newSub.Links[0])
	if got, err := fetch(fresh, target.URL); err != nil || got != len(payload) {
		t.Fatalf("the new link: %d %v", got, err)
	}

	// Disable cuts the open connection; enable lets the user back in.
	open = stream(t, fresh, target.URL+"/stream")
	if _, err := svc.UpdateUser(ctx, reseller, user.ID, core.UserPatch{Enabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	s.Tick(ctx)
	cutWithin(t, open, 5*time.Second, "after disable")
	if _, err := fetch(fresh, target.URL); err == nil {
		t.Fatal("a disabled user connects")
	}
	if _, err := svc.UpdateUser(ctx, reseller, user.ID, core.UserPatch{Enabled: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	s.Tick(ctx)
	if got, err := fetch(fresh, target.URL); err != nil || got != len(payload) {
		t.Fatalf("re-enabled: %d %v", got, err)
	}

	// Delete: the traffic used until then is still charged to the pool, the
	// open connection is cut and the link is gone.
	open = stream(t, fresh, target.URL+"/stream")
	time.Sleep(500 * time.Millisecond)
	before := poolUsed()
	if err := svc.DeleteUser(ctx, reseller, user.ID); err != nil {
		t.Fatal(err)
	}
	s.Tick(ctx)
	cutWithin(t, open, 5*time.Second, "after delete")
	if _, err := fetch(fresh, target.URL); err == nil {
		t.Fatal("a deleted user connects")
	}
	if _, err := svc.Subscription(ctx, revoked.SubToken); core.KindOf(err) != core.KindNotFound {
		t.Fatalf("a deleted user's link still works: %v", err)
	}
	if poolUsed() < before {
		t.Fatalf("deleting the user gave back used traffic: %d -> %d", before, poolUsed())
	}
}
