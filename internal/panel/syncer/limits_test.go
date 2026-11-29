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
	"github.com/behzadtaghdisi/asanspart/internal/node/guard"
)

// slowServer sends size bytes in 64 KiB pieces with a pause between them, so
// a download lasts long enough to be cut in the middle.
func slowServer(size int, pause time.Duration) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(size))
		chunk := make([]byte, 64<<10)
		for sent := 0; sent < size; sent += len(chunk) {
			if _, err := w.Write(chunk[:min(len(chunk), size-sent)]); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(pause)
		}
	}))
}

func download(socks int, target string, timeout time.Duration) (int, error) {
	proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", socks))
	hc := &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	res, err := hc.Get(target)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	n, err := io.Copy(io.Discard, res.Body)
	return int(n), err
}

// TestNodeEnforcesLimits checks what the node does on its own, between the
// panel's rounds: it cuts a user off the moment their traffic runs out, even
// in the middle of a download; it holds a speed limit; it refuses an address
// past the user's address limit, counting addresses on other nodes; and it
// ends the open connections of a user the panel removes.
func TestNodeEnforcesLimits(t *testing.T) {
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

	vlessPort := freePort(t)
	profile, err := svc.CreateProfile(ctx, owner, core.ProfileInput{Name: "limits", Config: json.RawMessage(fmt.Sprintf(`{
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
	user, err := svc.CreateUser(ctx, owner, core.UserInput{Username: "limited-user", TrafficLimitBytes: 4 << 20, Days: 30})
	if err != nil {
		t.Fatal(err)
	}
	s := New(svc, nil)
	s.Tick(ctx) // the node learns the user and the panel the node's traffic log
	s.Tick(ctx) // the node gets the user's limits
	sub, _ := svc.Subscription(ctx, user.SubToken)
	socks := clientFromLink(t, sub.Links[0])

	// Traffic: 4 MiB left, a 12 MiB download at about 2.5 MiB/s. The node
	// cuts it near 4 MiB without waiting for the panel.
	big := slowServer(12<<20, 25*time.Millisecond)
	defer big.Close()
	got, err := download(socks, big.URL, 20*time.Second)
	if err == nil || got >= 12<<20 {
		t.Fatalf("the download went past the quota: %d bytes, %v", got, err)
	}
	if got > 7<<20 {
		t.Fatalf("cut too late: %d bytes for a 4 MiB quota", got)
	}
	if _, err := download(socks, big.URL, 5*time.Second); err == nil {
		t.Fatal("a user out of traffic connects again")
	}
	s.Tick(ctx)
	if u, _ := svc.GetUser(ctx, owner, user.ID); u.Status != "limited" || u.TrafficUsedBytes < 4<<20 {
		t.Fatalf("after the cut: status %s, used %d", u.Status, u.TrafficUsedBytes)
	}

	// More traffic lets the user back in, and the node holds the speed
	// limit: 2 Mbps is 250 kB/s, so 1 MiB takes about 4 seconds.
	if _, err := pool.Exec(ctx, `UPDATE users SET traffic_limit_bytes = 1 << 30, status = 'active', speed_down_mbps = 2
		WHERE id = $1`, user.ID); err != nil {
		t.Fatal(err)
	}
	s.Tick(ctx)
	fast := slowServer(1<<20, 0)
	defer fast.Close()
	start := time.Now()
	if got, err := download(socks, fast.URL, 20*time.Second); err != nil || got != 1<<20 {
		t.Fatalf("limited-speed download: %d bytes, %v", got, err)
	}
	if took := time.Since(start); took < 3*time.Second || took > 8*time.Second {
		t.Fatalf("1 MiB at 2 Mbps took %s", took)
	}

	// Addresses: one allowed, and the user is already connected from another
	// address on another node.
	if _, err := pool.Exec(ctx, "UPDATE users SET speed_down_mbps = 0, ip_limit = 1 WHERE id = $1", user.ID); err != nil {
		t.Fatal(err)
	}
	guard.SetIPWindow(100 * time.Millisecond) // forget the address of the last download quickly
	defer guard.SetIPWindow(guard.DefaultIPWindow)
	time.Sleep(2500 * time.Millisecond) // Xray holds a finished connection up to 2 s
	s.mu.Lock()
	s.online[n.ID+1000] = nodeOnline{at: time.Now(), users: map[int64][]string{user.ID: {"203.0.113.9"}}}
	s.mu.Unlock()
	s.Tick(ctx)
	if _, err := download(socks, fast.URL, 5*time.Second); err == nil {
		t.Fatal("a second address got in past an address limit of 1")
	}
	s.mu.Lock()
	delete(s.online, n.ID+1000)
	s.mu.Unlock()
	s.Tick(ctx)
	if _, err := download(socks, fast.URL, 10*time.Second); err != nil {
		t.Fatalf("the only address is refused: %v", err)
	}
	s.Tick(ctx)
	if u, _ := svc.GetUser(ctx, owner, user.ID); u.IPLimitHits < 1 {
		t.Fatalf("refused connections not counted: %d", u.IPLimitHits)
	}
	if c := s.UserConnections(user.ID); len(c) != 0 && c[0].NodeID != n.ID {
		t.Fatalf("connections %+v", c)
	}

	// A user the panel removes loses the connection they have open.
	if _, err := pool.Exec(ctx, "UPDATE users SET ip_limit = 0 WHERE id = $1", user.ID); err != nil {
		t.Fatal(err)
	}
	s.Tick(ctx)
	long := slowServer(40<<20, 25*time.Millisecond)
	defer long.Close()
	result := make(chan error, 1)
	go func() {
		_, err := download(socks, long.URL, 30*time.Second)
		result <- err
	}()
	time.Sleep(time.Second)
	if _, err := svc.UpdateUser(ctx, owner, user.ID, core.UserPatch{Enabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	s.Tick(ctx)
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("the download finished although the user was removed")
		}
		if !strings.Contains(err.Error(), "EOF") && !strings.Contains(err.Error(), "reset") && !strings.Contains(err.Error(), "closed") {
			t.Logf("download ended with: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the removed user's open connection stayed up")
	}
}
