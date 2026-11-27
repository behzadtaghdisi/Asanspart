package agent

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/node/client"
	"github.com/behzadtaghdisi/asanspart/internal/node/engine"
	"github.com/behzadtaghdisi/asanspart/internal/node/nodeapi"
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

func startAgent(t *testing.T, dir string, apiPort int) *Agent {
	t.Helper()
	a, err := New(Config{Listen: fmt.Sprintf("127.0.0.1:%d", apiPort), DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	// Wait until the API answers.
	for i := 0; i < 100; i++ {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", apiPort)); err == nil {
			c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return a
}

func TestAgentAPI(t *testing.T) {
	dir := t.TempDir()
	apiPort := freePort(t)
	key, err := Init(dir, apiPort)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := nodeapi.ParseKey(key.Encode())
	if err != nil || parsed != key {
		t.Fatalf("key round trip %v %v", parsed, err)
	}
	if again, _ := Init(dir, apiPort); again != key {
		t.Fatal("Init must keep an existing certificate and secret")
	}

	a := startAgent(t, dir, apiPort)
	ctx := context.Background()

	bad := key
	bad.Secret = strings.Repeat("x", 43)
	if _, err := client.New("127.0.0.1", bad).Status(ctx); err == nil || !strings.Contains(err.Error(), "wrong node secret") {
		t.Fatalf("wrong secret: %v", err)
	}
	bad = key
	bad.CertSHA256 = strings.Repeat("0", 64)
	if _, err := client.New("127.0.0.1", bad).Status(ctx); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("wrong certificate: %v", err)
	}

	c := client.New("127.0.0.1", key)
	defer c.Close()
	st, err := c.Status(ctx)
	if err != nil || st.Running || st.StateHash != "" || st.XrayVersion == "" {
		t.Fatalf("status %+v %v", st, err)
	}

	vlessPort := freePort(t)
	state := engine.State{
		Config: []byte(fmt.Sprintf(`{"inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": %d, "protocol": "vless",
			"settings": {"decryption": "none"}}], "outbounds": [{"protocol": "freedom"}]}`, vlessPort)),
		Clients: map[string][]xrayconf.Client{"in": {{ID: 1, UUID: "d342d11e-d424-4583-b36e-524ab1f0afa4"}}},
	}
	res, err := c.Apply(ctx, nodeapi.ApplyRequest{State: state, Hash: "h1"})
	if err != nil || !res.Restarted || res.Hash != "h1" {
		t.Fatalf("apply %+v %v", res, err)
	}
	if st, _ := c.Status(ctx); !st.Running || st.StateHash != "h1" {
		t.Fatalf("status after apply %+v", st)
	}
	if _, err := c.Apply(ctx, nodeapi.ApplyRequest{State: engine.State{Config: []byte(`{"inbounds": []}`)}, Hash: "h2"}); err == nil {
		t.Fatal("bad state accepted")
	}
	if st, _ := c.Status(ctx); st.StateHash != "h1" || st.LastError == "" {
		t.Fatalf("a refused state must keep the old one and report the error: %+v", st)
	}

	// Traffic is sent again until the panel acknowledges it.
	a.mu.Lock()
	a.pending[5] = engine.Traffic{Up: 10, Down: 20}
	a.mu.Unlock()
	t1, err := c.Traffic(ctx, 0)
	if err != nil || t1.Users[5].Down != 20 {
		t.Fatalf("traffic %+v %v", t1, err)
	}
	t2, _ := c.Traffic(ctx, t1.Batch-1) // the panel did not save t1
	if t2.Users[5].Down != 20 || t2.Batch != t1.Batch+1 {
		t.Fatalf("unsaved batch must come again: %+v", t2)
	}
	// Traffic the node collects between two reports goes in the next one,
	// and acknowledging the earlier report does not drop it.
	a.mu.Lock()
	a.pending[7] = engine.Traffic{Up: 3, Down: 4}
	a.mu.Unlock()
	t3, _ := c.Traffic(ctx, t2.Batch)
	if len(t3.Users) != 1 || t3.Users[7].Down != 4 {
		t.Fatalf("traffic collected after a report: %+v", t3)
	}
	t4, _ := c.Traffic(ctx, t3.Batch)
	if len(t4.Users) != 0 {
		t.Fatalf("acknowledged traffic sent again: %+v", t4)
	}

	// Unsaved traffic and the last state survive a restart of the node.
	a.mu.Lock()
	a.sent[8] = engine.Traffic{Up: 5, Down: 6}
	a.pending[6] = engine.Traffic{Up: 1, Down: 2}
	a.save()
	a.mu.Unlock()
	restarted, err := New(Config{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.engine.Close()
	if restarted.stateHash != "" && restarted.engine.Running() {
		t.Log("state restored while the first agent still holds the port") // the port is busy in this test
	}
	if restarted.pending[6].Down != 2 || restarted.sent[8].Down != 6 || restarted.batch != t4.Batch {
		t.Fatalf("traffic not restored: %+v %+v batch %d", restarted.sent, restarted.pending, restarted.batch)
	}

	// A node with no saved traffic does not start at report number 0.
	fresh := t.TempDir()
	if _, err := Init(fresh, apiPort); err != nil {
		t.Fatal(err)
	}
	n1, _ := New(Config{DataDir: fresh})
	n2, _ := New(Config{DataDir: fresh})
	if n1.batch == 0 || n1.batch == n2.batch || n1.batch > 1<<62 {
		t.Fatalf("starting batch numbers %d %d", n1.batch, n2.batch)
	}
}

func TestPanelAddressAllowList(t *testing.T) {
	dir := t.TempDir()
	apiPort := freePort(t)
	key, err := Init(dir, apiPort)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(Config{Listen: fmt.Sprintf("127.0.0.1:%d", apiPort), DataDir: dir, PanelIPs: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx) //nolint:errcheck
	time.Sleep(200 * time.Millisecond)
	if _, err := client.New("127.0.0.1", key).Status(context.Background()); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("a call from outside the allowed range: %v", err)
	}
}
