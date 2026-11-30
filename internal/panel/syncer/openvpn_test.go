package syncer

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/auth"
	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/internal/db/dbtest"
	"github.com/behzadtaghdisi/asanspart/internal/node/agent"
)

// vpnClientNet is a network namespace a test OpenVPN client runs in, so its
// tunnel is not short-circuited by the host's own addresses.
type vpnClientNet struct {
	name, host, client string
}

func newClientNet(t *testing.T, name string, n int) vpnClientNet {
	t.Helper()
	c := vpnClientNet{name: name, host: fmt.Sprintf("10.201.%d.1", n), client: fmt.Sprintf("10.201.%d.2", n)}
	veth := fmt.Sprintf("aspt%d", n)
	steps := [][]string{
		{"netns", "add", name},
		{"link", "add", veth, "type", "veth", "peer", "name", veth + "p"},
		{"link", "set", veth + "p", "netns", name},
		{"addr", "add", c.host + "/24", "dev", veth},
		{"link", "set", veth, "up"},
		{"netns", "exec", name, "ip", "addr", "add", c.client + "/24", "dev", veth + "p"},
		{"netns", "exec", name, "ip", "link", "set", veth + "p", "up"},
		{"netns", "exec", name, "ip", "link", "set", "lo", "up"},
	}
	t.Cleanup(func() {
		exec.Command("ip", "netns", "del", name).Run() //nolint:errcheck
		exec.Command("ip", "link", "del", veth).Run()  //nolint:errcheck
	})
	for _, s := range steps {
		if out, err := exec.Command("ip", s...).CombinedOutput(); err != nil {
			t.Skipf("cannot make a network namespace (ip %s): %v %s", strings.Join(s, " "), err, out)
		}
	}
	return c
}

type vpnClient struct {
	cmd *exec.Cmd
	log string
}

// connectOpenVPN runs the user's .ovpn file in the namespace and waits until
// the tunnel is up or refused.
func connectOpenVPN(t *testing.T, ns vpnClientNet, file core.ConfigFile, password, serverAddr string) (*vpnClient, bool) {
	t.Helper()
	dir := t.TempDir()
	conf := strings.Replace(file.Content, "remote "+serverAddr+" ", "remote "+ns.host+" ", 1)
	// Keep the test machine's own routes and DNS.
	conf += "\npull-filter ignore \"redirect-gateway\"\npull-filter ignore \"dhcp-option\"\nconnect-retry-max 1\n"
	os.WriteFile(filepath.Join(dir, "c.ovpn"), []byte(conf), 0o600)                           //nolint:errcheck
	os.WriteFile(filepath.Join(dir, "auth"), []byte(file.Username+"\n"+password+"\n"), 0o600) //nolint:errcheck
	log := filepath.Join(dir, "log")
	cmd := exec.Command("ip", "netns", "exec", ns.name, "openvpn", "--config", "c.ovpn", "--auth-user-pass", "auth", "--log", log, "--verb", "3")
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c := &vpnClient{cmd: cmd, log: log}
	t.Cleanup(c.stop)
	for i := 0; i < 150; i++ {
		b, _ := os.ReadFile(log)
		switch {
		case strings.Contains(string(b), "Initialization Sequence Completed"):
			return c, true
		case strings.Contains(string(b), "AUTH_FAILED"):
			return c, false
		}
		time.Sleep(100 * time.Millisecond)
	}
	b, _ := os.ReadFile(log)
	t.Logf("client log:\n%s", b)
	return c, false
}

func (c *vpnClient) stop() {
	if c.cmd.Process != nil {
		c.cmd.Process.Kill() //nolint:errcheck
		c.cmd.Wait()         //nolint:errcheck
	}
}

func (c *vpnClient) logText() string {
	b, _ := os.ReadFile(c.log)
	return string(b)
}

// curlIn fetches url from inside the namespace and returns the bytes read.
func curlIn(ns vpnClientNet, url string) (int, error) {
	out, err := exec.Command("ip", "netns", "exec", ns.name, "curl", "-s", "-m", "5", "-o", "/dev/null", "-w", "%{size_download}", url).Output()
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(out)))
}

// TestOpenVPNEndToEnd runs a real OpenVPN server through a node and real
// OpenVPN clients with the user's .ovpn file: sign-in with the user's
// password, traffic counted for the user, the concurrent-address limit,
// a wrong password refused, and a disabled user cut off. It needs root,
// openvpn, iproute2 and curl, and is skipped without them.
func TestOpenVPNEndToEnd(t *testing.T) {
	for _, bin := range []string{"openvpn", "ip", "curl", "iptables"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skip(bin + " is not installed")
		}
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	ns1 := newClientNet(t, "asp-ovpn-a", 1)
	ns2 := newClientNet(t, "asp-ovpn-b", 2)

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

	vpnPort := freePort(t)
	profile, err := svc.CreateProfile(ctx, owner, core.ProfileInput{Name: "ovpn", Config: json.RawMessage(fmt.Sprintf(`{
		"log": {"loglevel": "warning"},
		"inbounds": [{"tag": "ovpn", "port": %d, "protocol": "openvpn", "settings": {"proto": "udp", "subnet": "10.88.0.0/24"}}],
		"outbounds": [{"protocol": "freedom", "tag": "direct"}]}`, vpnPort))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateNode(ctx, owner, core.NodeInput{Name: "local", Address: "127.0.0.1", Key: key.Encode(), ProfileID: &profile.ID}); err != nil {
		t.Fatal(err)
	}
	user, err := svc.CreateUser(ctx, owner, core.UserInput{Username: "vpn-user", TrafficLimitBytes: 1 << 30, Days: 30, IPLimit: 1})
	if err != nil {
		t.Fatal(err)
	}
	other, _ := svc.CreateUser(ctx, owner, core.UserInput{Username: "vpn-other", TrafficLimitBytes: 1 << 30, Days: 30})
	s := New(svc, nil)
	s.Tick(ctx)
	s.Tick(ctx) // the second tick brings the users' limits

	sub, err := svc.Subscription(ctx, user.SubToken)
	if err != nil || len(sub.Files) != 1 || sub.Files[0].Kind != "openvpn" {
		t.Fatalf("subscription files %+v %v", sub, err)
	}
	file := sub.Files[0]
	if file.Username != "vpn-user" || file.Password == "" || !strings.Contains(file.Content, "<ca>") || !strings.Contains(file.Content, "<tls-crypt>") {
		t.Fatalf("ovpn file: %+v", file)
	}
	subOther, _ := svc.Subscription(ctx, other.SubToken)

	// The page the clients fetch, on the server's tunnel address.
	payload := strings.Repeat("o", 300_000)
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(payload)) })} //nolint:gosec
	go srv.Serve(ln)                                                                                                          //nolint:errcheck
	defer srv.Close()
	url := fmt.Sprintf("http://10.88.0.1:%d/", ln.Addr().(*net.TCPAddr).Port)

	// The server may take a moment to start.
	var c1 *vpnClient
	for i := 0; i < 5; i++ {
		var ok bool
		if c1, ok = connectOpenVPN(t, ns1, file, file.Password, "127.0.0.1"); ok {
			break
		}
		c1.stop()
		c1 = nil
		time.Sleep(time.Second)
	}
	if c1 == nil {
		t.Fatalf("the client could not connect; server log:\n%s", serverLog(dir))
	}
	if n, err := curlIn(ns1, url); err != nil || n != len(payload) {
		t.Fatalf("through OpenVPN: %d bytes, %v", n, err)
	}

	// A wrong password is refused.
	if bad, ok := connectOpenVPN(t, ns2, subOther.Files[0], "wrong-password", "127.0.0.1"); ok {
		t.Fatal("a wrong password was accepted")
	} else {
		bad.stop()
	}
	// The same user from a second address goes over the limit of one.
	if second, ok := connectOpenVPN(t, ns2, file, file.Password, "127.0.0.1"); ok {
		t.Fatalf("a second address was let in over the limit of 1:\n%s", second.logText())
	} else {
		second.stop()
	}
	// Another user connects from there.
	c2, ok := connectOpenVPN(t, ns2, subOther.Files[0], subOther.Files[0].Password, "127.0.0.1")
	if !ok {
		t.Fatalf("the other user could not connect:\n%s", c2.logText())
	}
	if n, err := curlIn(ns2, url); err != nil || n != len(payload) {
		t.Fatalf("other user through OpenVPN: %d bytes, %v", n, err)
	}

	// Byte counts come every 5 seconds.
	time.Sleep(6 * time.Second)
	s.Tick(ctx)
	u, _ := svc.GetUser(ctx, owner, user.ID)
	if u.TrafficUsedBytes < int64(len(payload)) || u.TrafficUsedBytes > 3*int64(len(payload)) {
		t.Fatalf("OpenVPN traffic for the user: %d (payload %d)\n%s", u.TrafficUsedBytes, len(payload), serverLog(dir))
	}
	u2, _ := svc.GetUser(ctx, owner, other.ID)
	if u2.TrafficUsedBytes < int64(len(payload)) {
		t.Fatalf("OpenVPN traffic for the other user: %d", u2.TrafficUsedBytes)
	}

	// Disabled: the session ends and signing in again fails.
	if _, err := svc.UpdateUser(ctx, owner, user.ID, core.UserPatch{Enabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	s.Tick(ctx)
	time.Sleep(3 * time.Second)
	if n, err := curlIn(ns1, url); err == nil && n == len(payload) {
		t.Fatalf("a disabled user still gets through:\n%s", c1.logText())
	}
	if n, err := curlIn(ns2, url); err != nil || n != len(payload) {
		t.Fatalf("the other user lost the tunnel: %d %v", n, err)
	}
	if again, ok := connectOpenVPN(t, ns1, file, file.Password, "127.0.0.1"); ok {
		t.Fatalf("a disabled user signed in again:\n%s", again.logText())
	}
}

func serverLog(dir string) string {
	matches, _ := filepath.Glob(filepath.Join(dir, "openvpn", "*", "openvpn.log"))
	var b strings.Builder
	for _, m := range matches {
		c, _ := os.ReadFile(m)
		b.Write(c)
	}
	return b.String()
}
