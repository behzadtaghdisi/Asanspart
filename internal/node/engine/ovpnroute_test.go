package engine

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/behzadtaghdisi/asanspart/internal/node/guard"
	"github.com/behzadtaghdisi/asanspart/internal/node/tunserver/tuntest"
)

// fakeTuns gives every TUN interface a device in memory instead of the
// kernel, by interface name.
func fakeTuns(t *testing.T) (device func(tag string) *tuntest.Client, opened *int, routed *[]ovpnRoute) {
	t.Helper()
	oldOpen, oldAvail, oldRun, oldRoute := openTun, tunAvailable, runIP, routeOpenVPN
	t.Cleanup(func() { openTun, tunAvailable, runIP, routeOpenVPN = oldOpen, oldAvail, oldRun, oldRoute })
	devs := map[string]*tuntest.Client{}
	opened, routed = new(int), new([]ovpnRoute)
	tunAvailable = func() bool { return true }
	runIP = func(...string) error { return nil }
	routeOpenVPN = func(r []ovpnRoute) error { *routed = r; return nil }
	openTun = func(name string, _ func(error)) (stack.LinkEndpoint, func(), error) {
		c, ep, err := tuntest.New("10.8.0.2")
		if err != nil {
			return nil, nil, err
		}
		*opened++
		devs[name] = c
		return ep, func() { c.Close() }, nil
	}
	return func(tag string) *tuntest.Client { return devs[ovpnDev(tag)] }, opened, routed
}

// fakePsiphon is a SOCKS5 proxy without UDP that sends every connection to
// one address and notes where it was to go.
func fakePsiphon(t *testing.T, to string) (port int, asked func() string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var mu sync.Mutex
	var log []string
	serve := func(c net.Conn) {
		defer c.Close()
		b := make([]byte, 300)
		if _, err := io.ReadFull(c, b[:2]); err != nil {
			return
		}
		io.ReadFull(c, b[:b[1]]) //nolint:errcheck
		c.Write([]byte{5, 0})    //nolint:errcheck
		if _, err := io.ReadFull(c, b[:4]); err != nil {
			return
		}
		cmd, host := b[1], ""
		switch b[3] {
		case 1:
			io.ReadFull(c, b[:4]) //nolint:errcheck
			host = netip.AddrFrom4([4]byte(b[:4])).String()
		case 3:
			io.ReadFull(c, b[:1]) //nolint:errcheck
			n := b[0]
			io.ReadFull(c, b[:n]) //nolint:errcheck
			host = string(b[:n])
		}
		io.ReadFull(c, b[:2]) //nolint:errcheck
		mu.Lock()
		log = append(log, fmt.Sprintf("%d %s:%d", cmd, host, binary.BigEndian.Uint16(b)))
		mu.Unlock()
		if cmd != 1 {
			c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0}) //nolint:errcheck // command not supported
			return
		}
		out, err := net.Dial("tcp", to)
		if err != nil {
			return
		}
		defer out.Close()
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}) //nolint:errcheck
		go io.Copy(out, c)                            //nolint:errcheck
		io.Copy(c, out)                               //nolint:errcheck
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(log, "\n")
	}
}

// An OpenVPN inbound routed to Psiphon: web traffic goes through it, QUIC is
// refused without harm, and DNS is resolved through it as well.
func TestOpenVPNThroughPsiphon(t *testing.T) {
	device, opened, routed := fakeTuns(t)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "through psiphon") //nolint:errcheck
	}))
	defer web.Close()
	psiphon, asked := fakePsiphon(t, web.Listener.Addr().String())
	config := func(level string) []byte {
		return []byte(fmt.Sprintf(`{
		"log": {"loglevel": %q},
		"inbounds": [{"tag": "ovpn", "port": 1194, "protocol": "openvpn", "settings": {"proto": "udp"}}],
		"outbounds": [
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "psiphon-us", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": %d}]}}],
		"routing": {"rules": [{"type": "field", "inboundTag": ["ovpn"], "outboundTag": "psiphon-us"}]}}`, level, psiphon))
	}
	e := New()
	e.SetGuard(guard.New())
	defer e.Close()
	if _, err := e.Apply(t.Context(), State{Config: config("warning")}); err != nil {
		t.Fatal(err)
	}
	if len(*routed) != 1 || (*routed)[0].subnet.String() != "10.8.0.0/16" {
		t.Fatalf("kernel routes %v", *routed)
	}
	get := func() error {
		hc := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return device("ovpn").Dial(ctx, addr) }}}
		res, err := hc.Get("http://93.184.216.34/")
		if err != nil {
			return err
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		if err == nil && string(b) != "through psiphon" {
			err = fmt.Errorf("got %q", b)
		}
		return err
	}
	if err := get(); err != nil {
		t.Fatal(err)
	}

	// QUIC: refused, and everything else goes on working.
	quic, err := device("ovpn").DialUDP("142.250.1.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer quic.Close()
	refused := false
	for end := time.Now().Add(8 * time.Second); time.Now().Before(end) && !refused; time.Sleep(5 * time.Millisecond) {
		_, err := quic.Write(make([]byte, 1200))
		refused = err != nil
	}
	if !refused {
		t.Error("the app was not told that UDP is refused")
	}
	if err := get(); err != nil {
		t.Fatalf("after QUIC: %v", err)
	}

	// DNS: the question goes to a DNS-over-HTTPS server through Psiphon.
	dns, err := device("ovpn").DialUDP("1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	query := "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
	dns.Write([]byte(query)) //nolint:errcheck
	for end := time.Now().Add(8 * time.Second); !strings.Contains(asked(), "1 1.1.1.1:443") && !strings.Contains(asked(), "1 8.8.8.8:443"); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the DNS query did not go through Psiphon, which saw:\n%s", asked())
		}
	}

	// A new config restarts Xray; the interface stays and works on.
	if res, err := e.Apply(t.Context(), State{Config: config("error")}); err != nil || !res.Restarted {
		t.Fatalf("restart: %+v %v", res, err)
	}
	if err := get(); err != nil {
		t.Fatalf("after a restart of Xray: %v", err)
	}
	if *opened != 1 {
		t.Fatalf("the interface was made %d times", *opened)
	}
}

// A config that does not start must not stop the one that works, and is not
// tried again on every push of the panel.
func TestBadConfigKeepsTheOldOne(t *testing.T) {
	e := New()
	defer e.Close()
	port := freePort(t)
	if _, err := e.Apply(t.Context(), State{Config: serverConfig(port, "")}); err != nil {
		t.Fatal(err)
	}
	running := e.inst
	bad := serverConfig(port, `,{"tag": "x", "listen": "127.0.0.1", "port": `+fmt.Sprint(freePort(t))+`, "protocol": "socks", "settings": {},
		"streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"certificates": [{"certificateFile": "/no/such.pem", "keyFile": "/no/such.key"}]}}}`)
	if _, err := e.Apply(t.Context(), State{Config: bad}); err == nil {
		t.Skip("Xray accepts this config now")
	}
	if e.inst != running {
		t.Fatal("Xray was restarted for a config with a mistake in it")
	}

	// A taken port is found only at the start, so the old one has to stop
	// for it, but only once.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	taken := l.Addr().(*net.TCPAddr).Port
	bad = serverConfig(port, fmt.Sprintf(`,{"tag": "x", "listen": "127.0.0.1", "port": %d, "protocol": "socks", "settings": {}}`, taken))
	if _, err := e.Apply(t.Context(), State{Config: bad}); err == nil {
		t.Fatal("a taken port must fail")
	}
	running = e.inst
	if running == nil {
		t.Fatal("the previous config must run again")
	}
	for range 3 {
		if _, err := e.Apply(t.Context(), State{Config: bad}); err == nil {
			t.Fatal("the error must be reported on every push")
		}
	}
	if e.inst != running {
		t.Fatal("the same bad config was tried again at once")
	}
	l.Close()
	e.Invalidate()
	if _, err := e.Apply(t.Context(), State{Config: bad}); err != nil {
		t.Fatalf("a restart asked for by the admin must try at once: %v", err)
	}
}

func TestOvpnDevName(t *testing.T) {
	d := ovpnDev("a very long OpenVPN inbound tag that would not fit")
	if len(d) > 15 || !strings.HasPrefix(d, tunPrefix) {
		t.Fatalf("interface name %q", d)
	}
}
