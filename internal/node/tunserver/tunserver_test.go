package tunserver

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"

	"github.com/behzadtaghdisi/asanspart/internal/node/tunserver/tuntest"
)

type fakeXray func(ctx context.Context, dest xnet.Destination, link *transport.Link) error

func (f fakeXray) DispatchLink(ctx context.Context, dest xnet.Destination, link *transport.Link) error {
	return f(ctx, dest, link)
}
func (fakeXray) Background() context.Context { return context.Background() }

func start(t *testing.T, x fakeXray) (*Server, *tuntest.Client) {
	t.Helper()
	c, ep, err := tuntest.New("10.8.0.2")
	if err != nil {
		t.Fatal(err)
	}
	s, err := Start("ovpn", ep, func() Dispatcher {
		if x == nil {
			return nil
		}
		return x
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Close()
		c.Close()
		if n := len(s.flows) + len(s.udp); n != 0 {
			time.Sleep(200 * time.Millisecond)
			s.mu.Lock()
			defer s.mu.Unlock()
			if n := len(s.flows) + len(s.udp); n != 0 {
				t.Errorf("%d flows left after Close", n)
			}
		}
	})
	return s, c
}

// echo answers every packet from where it was sent to.
func echo(_ context.Context, _ xnet.Destination, link *transport.Link) error {
	return buf.Copy(link.Reader, link.Writer)
}

func TestTCP(t *testing.T) {
	var got atomic.Pointer[string]
	s, c := start(t, func(ctx context.Context, d xnet.Destination, link *transport.Link) error {
		ib := session.InboundFromContext(ctx)
		desc := d.String() + " " + ib.Tag + " " + ib.Source.Address.String() + " [" + ib.User.Email + "]"
		got.Store(&desc)
		return echo(ctx, d, link)
	})
	conn, err := c.Dial(t.Context(), "93.184.216.34:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
	want := strings.Repeat("0123456789", 100_000)
	go io.WriteString(conn, want) //nolint:errcheck
	back := make([]byte, len(want))
	if _, err := io.ReadFull(conn, back); err != nil || string(back) != want {
		t.Fatalf("echo: %v", err)
	}
	if g := *got.Load(); g != "tcp:93.184.216.34:443 ovpn 10.8.0.2 []" {
		t.Fatalf("Xray saw %q", g)
	}
	s.Reset() // Xray restarted: the app must learn at once that this is over
	if _, err := conn.Read(back); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("after a reset: %v", err)
	}
}

// One local port talks to several servers and each answer comes from the
// server that was asked.
func TestUDPFullCone(t *testing.T) {
	var flows atomic.Int32
	_, c := start(t, func(ctx context.Context, d xnet.Destination, link *transport.Link) error {
		flows.Add(1)
		return echo(ctx, d, link)
	})
	pc, err := c.ListenUDP(5000)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	pc.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
	for _, a := range []string{"1.2.3.4:1000", "5.6.7.8:2000", "1.2.3.4:1000"} {
		if _, err := pc.WriteTo([]byte("to "+a), net.UDPAddrFromAddrPort(netip.MustParseAddrPort(a))); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 100)
		n, from, err := pc.ReadFrom(b)
		if err != nil || from.String() != a || string(b[:n]) != "to "+a {
			t.Fatalf("answer %q from %v: %v", b[:n], from, err)
		}
	}
	if n := flows.Load(); n != 1 {
		t.Fatalf("%d flows for one local port", n)
	}
}

// An outbound without UDP: the app is told so instead of waiting.
func TestRefusedUDPIsReported(t *testing.T) {
	_, c := start(t, func(context.Context, xnet.Destination, *transport.Link) error { return errors.New("no UDP") })
	conn, err := c.DialUDP("142.250.1.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if _, err := conn.Write([]byte("quic")); err != nil {
			return // connection refused
		}
	}
	t.Fatal("the app was never told that UDP does not work")
}

// Flows that end while packets still arrive. Xray's own TUN inbound writes to
// a closed channel here, which ended the node process.
func TestFlowsEndWhilePacketsArrive(t *testing.T) {
	var n atomic.Int64
	s, _ := start(t, func(_ context.Context, _ xnet.Destination, link *transport.Link) error {
		if n.Add(1)%2 == 0 {
			return errors.New("refused")
		}
		mb, err := link.Reader.ReadMultiBuffer()
		buf.ReleaseMulti(mb)
		return err
	})
	end := time.Now().Add(time.Second)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			src := netip.AddrPortFrom(netip.MustParseAddr("10.8.0.2"), uint16(1000+g%4))
			for i := 0; time.Now().Before(end); i++ {
				// A new destination port each time, or the refusal is remembered.
				s.handleUDP(src, netip.AddrPortFrom(netip.MustParseAddr("9.9.9.9"), uint16(1000+i%60000)), []byte("x"))
				runtime.Gosched()
				if i%5000 == 0 {
					s.Reset()
				}
			}
		})
	}
	wg.Wait()
	if n.Load() < 100 {
		t.Fatalf("only %d flows ran", n.Load())
	}
}

// While Xray restarts there is nothing to hand connections to.
func TestNoXray(t *testing.T) {
	_, c := start(t, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := c.Dial(ctx, "1.1.1.1:443"); err == nil || ctx.Err() != nil {
		t.Fatalf("a connection without Xray: %v", err)
	}
}
