// Package wgserver is the node's WireGuard server. It is the same kind of
// server Xray has (WireGuard over a userspace network stack), but the node
// keeps the device, so peers are added and removed while it runs and nobody
// else is disconnected. Every connection made through the tunnel is handed
// to Xray as coming from the user the peer belongs to, so routing, traffic
// counting and the user's limits work as for the other protocols.
package wgserver

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	xbuf "github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/wireguard/gvisortun"
	"github.com/xtls/xray-core/transport"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Dispatcher hands a connection to Xray. ctx carries the inbound with its
// user; Background returns a context Xray's components can run in.
type Dispatcher interface {
	DispatchLink(ctx context.Context, dest xnet.Destination, link *transport.Link) error
	Background() context.Context
}

// Config is a WireGuard inbound.
type Config struct {
	Tag        string
	Port       int
	PrivateKey string // base64
	Subnet     netip.Prefix
	MTU        int
	// Obfs, when on, disguises the inbound as AmneziaWG does; only
	// AmneziaWG clients can then connect. It is a value so Config stays
	// comparable: a changed config restarts the server, an equal one not.
	Obfs Obfs
}

// Peer is a user's WireGuard peer.
type Peer struct {
	PublicKey string // base64
	Address   netip.Addr
	Email     string
}

// Server is a running WireGuard inbound.
type Server struct {
	cfg  Config
	dev  *device.Device
	tun  tun.Device
	disp func() Dispatcher
	log  *slog.Logger

	mu    sync.RWMutex
	peers map[string]Peer // by public key
	byIP  map[netip.Addr]string
	keyOf map[netip.Addr]string // tunnel address -> public key (hex)

	// Where each peer's packets come from, read from the device at most
	// every few seconds. The guard counts a user's devices by it.
	epMu sync.Mutex
	eps  map[string]netip.AddrPort // public key (hex) -> endpoint
	epAt time.Time
}

func keyHex(b64 string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(b) != 32 {
		return "", errors.New("invalid WireGuard key")
	}
	return hex.EncodeToString(b), nil
}

// Start runs a WireGuard inbound. disp returns the dispatcher of the Xray
// that runs now (it changes when Xray restarts).
func Start(cfg Config, disp func() Dispatcher, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.Default()
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1420
	}
	priv, err := keyHex(cfg.PrivateKey)
	if err != nil {
		return nil, err
	}
	// The server's own tunnel address: the first one of the subnet.
	self := cfg.Subnet.Masked().Addr().Next()
	tunDev, _, gstack, err := gvisortun.CreateNetTUN([]netip.Addr{self}, cfg.MTU, true)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, tun: tunDev, disp: disp, log: log, peers: map[string]Peer{}, byIP: map[netip.Addr]string{}, keyOf: map[netip.Addr]string{}}

	tcpFwd := tcp.NewForwarder(gstack, 0, 65535, func(r *tcp.ForwarderRequest) {
		go func() {
			var wq waiter.Queue
			id := r.ID()
			ep, err := r.CreateEndpoint(&wq)
			if err != nil {
				r.Complete(true)
				return
			}
			r.Complete(false)
			c := gonet.NewTCPConn(&wq, ep)
			src, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
			s.forward(src.Unmap(), xnet.TCPDestination(xnet.IPAddress(id.LocalAddress.AsSlice()), xnet.Port(id.LocalPort)), c, false)
		}()
	})
	gstack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(gstack, func(r *udp.ForwarderRequest) bool {
		var wq waiter.Queue
		id := r.ID()
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			return false
		}
		c := gonet.NewUDPConn(&wq, ep)
		src, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
		go s.forward(src.Unmap(), xnet.UDPDestination(xnet.IPAddress(id.LocalAddress.AsSlice()), xnet.Port(id.LocalPort)), c, true)
		return true
	})
	gstack.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	logger := &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf:   func(f string, a ...any) { log.Debug("wireguard", "tag", cfg.Tag, "msg", fmt.Sprintf(f, a...)) },
	}
	var bind conn.Bind = conn.NewDefaultBind()
	if cfg.Obfs.On() {
		if err := cfg.Obfs.Validate(); err != nil {
			tunDev.Close()
			return nil, fmt.Errorf("WireGuard obfuscation: %w", err)
		}
		raw, _ := hex.DecodeString(priv)
		if bind, err = WrapBind(bind, cfg.Obfs, raw); err != nil {
			tunDev.Close()
			return nil, fmt.Errorf("WireGuard obfuscation: %w", err)
		}
	}
	s.dev = device.NewDevice(tunDev, bind, logger)
	if err := s.dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", priv, cfg.Port)); err != nil {
		s.dev.Close()
		return nil, err
	}
	if err := s.dev.Up(); err != nil {
		s.dev.Close()
		return nil, fmt.Errorf("start WireGuard on port %d: %w", cfg.Port, err)
	}
	return s, nil
}

// SetPeers makes the peers exactly these, changing only what differs.
func (s *Server) SetPeers(peers []Peer) error {
	want := map[string]Peer{}
	for _, p := range peers {
		want[p.PublicKey] = p
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	for k, old := range s.peers {
		if p, ok := want[k]; ok && p.Address == old.Address {
			continue
		}
		h, err := keyHex(k)
		if err != nil {
			continue
		}
		fmt.Fprintf(&b, "public_key=%s\nremove=true\n", h)
	}
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p := want[k]
		if old, ok := s.peers[k]; ok && old.Address == p.Address {
			continue
		}
		h, err := keyHex(k)
		if err != nil {
			return err
		}
		bits := 32
		if p.Address.Is6() {
			bits = 128
		}
		fmt.Fprintf(&b, "public_key=%s\nallowed_ip=%s/%d\n", h, p.Address, bits)
	}
	if b.Len() > 0 {
		if err := s.dev.IpcSet(b.String()); err != nil {
			return err
		}
	}
	s.peers = want
	s.byIP = make(map[netip.Addr]string, len(want))
	s.keyOf = make(map[netip.Addr]string, len(want))
	for k, p := range want {
		s.byIP[p.Address] = p.Email
		if h, err := keyHex(k); err == nil {
			s.keyOf[p.Address] = h
		}
	}
	return nil
}

// endpoint is the address a peer's packets come from now.
func (s *Server) endpoint(key string) (netip.AddrPort, bool) {
	s.epMu.Lock()
	defer s.epMu.Unlock()
	if s.eps == nil || time.Since(s.epAt) > 3*time.Second {
		if txt, err := s.dev.IpcGet(); err == nil {
			s.eps = parseEndpoints(txt)
			s.epAt = time.Now()
		}
	}
	ep, ok := s.eps[key]
	return ep, ok
}

// parseEndpoints reads every peer's endpoint from the device's settings.
func parseEndpoints(txt string) map[string]netip.AddrPort {
	out := map[string]netip.AddrPort{}
	key := ""
	for _, line := range strings.Split(txt, "\n") {
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "public_key":
			key = v
		case "endpoint":
			if ap, err := netip.ParseAddrPort(v); err == nil && key != "" {
				out[key] = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
			}
		}
	}
	return out
}

// Config returns the settings the server runs with.
func (s *Server) Config() Config { return s.cfg }

// Port is the UDP port the server listens on.
func (s *Server) Port() int { return s.cfg.Port }

// Close stops the server.
func (s *Server) Close() {
	s.dev.Close()
}

// forward hands one connection from the tunnel to Xray, as the user whose
// address it comes from. A source that is no user's is refused: the tunnel
// gives nobody free traffic.
func (s *Server) forward(src netip.Addr, dest xnet.Destination, c net.Conn, isUDP bool) {
	defer c.Close()
	s.mu.RLock()
	email, key := s.byIP[src], s.keyOf[src]
	s.mu.RUnlock()
	d := s.disp()
	if email == "" || d == nil {
		return
	}
	ctx, cancel := context.WithCancel(d.Background())
	defer cancel()
	// The source is the device's real address, not its tunnel address
	// (which never changes), so the user's device and IP limits work.
	source := xnet.DestinationFromAddr(c.RemoteAddr())
	if ep, ok := s.endpoint(key); ok {
		source = xnet.UDPDestination(xnet.IPAddress(ep.Addr().AsSlice()), xnet.Port(ep.Port()))
	}
	// Conn lets the guard close the connection when the user is cut off.
	ib := &session.Inbound{Tag: s.cfg.Tag, Name: "wireguard", CanSpliceCopy: 3, Conn: c,
		Source: source, User: &protocol.MemoryUser{Email: email}}
	ctx = session.ContextWithInbound(ctx, ib)
	ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: session.SniffingRequest{
		Enabled: true, OverrideDestinationForProtocol: []string{"http", "tls", "quic"}, RouteOnly: true}})
	var reader xbuf.Reader = xbuf.NewReader(c)
	if isUDP {
		reader = xbuf.NewPacketReader(c)
	}
	if err := d.DispatchLink(ctx, dest, &transport.Link{Reader: reader, Writer: xbuf.NewWriter(c)}); err != nil {
		s.log.Debug("wireguard connection ends", "tag", s.cfg.Tag, "error", err)
	}
}
