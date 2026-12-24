// Package tunserver takes the traffic of a kernel TUN interface and hands
// every connection in it to Xray. The node uses it for OpenVPN: the kernel
// sends what OpenVPN's users send into the interface, and routing rules,
// balancers and outbounds such as Psiphon and WARP then apply to it.
//
// Xray has a TUN inbound of its own, which the node used before. It could
// not be kept: when an outbound refuses a UDP flow at once (Psiphon's SOCKS
// proxy carries no UDP, so it refuses every QUIC connection) while the app
// is still sending, Xray writes to a closed channel and the whole node
// process ends. It also never closes its interface, so restarts of Xray ran
// into "device or resource busy". Here the node owns the interface: it stays
// up while Xray restarts, and a refused flow ends only that flow.
package tunserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Dispatcher hands a connection to Xray; Background returns a context
// Xray's components can run in.
type Dispatcher interface {
	DispatchLink(ctx context.Context, dest xnet.Destination, link *transport.Link) error
	Background() context.Context
}

// MTU of the interfaces, the same as OpenVPN's.
const MTU = 1500

const (
	nicID tcpip.NICID = 1
	// udpQueue is how many datagrams of a flow wait for Xray; more are
	// dropped, as on any busy link.
	udpQueue = 64
	// A UDP flow that ends this soon without one answer was refused by its
	// outbound. For refusedFor the app is told so (ICMP port unreachable),
	// so QUIC falls back to TCP at once instead of waiting for a timeout.
	refusedWithin = 3 * time.Second
	refusedFor    = 10 * time.Second
	maxRefused    = 4096
)

// Server runs one interface.
type Server struct {
	tag   string
	disp  func() Dispatcher
	log   *slog.Logger
	stack *stack.Stack

	mu      sync.Mutex
	flows   map[*flow]struct{}
	udp     map[udpKey]*udpFlow
	refused map[refusedKey]time.Time
	closed  bool
}

// udpKey names a UDP flow. A flow is everything one local address and port
// sends, to whatever address (full cone NAT, which calls and games need);
// DNS queries get a flow for each server, so every answer comes from the
// server that was asked.
type udpKey struct {
	src netip.AddrPort
	dns netip.AddrPort
}

type refusedKey struct {
	src netip.Addr
	dst netip.AddrPort
}

// flow is an open connection, for Reset and Close.
type flow struct{ end func() }

// Start serves the packets of a link endpoint under an inbound tag. disp
// returns the dispatcher of the Xray that runs now, or nil. The endpoint's
// owner closes the device after Close.
func Start(tag string, ep stack.LinkEndpoint, disp func() Dispatcher, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.Default()
	}
	st, err := newStack(ep)
	if err != nil {
		return nil, err
	}
	s := &Server{tag: tag, disp: disp, log: log, stack: st, flows: map[*flow]struct{}{},
		udp: map[udpKey]*udpFlow{}, refused: map[refusedKey]time.Time{}}
	fwd := tcp.NewForwarder(st, 0, 65535, func(r *tcp.ForwarderRequest) { go s.serveTCP(r) })
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)
	st.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		src, ok1 := addrPort(id.RemoteAddress, id.RemotePort)
		dst, ok2 := addrPort(id.LocalAddress, id.LocalPort)
		if !ok1 || !ok2 {
			return true
		}
		return s.handleUDP(src, dst, pkt.Data().AsRange().ToSlice())
	})
	// Packets flow only from here on, when the handlers are in place.
	if terr := st.CreateNIC(nicID, ep); terr != nil {
		st.Close()
		return nil, errors.New(terr.String())
	}
	if terr := st.SetSpoofing(nicID, true); terr != nil {
		st.Close()
		return nil, errors.New(terr.String())
	}
	if terr := st.SetPromiscuousMode(nicID, true); terr != nil {
		st.Close()
		return nil, errors.New(terr.String())
	}
	return s, nil
}

func newStack(ep stack.LinkEndpoint) (*stack.Stack, error) {
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	st.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	cc, sack, moderate := tcpip.CongestionControlOption("cubic"), tcpip.TCPSACKEnabled(true), tcpip.TCPModerateReceiveBufferOption(true)
	recovery := tcpip.TCPRecovery(0) // RACK stalls connections under load
	rx := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultReceiveBufferSize, Max: 8 << 20}
	tx := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultSendBufferSize, Max: 6 << 20}
	for _, o := range []tcpip.SettableTransportProtocolOption{&cc, &sack, &moderate, &recovery, &rx, &tx} {
		if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, o); err != nil {
			st.Close()
			return nil, fmt.Errorf("network stack: %s", err)
		}
	}
	return st, nil
}

// Reset ends every open connection. The node calls it when Xray restarted:
// the connections ran through the old one, by its routing.
func (s *Server) Reset() {
	s.mu.Lock()
	open := make([]*flow, 0, len(s.flows))
	for f := range s.flows {
		open = append(open, f)
	}
	clear(s.refused)
	s.mu.Unlock()
	for _, f := range open {
		f.end()
	}
}

// Close stops the server and lets go of the endpoint.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.Reset()
	s.stack.RemoveNIC(nicID) // detaches the endpoint and waits for its reader
	s.stack.Close()
}

// add registers a flow; it reports false when the server is closed.
func (s *Server) add(f *flow) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.flows[f] = struct{}{}
	return true
}

func (s *Server) remove(f *flow) {
	s.mu.Lock()
	delete(s.flows, f)
	s.mu.Unlock()
}

func (s *Server) serveTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	src, ok1 := addrPort(id.RemoteAddress, id.RemotePort)
	dst, ok2 := addrPort(id.LocalAddress, id.LocalPort)
	if !ok1 || !ok2 || s.disp() == nil {
		r.Complete(true)
		return
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq) // the three-way handshake
	if terr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	c := gonet.NewTCPConn(&wq, ep)
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &flow{end: func() {
		cancel()
		ep.Abort() // a reset: the app connects again at once
	}}
	if !s.add(f) {
		return
	}
	defer s.remove(f)
	s.dispatch(ctx, src, xnet.TCPDestination(xnet.IPAddress(dst.Addr().AsSlice()), xnet.Port(dst.Port())), c,
		buf.NewReader(c), buf.NewWriter(c))
}

// dispatch runs a connection through Xray until it ends. It reports whether
// there was an Xray to take it.
func (s *Server) dispatch(stop context.Context, src netip.AddrPort, dest xnet.Destination, c net.Conn, r buf.Reader, w buf.Writer) bool {
	d := s.disp()
	if d == nil {
		return false
	}
	ctx, cancel := context.WithCancel(d.Background())
	defer cancel()
	defer context.AfterFunc(stop, cancel)()
	source := xnet.Destination{Network: dest.Network, Address: xnet.IPAddress(src.Addr().AsSlice()), Port: xnet.Port(src.Port())}
	// The user is not named: OpenVPN counts their traffic, and the guard
	// knows them by their tunnel address.
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Name: "tun", Tag: s.tag, CanSpliceCopy: 3, Source: source,
		Conn: c, User: &protocol.MemoryUser{}})
	ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: session.SniffingRequest{
		Enabled: true, OverrideDestinationForProtocol: []string{"http", "tls", "quic"}, RouteOnly: true}})
	if err := d.DispatchLink(ctx, dest, &transport.Link{Reader: r, Writer: w}); err != nil {
		s.log.Debug("tunnel connection ends", "tag", s.tag, "error", err)
	}
	return true
}

// --- UDP --------------------------------------------------------------------------

type datagram struct {
	dst  netip.AddrPort
	data []byte
}

// udpFlow is the traffic of one local address and port. Its queue is never
// closed: done says when the flow is over, so a packet that arrives while
// the flow ends is dropped and nothing else.
type udpFlow struct {
	s        *Server
	src, dst netip.AddrPort
	in       chan datagram
	done     chan struct{}
	once     sync.Once
	answered atomic.Bool
}

func (f *udpFlow) end() { f.once.Do(func() { close(f.done) }) }

// handleUDP takes one datagram from the tunnel. false makes the stack answer
// it with an ICMP port unreachable.
func (s *Server) handleUDP(src, dst netip.AddrPort, data []byte) bool {
	if len(data) == 0 {
		return true
	}
	key := udpKey{src: src}
	if dst.Port() == 53 {
		key.dns = dst
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return true
	}
	f := s.udp[key]
	if f == nil {
		rk := refusedKey{src.Addr(), dst}
		if until, ok := s.refused[rk]; ok {
			if time.Now().Before(until) {
				s.mu.Unlock()
				return false
			}
			delete(s.refused, rk)
		}
		f = &udpFlow{s: s, src: src, dst: dst, in: make(chan datagram, udpQueue), done: make(chan struct{})}
		s.udp[key] = f
		go s.serveUDP(key, f)
	}
	s.mu.Unlock()
	select {
	case f.in <- datagram{dst, data}:
	default:
	}
	return true
}

func (s *Server) serveUDP(key udpKey, f *udpFlow) {
	ctx, cancel := context.WithCancel(context.Background())
	reg := &flow{end: func() {
		cancel()
		f.end()
	}}
	defer func() {
		reg.end()
		s.mu.Lock()
		delete(s.flows, reg)
		if s.udp[key] == f {
			delete(s.udp, key)
		}
		s.mu.Unlock()
	}()
	if !s.add(reg) {
		return
	}
	began := time.Now()
	taken := s.dispatch(ctx, f.src, xnet.UDPDestination(xnet.IPAddress(f.dst.Addr().AsSlice()), xnet.Port(f.dst.Port())), nil, f, f)
	if taken && ctx.Err() == nil && !f.answered.Load() && f.dst.Port() != 53 && time.Since(began) < refusedWithin {
		s.refuse(refusedKey{f.src.Addr(), f.dst})
	}
}

func (s *Server) refuse(k refusedKey) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.refused) >= maxRefused {
		for k, until := range s.refused {
			if now.After(until) {
				delete(s.refused, k)
			}
		}
		if len(s.refused) >= maxRefused {
			return
		}
	}
	s.refused[k] = now.Add(refusedFor)
}

// ReadMultiBuffer implements buf.Reader: what the app sent.
func (f *udpFlow) ReadMultiBuffer() (buf.MultiBuffer, error) {
	select {
	case <-f.done:
		return nil, io.EOF
	default:
	}
	select {
	case <-f.done:
		return nil, io.EOF
	case p := <-f.in:
		b := buf.NewWithSize(int32(len(p.data)))
		b.Write(p.data) //nolint:errcheck // it fits
		dst := xnet.UDPDestination(xnet.IPAddress(p.dst.Addr().AsSlice()), xnet.Port(p.dst.Port()))
		b.UDP = &dst
		return buf.MultiBuffer{b}, nil
	}
}

// Interrupt implements common.Interruptible: Xray is done with the flow.
func (f *udpFlow) Interrupt() { f.end() }

// Close implements common.Closable.
func (f *udpFlow) Close() error {
	f.end()
	return nil
}

// WriteMultiBuffer implements buf.Writer: answers for the app.
func (f *udpFlow) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	select {
	case <-f.done:
		return io.ErrClosedPipe
	default:
	}
	for _, b := range mb {
		from := f.dst
		if b.UDP != nil && b.UDP.Address != nil && b.UDP.Address.Family().IsIP() {
			if a, ok := netip.AddrFromSlice(b.UDP.Address.IP()); ok {
				from = netip.AddrPortFrom(a.Unmap(), uint16(b.UDP.Port))
			}
		}
		if from.Addr().Is4() != f.src.Addr().Is4() {
			continue
		}
		f.answered.Store(true)
		if err := f.s.writeUDP(from, f.src, b.Bytes()); err != nil {
			f.s.log.Debug("answer to the tunnel", "tag", f.s.tag, "error", err)
		}
	}
	return nil
}

// writeUDP sends a datagram into the tunnel, from any address.
func (s *Server) writeUDP(src, dst netip.AddrPort, payload []byte) error {
	from, to := tcpip.AddrFromSlice(src.Addr().AsSlice()), tcpip.AddrFromSlice(dst.Addr().AsSlice())
	size := header.UDPMinimumSize + len(payload)
	ipLen, proto := header.IPv6MinimumSize, header.IPv6ProtocolNumber
	if dst.Addr().Is4() {
		ipLen, proto = header.IPv4MinimumSize, header.IPv4ProtocolNumber
	}
	if size > 0xffff-ipLen {
		return errors.New("datagram too large")
	}
	pkt := make([]byte, ipLen+size)
	copy(pkt[ipLen+header.UDPMinimumSize:], payload)
	uh := header.UDP(pkt[ipLen:])
	uh.Encode(&header.UDPFields{SrcPort: src.Port(), DstPort: dst.Port(), Length: uint16(size)})
	sum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, from, to, uint16(size))
	uh.SetChecksum(^uh.CalculateChecksum(checksum.Checksum(payload, sum)))
	if dst.Addr().Is4() {
		ih := header.IPv4(pkt)
		ih.Encode(&header.IPv4Fields{TotalLength: uint16(len(pkt)), TTL: 64, Protocol: uint8(header.UDPProtocolNumber), SrcAddr: from, DstAddr: to})
		ih.SetChecksum(^ih.CalculateChecksum())
	} else {
		header.IPv6(pkt).Encode(&header.IPv6Fields{PayloadLength: uint16(size), TransportProtocol: header.UDPProtocolNumber,
			HopLimit: 64, SrcAddr: from, DstAddr: to})
	}
	if err := s.stack.WriteRawPacket(nicID, proto, buffer.MakeWithData(pkt)); err != nil {
		return errors.New(err.String())
	}
	return nil
}

func addrPort(a tcpip.Address, port uint16) (netip.AddrPort, bool) {
	ip, ok := netip.AddrFromSlice(a.AsSlice())
	return netip.AddrPortFrom(ip.Unmap(), port), ok
}
