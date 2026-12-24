// Package tuntest is the user's side of a TUN interface in memory, for tests:
// a device with an address of its own whose packets reach the server's link
// endpoint, as OpenVPN and the kernel bring them on a node.
package tuntest

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/pipe"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// Client is a device in the tunnel.
type Client struct{ st *stack.Stack }

// New returns a device with an IPv4 address and the server's end of its link.
func New(addr string) (*Client, stack.LinkEndpoint, error) {
	server, client := pipe.New("", "", 1500)
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	if err := st.CreateNIC(1, client); err != nil {
		return nil, nil, errors.New(err.String())
	}
	if err := st.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(netip.MustParseAddr(addr).As4()).WithPrefix()}, stack.AddressProperties{}); err != nil {
		return nil, nil, errors.New(err.String())
	}
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	return &Client{st}, server, nil
}

// Close takes the device away.
func (c *Client) Close() { c.st.Close() }

func full(addr string) *tcpip.FullAddress {
	a := netip.MustParseAddrPort(addr)
	return &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(a.Addr().As4()), Port: a.Port()}
}

// Dial opens a TCP connection through the tunnel.
func (c *Client) Dial(ctx context.Context, addr string) (net.Conn, error) {
	return gonet.DialContextTCP(ctx, c.st, *full(addr), ipv4.ProtocolNumber)
}

// DialUDP opens a UDP socket that sends to one address.
func (c *Client) DialUDP(addr string) (net.Conn, error) {
	return gonet.DialUDP(c.st, nil, full(addr), ipv4.ProtocolNumber)
}

// ListenUDP opens a UDP socket that talks to any address.
func (c *Client) ListenUDP(port uint16) (net.PacketConn, error) {
	return gonet.DialUDP(c.st, &tcpip.FullAddress{NIC: 1, Port: port}, nil, ipv4.ProtocolNumber)
}
