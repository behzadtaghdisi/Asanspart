package xrayconf

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// DefaultWGSubnet is where WireGuard users get their tunnel addresses when
// the inbound names none: room for a million users.
const DefaultWGSubnet = "10.112.0.0/12"

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func wgKey(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		b, err = base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	}
	if err != nil || len(b) != 32 {
		return nil, errors.New("a WireGuard key is 32 bytes in base64")
	}
	return b, nil
}

func wgPublic(private string) (string, error) {
	k, err := wgKey(private)
	if err != nil {
		return "", err
	}
	pub, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

// WGPublicKey returns the public key of a WireGuard private key.
func WGPublicKey(private string) (string, error) { return wgPublic(private) }

// WGUserKeys returns a user's WireGuard key pair. It is derived from the
// user's secret, so it stays the same everywhere and changes when the user's
// link is revoked.
func WGUserKeys(c Client) (private, public string) {
	sum := sha256.Sum256([]byte("asanspart-wireguard:" + c.SSKey))
	sum[0] &= 248
	sum[31] = (sum[31] & 127) | 64
	pub, _ := curve25519.X25519(sum[:], curve25519.Basepoint)
	return base64.StdEncoding.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString(pub)
}

// WGPeerIP returns a user's tunnel address in a subnet. The first two
// addresses are left out (the network and the server).
func WGPeerIP(subnet string, id int64) netip.Addr {
	p, err := netip.ParsePrefix(subnet)
	if err != nil {
		p = netip.MustParsePrefix(DefaultWGSubnet)
	}
	p = p.Masked()
	bits := p.Addr().BitLen() - p.Bits()
	if bits > 62 {
		bits = 62
	}
	size := uint64(1) << bits
	if size < 4 {
		return p.Addr()
	}
	off := uint64(id)%(size-3) + 2
	a := p.Addr().As16()
	lo := binary.BigEndian.Uint64(a[8:]) + off
	binary.BigEndian.PutUint64(a[8:], lo)
	addr := netip.AddrFrom16(a)
	if p.Addr().Is4() {
		addr = addr.Unmap()
	}
	return addr
}

// WireGuardConf writes a WireGuard client config file, as the WireGuard
// apps import it.
func WireGuardConf(private, address, serverPublic, endpoint string, mtu int, dns []string) string {
	if mtu == 0 {
		mtu = 1420
	}
	if len(dns) == 0 {
		dns = []string{"1.1.1.1", "8.8.8.8"}
	}
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s
DNS = %s
MTU = %d

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = %s
PersistentKeepalive = 25
`, private, address, strings.Join(dns, ", "), mtu, serverPublic, endpoint)
}

// wgSubnetOf returns the inbound's WireGuard subnet, reading it from the raw
// inbound when the inbound was not parsed here (as when loaded from the
// panel's database).
func (in *Inbound) wgSubnetOf() string {
	if in.WGSubnet != "" {
		return in.WGSubnet
	}
	var raw struct {
		Hints struct {
			Subnet string `json:"subnet"`
		} `json:"_asp"`
	}
	json.Unmarshal(in.Raw, &raw) //nolint:errcheck
	if raw.Hints.Subnet != "" {
		return raw.Hints.Subnet
	}
	return DefaultWGSubnet
}

// WGPeerAddr returns a user's tunnel address on this WireGuard inbound.
func (in *Inbound) WGPeerAddr(id int64) netip.Addr { return WGPeerIP(in.wgSubnetOf(), id) }

// ClientDNS returns the DNS servers the inbound gives its users ("_asp.dns",
// or settings.dns for OpenVPN).
func (in *Inbound) ClientDNS() []string {
	var raw struct {
		Hints struct {
			DNS []string `json:"dns"`
		} `json:"_asp"`
		Settings struct {
			DNS []string `json:"dns"`
		} `json:"settings"`
	}
	json.Unmarshal(in.Raw, &raw) //nolint:errcheck
	if len(raw.Hints.DNS) > 0 {
		return raw.Hints.DNS
	}
	return raw.Settings.DNS
}
