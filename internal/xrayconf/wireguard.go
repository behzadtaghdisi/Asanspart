package xrayconf

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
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

// AmneziaMTU is the MTU of an AmneziaWG client when the inbound names none:
// Amnezia's own default, which also passes on mobile networks.
const AmneziaMTU = 1280

// WireGuardConf writes a WireGuard client config file, as the WireGuard
// apps import it.
//
// obfs, when not nil, adds the AmneziaWG lines; such a file needs an
// AmneziaWG app.
func WireGuardConf(private, address, serverPublic, endpoint string, mtu int, dns []string, obfs *WGObfs) string {
	if mtu == 0 {
		mtu = 1420
		if obfs != nil {
			mtu = AmneziaMTU
		}
	}
	if len(dns) == 0 {
		dns = []string{"1.1.1.1", "8.8.8.8"}
	}
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s
DNS = %s
MTU = %d
%s
[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = %s
PersistentKeepalive = 25
`, private, address, strings.Join(dns, ", "), mtu, obfs.ClientLines(), serverPublic, endpoint)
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

// TrafficMultiplier returns the inbound's usage multiplier ("_asp.trafficMultiplier"):
// every byte a user moves on this inbound is charged this many times, on top
// of the node's own multiplier. It is 1 when unset; 0 makes the inbound free.
func (in *Inbound) TrafficMultiplier() float64 {
	var raw struct {
		Hints struct {
			Mult *float64 `json:"trafficMultiplier"`
		} `json:"_asp"`
	}
	json.Unmarshal(in.Raw, &raw) //nolint:errcheck
	if m := raw.Hints.Mult; m != nil && *m >= 0 && *m <= MaxTrafficMultiplier {
		return *m
	}
	return 1
}

// MaxTrafficMultiplier is the largest multiplier an inbound or node may have.
const MaxTrafficMultiplier = 100

// checkWGSubnet tells whether a WireGuard address range works: users get
// addresses from it by their ID, so it has to be IPv4 (client files use a
// /32) and large enough that IDs do not land on the same address in practice.
func checkWGSubnet(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		return p, fmt.Errorf("%q is not a range such as 10.112.0.0/12", s)
	}
	if !p.Addr().Is4() {
		return p, fmt.Errorf("%q: the WireGuard range must be IPv4", s)
	}
	if p.Bits() < 8 || p.Bits() > MaxWGSubnetBits {
		return p, fmt.Errorf("%q: the WireGuard range must be between /8 and /%d (at least %d addresses)", s, MaxWGSubnetBits, 1<<(32-MaxWGSubnetBits))
	}
	if p.Masked() != p {
		return p, fmt.Errorf("%q has host bits set; use %s", s, p.Masked())
	}
	if !p.Addr().IsPrivate() && !p.Addr().IsLinkLocalUnicast() && !cgnat.Contains(p.Addr()) {
		return p, fmt.Errorf("%q is a public range; use a private one such as 10.112.0.0/12", s)
	}
	return p, nil
}

// MaxWGSubnetBits is the smallest WireGuard range allowed (/16: 65536
// addresses). Addresses come from the user ID, so a small range would give
// two users the same address once IDs pass its size.
const MaxWGSubnetBits = 16

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// WGObfs is a WireGuard inbound's AmneziaWG disguise ("_asp.obfs"); see
// the node's wgserver.Obfs for what each number does.
type WGObfs struct {
	Enabled bool      `json:"enabled"`
	Jc      int       `json:"jc"`
	Jmin    int       `json:"jmin"`
	Jmax    int       `json:"jmax"`
	S1      int       `json:"s1"`
	S2      int       `json:"s2"`
	H1      uint32    `json:"h1"`
	H2      uint32    `json:"h2"`
	H3      uint32    `json:"h3"`
	H4      uint32    `json:"h4"`
	I       [5]string `json:"i"`
}

// WGObfs returns the inbound's disguise, or nil when it is off.
func (in *Inbound) WGObfs() *WGObfs {
	if in.Protocol != WireGuard {
		return nil
	}
	var raw struct {
		Hints struct {
			Obfs *WGObfs `json:"obfs"`
		} `json:"_asp"`
	}
	json.Unmarshal(in.Raw, &raw) //nolint:errcheck
	if o := raw.Hints.Obfs; o != nil && o.Enabled {
		return o
	}
	return nil
}

// check applies AmneziaWG's rules to the numbers.
func (o *WGObfs) check() error {
	switch {
	case o.Jc < 0 || o.Jc > 128:
		return errors.New("Jc must be 0 to 128")
	case o.Jmin < 0 || o.Jmax > 1280 || o.Jmin > o.Jmax:
		return errors.New("Jmin and Jmax must be 0 to 1280, Jmin ≤ Jmax")
	case o.S1 < 0 || o.S1 > 984 || o.S2 < 0 || o.S2 > 1096:
		return errors.New("S1 must be 0 to 984 and S2 0 to 1096")
	case o.S1+56 == o.S2:
		return errors.New("S1 + 56 must not equal S2")
	}
	hs := []uint32{o.H1, o.H2, o.H3, o.H4}
	for i, h := range hs {
		if h < 5 {
			return fmt.Errorf("H%d must be 5 or more", i+1)
		}
		for j := range i {
			if hs[j] == h {
				return errors.New("H1–H4 must all differ")
			}
		}
	}
	for i, v := range o.I {
		if strings.ContainsAny(v, "\r\n") || len(v) > 4096 {
			return fmt.Errorf("I%d must be one line", i+1)
		}
	}
	return nil
}

// ClientLines are the [Interface] lines an AmneziaWG client needs.
func (o *WGObfs) ClientLines() string {
	if o == nil {
		return ""
	}
	s := fmt.Sprintf("Jc = %d\nJmin = %d\nJmax = %d\nS1 = %d\nS2 = %d\nH1 = %d\nH2 = %d\nH3 = %d\nH4 = %d\n",
		o.Jc, o.Jmin, o.Jmax, o.S1, o.S2, o.H1, o.H2, o.H3, o.H4)
	for i, v := range o.I {
		if v != "" {
			s += fmt.Sprintf("I%d = %s\n", i+1, splitRandomTags(v))
		}
	}
	return s
}

// maxRandomTag is the most random bytes one tag of a signature packet may
// ask for: several versions of the AmneziaWG apps refuse the whole file
// when a tag asks for more.
const maxRandomTag = 1000

var randomTagRe = regexp.MustCompile(`<(r|rc|rd) (\d{1,5})>`)

// splitRandomTags writes "<r 1232>" as "<r 1000><r 232>", which makes the
// same packet and is accepted by every AmneziaWG version.
func splitRandomTags(s string) string {
	return randomTagRe.ReplaceAllStringFunc(s, func(tag string) string {
		m := randomTagRe.FindStringSubmatch(tag)
		n, err := strconv.Atoi(m[2])
		if err != nil || n <= maxRandomTag {
			return tag
		}
		var b strings.Builder
		for ; n > 0; n -= maxRandomTag {
			fmt.Fprintf(&b, "<%s %d>", m[1], min(n, maxRandomTag))
		}
		return b.String()
	})
}

// WGPrivateStd returns a WireGuard private key in standard base64, as
// sing-box wants it (the panel also accepts URL-safe base64).
func WGPrivateStd(private string) (string, error) {
	k, err := wgKey(private)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k), nil
}
