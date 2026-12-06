package wgserver

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.zx2c4.com/wireguard/conn"
)

// Obfs disguises WireGuard the way AmneziaWG does, so DPI that knows
// WireGuard's fixed packet types and sizes does not see it:
//
//   - H1–H4 replace the four message types (1 handshake initiation,
//     2 handshake response, 3 cookie reply, 4 data) in the first four bytes;
//   - S1 and S2 random bytes go in front of the initiation and the response,
//     so the handshake has no fixed size;
//   - Jc junk packets of Jmin–Jmax random bytes, and the I1–I5 signature
//     packets that imitate other protocols (QUIC, DNS, …), are sent by the
//     client before each handshake; the server drops them.
//
// Clients are the AmneziaWG apps (AmneziaWG, Amnezia VPN and others that read
// these settings); the same numbers must be in the client's config. A plain
// WireGuard app cannot connect to an inbound with Obfs on.
type Obfs struct {
	Jc, Jmin, Jmax int
	S1, S2         int
	H1, H2, H3, H4 uint32
	// I1–I5 are passed to clients as they are (AmneziaWG 1.5 syntax, such as
	// "<b 0xc0ff…><r 16>").
	I [5]string
}

// WireGuard's own message types and sizes.
const (
	wgInit     = 1
	wgResponse = 2
	wgCookie   = 3
	wgData     = 4
	initSize   = 148
	respSize   = 92
	cookieSize = 64
	minData    = 32
)

// On reports whether obfuscation is set; the zero Obfs is plain WireGuard.
func (o Obfs) On() bool { return o != Obfs{} }

// Validate checks the settings as AmneziaWG does.
func (o *Obfs) Validate() error {
	switch {
	case o.Jc < 0 || o.Jc > 128:
		return errors.New("Jc must be 0 to 128")
	case o.Jmin < 0 || o.Jmax > 1280 || o.Jmin > o.Jmax:
		return errors.New("Jmin and Jmax must be 0 to 1280, Jmin ≤ Jmax")
	case o.S1 < 0 || o.S1 > 1132-initSize || o.S2 < 0 || o.S2 > 1188-respSize:
		return errors.New("S1 must be 0 to 984 and S2 0 to 1096")
	case o.S1+56 == o.S2:
		// The initiation and the response would have the same size.
		return errors.New("S1 + 56 must not equal S2")
	}
	hs := []uint32{o.H1, o.H2, o.H3, o.H4}
	for i, h := range hs {
		if h < 5 {
			return fmt.Errorf("H%d must be 5 or more (1–4 are WireGuard's own)", i+1)
		}
		for j := range i {
			if hs[j] == h {
				return errors.New("H1–H4 must all differ")
			}
		}
	}
	return nil
}

// RandomObfs returns settings in the ranges Amnezia's own apps pick.
func RandomObfs() Obfs {
	n := func(lo, hi int) int {
		var b [4]byte
		rand.Read(b[:]) //nolint:errcheck
		return lo + int(binary.LittleEndian.Uint32(b[:])%uint32(hi-lo+1))
	}
	o := Obfs{Jc: n(3, 8), Jmin: 40, Jmax: 70}
	for {
		o.S1, o.S2 = n(15, 150), n(15, 150)
		if o.S1+56 != o.S2 {
			break
		}
	}
	seen := map[uint32]bool{}
	for _, h := range []*uint32{&o.H1, &o.H2, &o.H3, &o.H4} {
		for {
			v := uint32(n(5, 2147483647))
			if !seen[v] {
				*h, seen[v] = v, true
				break
			}
		}
	}
	return o
}

// obfsBind wraps WireGuard's UDP bind: what arrives is turned back into
// WireGuard and what leaves is disguised.
type obfsBind struct {
	conn.Bind
	o Obfs
}

// WrapBind disguises a bind with o.
func WrapBind(b conn.Bind, o Obfs) conn.Bind { return &obfsBind{Bind: b, o: o} }

func (b *obfsBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	if err != nil {
		return nil, actual, err
	}
	out := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		out[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := fn(packets, sizes, eps)
			for k := 0; k < n; k++ {
				sizes[k] = b.o.unwrap(packets[k][:sizes[k]])
			}
			return n, err
		}
	}
	return out, actual, nil
}

func (b *obfsBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	out := make([][]byte, len(bufs))
	for i, p := range bufs {
		out[i] = b.o.wrap(p)
	}
	return b.Bind.Send(out, ep)
}

func header(p []byte) uint32 { return binary.LittleEndian.Uint32(p[:4]) }

// unwrap turns a received packet back into WireGuard in place and returns
// its new length; 0 drops it (junk, signature packets, plain WireGuard).
func (o *Obfs) unwrap(p []byte) int {
	n := len(p)
	switch {
	case n == initSize+o.S1 && n >= o.S1+4 && header(p[o.S1:]) == o.H1:
		copy(p, p[o.S1:])
		binary.LittleEndian.PutUint32(p, wgInit)
		return initSize
	case n == respSize+o.S2 && n >= o.S2+4 && header(p[o.S2:]) == o.H2:
		copy(p, p[o.S2:])
		binary.LittleEndian.PutUint32(p, wgResponse)
		return respSize
	case n == cookieSize && header(p) == o.H3:
		binary.LittleEndian.PutUint32(p, wgCookie)
		return n
	case n >= minData && header(p) == o.H4:
		binary.LittleEndian.PutUint32(p, wgData)
		return n
	}
	return 0
}

// wrap disguises an outgoing WireGuard message. Data packets are changed in
// place; handshakes get a new buffer with their random prefix.
func (o *Obfs) wrap(p []byte) []byte {
	if len(p) < 4 {
		return p
	}
	switch header(p) {
	case wgData:
		binary.LittleEndian.PutUint32(p, o.H4)
		return p
	case wgCookie:
		binary.LittleEndian.PutUint32(p, o.H3)
		return p
	case wgResponse:
		return o.prefix(p, o.S2, o.H2)
	case wgInit:
		return o.prefix(p, o.S1, o.H1)
	}
	return p
}

func (o *Obfs) prefix(p []byte, s int, h uint32) []byte {
	out := make([]byte, s+len(p))
	rand.Read(out[:s]) //nolint:errcheck
	copy(out[s:], p)
	binary.LittleEndian.PutUint32(out[s:], h)
	return out
}

// ClientLines are the [Interface] lines an AmneziaWG client needs.
func (o *Obfs) ClientLines() string {
	s := fmt.Sprintf("Jc = %d\nJmin = %d\nJmax = %d\nS1 = %d\nS2 = %d\nH1 = %d\nH2 = %d\nH3 = %d\nH4 = %d\n",
		o.Jc, o.Jmin, o.Jmax, o.S1, o.S2, o.H1, o.H2, o.H3, o.H4)
	for i, v := range o.I {
		if v != "" {
			s += fmt.Sprintf("I%d = %s\n", i+1, v)
		}
	}
	return s
}
