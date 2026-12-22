package wgserver

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"sync"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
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
// AmneziaWG computes the handshake MACs over the message with its own
// header (H1, H2) in it, so the header cannot simply be swapped: the node's
// WireGuard is the standard one, and this layer checks each MAC as the
// client made it and makes it again for the other side. For a message to
// the client it needs the client's public key, which it reads from the
// client's initiation with the server's private key, as WireGuard itself
// does.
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

// --- WireGuard's handshake crypto, as much as the MACs need --------------

func hmac1(sum *[blake2s.Size]byte, key, in []byte) {
	m := hmac.New(func() hash.Hash { h, _ := blake2s.New256(nil); return h }, key)
	m.Write(in)
	m.Sum(sum[:0])
}

func hmac2(sum *[blake2s.Size]byte, key, in0, in1 []byte) {
	m := hmac.New(func() hash.Hash { h, _ := blake2s.New256(nil); return h }, key)
	m.Write(in0)
	m.Write(in1)
	m.Sum(sum[:0])
}

func kdf1(t0 *[blake2s.Size]byte, key, in []byte) {
	hmac1(t0, key, in)
	hmac1(t0, t0[:], []byte{1})
}

func kdf2(t0, t1 *[blake2s.Size]byte, key, in []byte) {
	var prk [blake2s.Size]byte
	hmac1(&prk, key, in)
	hmac1(t0, prk[:], []byte{1})
	hmac2(t1, prk[:], t0[:], []byte{2})
}

func mixHash(dst, h *[blake2s.Size]byte, data []byte) {
	x, _ := blake2s.New256(nil)
	x.Write(h[:])
	x.Write(data)
	x.Sum(dst[:0])
}

var (
	initialChainKey = blake2s.Sum256([]byte("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"))
	initialHash     [blake2s.Size]byte
)

func init() { mixHash(&initialHash, &initialChainKey, []byte("WireGuard v1 zx2c4 Jason@zx2c4.com")) }

// mac1Key is the key of MAC1 in messages to the owner of pub.
func mac1Key(pub []byte) [blake2s.Size]byte {
	h, _ := blake2s.New256(nil)
	h.Write([]byte("mac1----"))
	h.Write(pub)
	var k [blake2s.Size]byte
	h.Sum(k[:0])
	return k
}

// mac1 checks the MAC1 of a handshake message (check), or writes it.
// MAC1 is the 16 bytes before the last 16 (MAC2).
func mac1(key *[blake2s.Size]byte, msg []byte, check bool) bool {
	at := len(msg) - 32
	m, _ := blake2s.New128(key[:])
	m.Write(msg[:at])
	var sum [16]byte
	m.Sum(sum[:0])
	if check {
		return hmac.Equal(sum[:], msg[at:at+16])
	}
	copy(msg[at:at+16], sum[:])
	return true
}

// --- the bind --------------------------------------------------------------

// obfsBind wraps WireGuard's UDP bind: what arrives is turned back into
// WireGuard and what leaves is disguised.
type obfsBind struct {
	conn.Bind
	o       Obfs
	priv    [32]byte
	pub     [32]byte
	selfKey [blake2s.Size]byte // MAC1 key of messages to the server

	mu sync.Mutex
	// byIndex finds a client's key by the index it sent in its initiation
	// (the receiver of the server's response); byEndpoint by its address,
	// for handshakes the server starts.
	byIndex    map[uint32][32]byte
	byEndpoint map[string][32]byte
}

// WrapBind disguises a bind with o. privateKey is the server's WireGuard
// private key.
func WrapBind(b conn.Bind, o Obfs, privateKey []byte) (conn.Bind, error) {
	if len(privateKey) != 32 {
		return nil, errors.New("invalid WireGuard key")
	}
	ob := &obfsBind{Bind: b, o: o, byIndex: map[uint32][32]byte{}, byEndpoint: map[string][32]byte{}}
	copy(ob.priv[:], privateKey)
	pub, err := curve25519.X25519(ob.priv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	copy(ob.pub[:], pub)
	ob.selfKey = mac1Key(ob.pub[:])
	return ob, nil
}

// clientKey reads the client's static public key from a handshake
// initiation, as the first steps of WireGuard's handshake do.
func (b *obfsBind) clientKey(msg []byte) ([32]byte, bool) {
	var out [32]byte
	eph := msg[8:40]
	var h, ck, key [blake2s.Size]byte
	mixHash(&h, &initialHash, b.pub[:])
	mixHash(&h, &h, eph)
	kdf1(&ck, initialChainKey[:], eph)
	ss, err := curve25519.X25519(b.priv[:], eph)
	if err != nil {
		return out, false
	}
	kdf2(&ck, &key, ck[:], ss)
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return out, false
	}
	var nonce [chacha20poly1305.NonceSize]byte
	pt, err := aead.Open(nil, nonce[:], msg[40:88], h[:])
	if err != nil || len(pt) != 32 {
		return out, false
	}
	copy(out[:], pt)
	return out, true
}

func (b *obfsBind) remember(index uint32, ep string, key [32]byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.byIndex) > 1<<16 {
		b.byIndex = map[uint32][32]byte{}
	}
	if len(b.byEndpoint) > 1<<16 {
		b.byEndpoint = map[string][32]byte{}
	}
	b.byIndex[index] = key
	b.byEndpoint[ep] = key
}

func header(p []byte) uint32 { return binary.LittleEndian.Uint32(p[:4]) }

// unwrap turns a received packet back into WireGuard in place and returns
// its new length; 0 drops it (junk, signature packets, plain WireGuard, or
// a handshake whose MAC is wrong).
func (b *obfsBind) unwrap(p []byte, ep string) int {
	n := len(p)
	o := &b.o
	switch {
	case n == initSize+o.S1 && header(p[o.S1:]) == o.H1:
		msg := p[o.S1:]
		if !mac1(&b.selfKey, msg, true) {
			return 0
		}
		if key, ok := b.clientKey(msg); ok {
			b.remember(binary.LittleEndian.Uint32(msg[4:8]), ep, key)
		}
		copy(p, msg)
		binary.LittleEndian.PutUint32(p, wgInit)
		mac1(&b.selfKey, p[:initSize], false)
		return initSize
	case n == respSize+o.S2 && header(p[o.S2:]) == o.H2:
		msg := p[o.S2:]
		if !mac1(&b.selfKey, msg, true) {
			return 0
		}
		copy(p, msg)
		binary.LittleEndian.PutUint32(p, wgResponse)
		mac1(&b.selfKey, p[:respSize], false)
		return respSize
	case n == cookieSize && header(p) == o.H3:
		binary.LittleEndian.PutUint32(p, wgCookie)
		return n
	case n >= minData && header(p) == o.H4:
		// The size need not be a multiple of 16: WireGuard pads a packet to
		// 16 bytes but never past the MTU, so a full packet (1420 + 32
		// bytes at the usual MTU) is not. WireGuard checks the rest.
		binary.LittleEndian.PutUint32(p, wgData)
		return n
	}
	return 0
}

// wrap disguises an outgoing WireGuard message. Data packets are changed in
// place; handshakes get a new buffer with their random prefix and a MAC1
// for the client. ok is false when the message cannot be sent (a handshake
// to a client whose key is not known).
func (b *obfsBind) wrap(p []byte, ep string) (out []byte, ok bool) {
	if len(p) < 4 {
		return p, true
	}
	o := &b.o
	switch header(p) {
	case wgData:
		binary.LittleEndian.PutUint32(p, o.H4)
		return p, true
	case wgCookie:
		binary.LittleEndian.PutUint32(p, o.H3)
		return p, true
	case wgResponse:
		if len(p) != respSize {
			return nil, false
		}
		b.mu.Lock()
		key, found := b.byIndex[binary.LittleEndian.Uint32(p[8:12])]
		b.mu.Unlock()
		if !found {
			return nil, false
		}
		return b.pad(p, o.S2, o.H2, key), true
	case wgInit:
		if len(p) != initSize {
			return nil, false
		}
		b.mu.Lock()
		key, found := b.byEndpoint[ep]
		b.mu.Unlock()
		if !found {
			return nil, false
		}
		return b.pad(p, o.S1, o.H1, key), true
	}
	return p, true
}

// pad makes a handshake message: random bytes, then the message with its
// header and a MAC1 for the client.
func (b *obfsBind) pad(p []byte, junk int, h uint32, client [32]byte) []byte {
	out := make([]byte, junk+len(p))
	rand.Read(out[:junk]) //nolint:errcheck
	msg := out[junk:]
	copy(msg, p)
	binary.LittleEndian.PutUint32(msg, h)
	k := mac1Key(client[:])
	mac1(&k, msg, false)
	return out
}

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
				ep := ""
				if eps[k] != nil {
					ep = eps[k].DstToString()
				}
				sizes[k] = b.unwrap(packets[k][:sizes[k]], ep)
			}
			return n, err
		}
	}
	return out, actual, nil
}

func (b *obfsBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	dst := ""
	if ep != nil {
		dst = ep.DstToString()
	}
	out := make([][]byte, 0, len(bufs))
	for _, p := range bufs {
		if w, ok := b.wrap(p, dst); ok {
			out = append(out, w)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return b.Bind.Send(out, ep)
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
