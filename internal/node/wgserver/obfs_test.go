package wgserver

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"strings"
	"testing"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

func keyPair(t *testing.T) (priv, pub [32]byte) {
	t.Helper()
	rand.Read(priv[:]) //nolint:errcheck
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	copy(pub[:], p)
	return priv, pub
}

// initiation builds a real WireGuard handshake initiation from a client to
// a server, as far as the server's first steps read it, with header typ and
// its MAC1 made over that header (as AmneziaWG does).
func initiation(t *testing.T, clientPub, serverPub [32]byte, typ, sender uint32) []byte {
	t.Helper()
	msg := make([]byte, initSize)
	binary.LittleEndian.PutUint32(msg, typ)
	binary.LittleEndian.PutUint32(msg[4:], sender)
	ePriv, ePub := keyPair(t)
	copy(msg[8:40], ePub[:])
	var h, ck, key [blake2s.Size]byte
	mixHash(&h, &initialHash, serverPub[:])
	mixHash(&h, &h, ePub[:])
	kdf1(&ck, initialChainKey[:], ePub[:])
	ss, err := curve25519.X25519(ePriv[:], serverPub[:])
	if err != nil {
		t.Fatal(err)
	}
	kdf2(&ck, &key, ck[:], ss)
	aead, _ := chacha20poly1305.New(key[:])
	var nonce [chacha20poly1305.NonceSize]byte
	aead.Seal(msg[40:40], nonce[:], clientPub[:], h[:])
	rand.Read(msg[88:116]) //nolint:errcheck // the timestamp, not read here
	k := mac1Key(serverPub[:])
	mac1(&k, msg, false)
	return msg
}

func testBind(t *testing.T, o Obfs) (*obfsBind, [32]byte) {
	t.Helper()
	priv, pub := keyPair(t)
	b, err := WrapBind(nil, o, priv[:])
	if err != nil {
		t.Fatal(err)
	}
	return b.(*obfsBind), pub
}

// TestObfsHandshake runs a handshake the way an AmneziaWG client and the
// node's standard WireGuard see it: every MAC must be right on both sides.
func TestObfsHandshake(t *testing.T) {
	for range 20 {
		o := RandomObfs()
		if err := o.Validate(); err != nil {
			t.Fatalf("random settings invalid: %v (%+v)", err, o)
		}
		b, serverPub := testBind(t, o)
		_, clientPub := keyPair(t)
		const ep = "203.0.113.7:51820"

		// Client → server: S1 random bytes, then the initiation with H1.
		init := initiation(t, clientPub, serverPub, o.H1, 0xabcdef01)
		wire := make([]byte, o.S1, o.S1+len(init))
		rand.Read(wire) //nolint:errcheck
		wire = append(wire, init...)
		n := b.unwrap(wire, ep)
		if n != initSize {
			t.Fatalf("initiation dropped (n=%d)", n)
		}
		got := wire[:n]
		if header(got) != wgInit {
			t.Fatalf("type %d, want 1", header(got))
		}
		if !mac1(&b.selfKey, got, true) {
			t.Fatal("WireGuard would refuse the initiation: wrong MAC1")
		}
		if !bytes.Equal(got[4:len(got)-32], init[4:len(init)-32]) {
			t.Fatal("the initiation's body changed")
		}

		// Server → client: WireGuard's response to that initiation (MAC1
		// for the client over type 2), disguised by the bind.
		resp := make([]byte, respSize)
		rand.Read(resp) //nolint:errcheck
		binary.LittleEndian.PutUint32(resp, wgResponse)
		binary.LittleEndian.PutUint32(resp[8:], 0xabcdef01) // receiver = client's sender
		ck := mac1Key(clientPub[:])
		mac1(&ck, resp, false)
		out, ok := b.wrap(append([]byte{}, resp...), ep)
		if !ok || len(out) != respSize+o.S2 {
			t.Fatalf("response not sent (ok=%v, %d bytes)", ok, len(out))
		}
		msg := out[o.S2:]
		if header(msg) != o.H2 {
			t.Fatal("response header not disguised")
		}
		if !mac1(&ck, msg, true) {
			t.Fatal("the AmneziaWG client would refuse the response: wrong MAC1")
		}

		// A handshake the server starts goes to the client it learned.
		init2 := make([]byte, initSize)
		binary.LittleEndian.PutUint32(init2, wgInit)
		out, ok = b.wrap(init2, ep)
		if !ok || len(out) != initSize+o.S1 || header(out[o.S1:]) != o.H1 || !mac1(&ck, out[o.S1:], true) {
			t.Fatal("server initiation wrong")
		}
		if _, ok := b.wrap(append([]byte{}, init2...), "198.51.100.1:1"); ok {
			t.Fatal("initiation to an unknown client was sent")
		}

		// A full packet at the usual MTU: 1420 bytes and WireGuard's 32,
		// not a multiple of 16.
		full := make([]byte, 1420+32)
		binary.LittleEndian.PutUint32(full, o.H4)
		if n := b.unwrap(full, ep); n != len(full) || header(full) != wgData {
			t.Fatal("full-size data from the client dropped")
		}

		// Data both ways.
		data := make([]byte, 96)
		rand.Read(data) //nolint:errcheck
		binary.LittleEndian.PutUint32(data, o.H4)
		if n := b.unwrap(data, ep); n != 96 || header(data) != wgData {
			t.Fatal("data from the client dropped")
		}
		out, _ = b.wrap(data, ep)
		if header(out) != o.H4 {
			t.Fatal("data to the client not disguised")
		}
	}
}

func TestObfsDropsJunkAndForgery(t *testing.T) {
	o := Obfs{Jc: 4, Jmin: 40, Jmax: 70, S1: 20, S2: 30, H1: 1001, H2: 1002, H3: 1003, H4: 1004}
	b, serverPub := testBind(t, o)
	_, clientPub := keyPair(t)
	msg := func(typ uint32, size int) []byte {
		p := make([]byte, size)
		rand.Read(p) //nolint:errcheck
		binary.LittleEndian.PutUint32(p, typ)
		return p
	}
	// Junk, a QUIC-looking packet and plain WireGuard.
	for _, p := range [][]byte{msg(0x12345678, 50), msg(0x40ff0000, 70), {0xc3, 0, 0, 0, 1, 8}, msg(wgInit, initSize), msg(wgData, 96)} {
		if n := b.unwrap(append([]byte{}, p...), "x:1"); n != 0 {
			t.Fatalf("packet of %d bytes (header %x) let through as %d bytes", len(p), p[:4], n)
		}
	}
	// An initiation with H1 but a MAC1 made for another server.
	_, otherPub := keyPair(t)
	bad := append(make([]byte, o.S1), initiation(t, clientPub, otherPub, o.H1, 1)...)
	if n := b.unwrap(bad, "x:1"); n != 0 {
		t.Fatal("initiation with a wrong MAC1 let through")
	}
	// A plain-WireGuard MAC (made over type 1) is wrong for AmneziaWG.
	plain := initiation(t, clientPub, serverPub, wgInit, 1)
	binary.LittleEndian.PutUint32(plain, o.H1)
	if n := b.unwrap(append(make([]byte, o.S1), plain...), "x:1"); n != 0 {
		t.Fatal("initiation with a MAC over the wrong header let through")
	}
}

func TestObfsValidate(t *testing.T) {
	good := Obfs{Jc: 3, Jmin: 40, Jmax: 70, S1: 10, S2: 20, H1: 5, H2: 6, H3: 7, H4: 8}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]Obfs{
		"same size":     {Jmin: 1, Jmax: 2, S1: 10, S2: 66, H1: 5, H2: 6, H3: 7, H4: 8},
		"wg header":     {Jmin: 1, Jmax: 2, S1: 10, S2: 20, H1: 1, H2: 6, H3: 7, H4: 8},
		"same header":   {Jmin: 1, Jmax: 2, S1: 10, S2: 20, H1: 5, H2: 5, H3: 7, H4: 8},
		"jmin > jmax":   {Jmin: 9, Jmax: 2, S1: 10, S2: 20, H1: 5, H2: 6, H3: 7, H4: 8},
		"s1 too big":    {Jmin: 1, Jmax: 2, S1: 2000, S2: 20, H1: 5, H2: 6, H3: 7, H4: 8},
		"too much junk": {Jc: 500, Jmin: 1, Jmax: 2, S1: 10, S2: 20, H1: 5, H2: 6, H3: 7, H4: 8},
	} {
		if bad.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestObfsClientLines(t *testing.T) {
	o := Obfs{Jc: 3, Jmin: 40, Jmax: 70, S1: 10, S2: 20, H1: 5, H2: 6, H3: 7, H4: 8, I: [5]string{"<r 64>"}}
	got := o.ClientLines()
	for _, want := range []string{"Jc = 3\n", "S2 = 20\n", "H4 = 8\n", "I1 = <r 64>\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("client lines lack %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "I2") {
		t.Fatal("empty I2 written")
	}
}
