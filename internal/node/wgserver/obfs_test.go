package wgserver

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"strings"
	"testing"
)

// msg is a WireGuard message of a type and size with random contents.
func msg(typ uint32, size int) []byte {
	p := make([]byte, size)
	rand.Read(p) //nolint:errcheck
	binary.LittleEndian.PutUint32(p, typ)
	return p
}

// clientSend is what an AmneziaWG client puts on the wire for a WireGuard
// message (written from AmneziaWG's description, not from wrap).
func clientSend(o Obfs, p []byte) []byte {
	typ := binary.LittleEndian.Uint32(p)
	var s int
	var h uint32
	switch typ {
	case wgInit:
		s, h = o.S1, o.H1
	case wgResponse:
		s, h = o.S2, o.H2
	case wgCookie:
		h = o.H3
	default:
		h = o.H4
	}
	out := make([]byte, s+len(p))
	rand.Read(out[:s]) //nolint:errcheck
	copy(out[s:], p)
	binary.LittleEndian.PutUint32(out[s:], h)
	return out
}

// clientReceive is how an AmneziaWG client reads what the server sent.
func clientReceive(o Obfs, p []byte) []byte {
	switch {
	case len(p) == respSize+o.S2 && binary.LittleEndian.Uint32(p[o.S2:]) == o.H2:
		out := append([]byte{}, p[o.S2:]...)
		binary.LittleEndian.PutUint32(out, wgResponse)
		return out
	case len(p) == cookieSize && binary.LittleEndian.Uint32(p) == o.H3:
		out := append([]byte{}, p...)
		binary.LittleEndian.PutUint32(out, wgCookie)
		return out
	case binary.LittleEndian.Uint32(p) == o.H4:
		out := append([]byte{}, p...)
		binary.LittleEndian.PutUint32(out, wgData)
		return out
	}
	return nil
}

func TestObfsRoundTrip(t *testing.T) {
	for range 50 {
		o := RandomObfs()
		if err := o.Validate(); err != nil {
			t.Fatalf("random settings invalid: %v (%+v)", err, o)
		}
		// Client to server: initiation, data, cookie.
		for _, m := range [][]byte{msg(wgInit, initSize), msg(wgData, 32), msg(wgData, 1400), msg(wgCookie, cookieSize)} {
			wire := clientSend(o, m)
			if bytes.Equal(wire[:4], m[:4]) {
				t.Fatal("the header was not disguised")
			}
			buf := make([]byte, 2048)
			copy(buf, wire)
			n := o.unwrap(buf[:len(wire)])
			if n != len(m) || !bytes.Equal(buf[:n], m) {
				t.Fatalf("server read type %d wrong: n=%d want %d", m[0], n, len(m))
			}
		}
		// Server to client: response, cookie, data.
		for _, m := range [][]byte{msg(wgResponse, respSize), msg(wgCookie, cookieSize), msg(wgData, 600)} {
			orig := append([]byte{}, m...)
			wire := o.wrap(m)
			if typ := binary.LittleEndian.Uint32(orig); typ == wgResponse && len(wire) != respSize+o.S2 {
				t.Fatalf("response is %d bytes, want %d", len(wire), respSize+o.S2)
			}
			got := clientReceive(o, wire)
			if !bytes.Equal(got, orig) {
				t.Fatalf("client read type %d wrong", orig[0])
			}
		}
	}
}

func TestObfsDropsJunkAndPlainWireGuard(t *testing.T) {
	o := Obfs{Jc: 4, Jmin: 40, Jmax: 70, S1: 20, S2: 30, H1: 1001, H2: 1002, H3: 1003, H4: 1004}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	// Junk packets, a QUIC-looking signature packet and plain WireGuard.
	for _, p := range [][]byte{msg(0x12345678, 50), msg(0x40ff0000, 70), {0xc3, 0, 0, 0, 1, 8}, msg(wgInit, initSize), msg(wgData, 100)} {
		if n := o.unwrap(append([]byte{}, p...)); n != 0 {
			t.Fatalf("packet of %d bytes (header %x) was let through as %d bytes", len(p), p[:4], n)
		}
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
