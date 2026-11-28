package xraytool

import (
	"strings"
	"testing"
)

func TestGenerators(t *testing.T) {
	x, pq, err := VLESSEncryption()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []KeyPair{x, pq} {
		if !strings.HasPrefix(p.Decryption, "mlkem768x25519plus.native.600s.") || !strings.HasPrefix(p.Encryption, "mlkem768x25519plus.native.0rtt.") {
			t.Fatalf("pair %+v", p)
		}
	}
	if len(pq.Encryption) <= len(x.Encryption) {
		t.Fatal("the ML-KEM client key is the long one")
	}
	seed, verify, err := MLDSA65("")
	if err != nil || len(seed) != 43 || len(verify) < 100 {
		t.Fatalf("mldsa65 %q %d %v", seed, len(verify), err)
	}
	seed2, verify2, err := MLDSA65(seed)
	if err != nil || seed2 != seed || verify2 != verify {
		t.Fatal("the verify key must come from the seed")
	}
	list, keys, err := ECH("ech.example.com")
	if err != nil || len(list) < 40 || len(keys) < 40 {
		t.Fatalf("ech %q %q %v", list, keys, err)
	}
	list2, _, _ := ECH("")
	if list2 == list {
		t.Fatal("new keys each time")
	}
}
