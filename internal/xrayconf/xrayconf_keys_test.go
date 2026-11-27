package xrayconf

import "testing"

func TestNewRealityKeys(t *testing.T) {
	priv, pub, err := NewRealityKeys()
	if err != nil || len(priv) != 43 || len(pub) != 43 {
		t.Fatalf("%q %q %v", priv, pub, err)
	}
	again, err := RealityPublicKey(priv)
	if err != nil || again != pub {
		t.Fatalf("public key does not match: %s %s", again, pub)
	}
	// The known pair used across the tests.
	if got, _ := RealityPublicKey("aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks"); got == "" {
		t.Fatal("known key")
	}
	p2, _, _ := NewRealityKeys()
	if p2 == priv {
		t.Fatal("keys must differ")
	}
}
