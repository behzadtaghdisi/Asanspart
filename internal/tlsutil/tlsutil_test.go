package tlsutil

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"testing"
)

func TestSelfSigned(t *testing.T) {
	dir := t.TempDir()
	cert, key, err := SelfSigned(dir, []string{"203.0.113.9", "panel.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != "203.0.113.9" || len(leaf.DNSNames) != 1 {
		t.Fatalf("names %v %v", leaf.IPAddresses, leaf.DNSNames)
	}
	if st, _ := os.Stat(key); st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", st.Mode())
	}
	// A second call keeps the same certificate.
	before, _ := os.ReadFile(cert)
	if _, _, err := SelfSigned(dir, []string{"203.0.113.9"}); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(cert)
	if string(before) != string(after) {
		t.Fatal("the certificate changed on a second call")
	}
	if _, _, err := SelfSigned(dir, nil); err == nil {
		t.Fatal("no hosts must fail")
	}
}
