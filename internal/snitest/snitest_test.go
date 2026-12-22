package snitest

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestScoreOrder(t *testing.T) {
	good := Result{TLS13: true, H2: true, Curve: "X25519MLKEM768", PQ: true, CertValid: true, Status: 200, HandshakeMs: 12, SameNet: true}
	common := good
	common.Popular, common.SameNet, common.HandshakeMs = true, false, 120
	bad := Result{TLS13: false}
	for _, r := range []*Result{&good, &common, &bad} {
		score(r)
	}
	if !(good.Score > common.Score && common.Score > bad.Score) || bad.Score != 0 || good.Score > 100 {
		t.Fatalf("scores: good %d, common %d, bad %d", good.Score, common.Score, bad.Score)
	}
}

func TestSameSite(t *testing.T) {
	if !sameSite("www.example.com", "example.com") || sameSite("www.example.com", "www.other.com") {
		t.Fatal("sameSite")
	}
}

// TestLocalServer runs the whole test against a local HTTP/2 server with a
// certificate the test does not trust.
func TestLocalServer(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "test")
		w.WriteHeader(http.StatusOK)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	r := Test(context.Background(), "localhost", p)
	if r.Error != "" {
		t.Fatalf("error: %s", r.Error)
	}
	if !r.TLS13 || !r.H2 || r.CertValid || r.CertError == "" || r.Status != 200 || r.Server != "test" {
		t.Fatalf("result: %+v", r)
	}
	if _, err := Run(context.Background(), Request{Scan: "10.0.0.0/8"}, ""); err == nil {
		t.Fatal("a scan larger than /22 must be refused")
	}
}
