package core

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPublicOnly(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:80", "[::1]:5432", "10.0.0.5:80", "192.168.1.1:443", "169.254.169.254:80",
		"100.100.100.200:80", "[::ffff:127.0.0.1]:80", "[fd00::1]:80", "0.0.0.0:80", "nonsense"} {
		if publicOnly("tcp", addr, nil) == nil {
			t.Errorf("%s allowed", addr)
		}
	}
	for _, addr := range []string{"140.82.121.4:443", "[2606:50c0:8000::153]:443"} {
		if err := publicOnly("tcp", addr, nil); err != nil {
			t.Errorf("%s refused: %v", addr, err)
		}
	}
}

func TestPublicClientRefusesThisServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the local server was reached")
	}))
	defer srv.Close()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if _, err := publicClient.Do(req); !errors.Is(err, errPrivateAddress) {
		t.Fatalf("err %v", err)
	}
}
