package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestOutbound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("fl=1\nip=198.51.100.7\nloc=DE\ncolo=FRA\n"))
	}))
	defer srv.Close()
	TraceURL = srv.URL

	r := Outbound(context.Background(), []byte(`{"protocol":"freedom","tag":"direct","_asp":{"kind":"x"}}`), 5*time.Second)
	if !r.OK || r.ExitIP != "198.51.100.7" || r.Country != "DE" || r.Colo != "FRA" || r.PingMs <= 0 || r.ConnectMs <= 0 {
		t.Fatalf("direct: %+v", r)
	}
	bad := Outbound(context.Background(), []byte(`{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1}]}}`), 3*time.Second)
	if bad.OK || bad.Error == "" {
		t.Fatalf("a dead proxy: %+v", bad)
	}
	if r := Outbound(context.Background(), []byte(`{"protocol":"nope"}`), time.Second); r.OK || r.Error == "" {
		t.Fatalf("an invalid outbound: %+v", r)
	}
}
