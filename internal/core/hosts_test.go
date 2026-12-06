package core

import (
	"testing"

	"github.com/behzadtaghdisi/asanspart/internal/outbound"
)

func TestApplyHostSecurity(t *testing.T) {
	// A plain WebSocket inbound behind a CDN that serves TLS.
	s := &outbound.Spec{Transport: &outbound.Transport{Type: "ws", Path: "/x"}}
	applyHost(s, &Host{Remark: "cdn", Address: "cdn.example.com", Security: "tls", SNI: "sni.example.com", Fingerprint: "chrome", ALPN: "h2,http/1.1"})
	if s.TLS == nil || s.TLS.ServerName != "sni.example.com" || s.TLS.Fingerprint != "chrome" || len(s.TLS.ALPN) != 2 {
		t.Fatalf("tls on: %+v", s.TLS)
	}
	// Without an SNI the address is the server name.
	s = &outbound.Spec{}
	applyHost(s, &Host{Address: "cdn.example.com", Security: "tls"})
	if s.TLS == nil || s.TLS.ServerName != "cdn.example.com" {
		t.Fatalf("tls default sni: %+v", s.TLS)
	}
	// "none" removes TLS but never REALITY.
	s = &outbound.Spec{TLS: &outbound.TLS{ServerName: "a"}}
	applyHost(s, &Host{Security: "none"})
	if s.TLS != nil {
		t.Fatal("tls not removed")
	}
	s = &outbound.Spec{TLS: &outbound.TLS{Reality: true, ServerName: "a"}}
	applyHost(s, &Host{Security: "none"})
	if s.TLS == nil {
		t.Fatal("reality removed")
	}
	// "" keeps the inbound's.
	s = &outbound.Spec{TLS: &outbound.TLS{ServerName: "a"}}
	applyHost(s, &Host{})
	if s.TLS == nil || s.TLS.ServerName != "a" {
		t.Fatal("inherit changed tls")
	}
}

func TestHostValidateSecurity(t *testing.T) {
	h := Host{Remark: "r", Address: "a", Security: "reality"}
	if h.validate() == nil {
		t.Fatal("unknown security accepted")
	}
	h.Security = "tls"
	if err := h.validate(); err != nil {
		t.Fatal(err)
	}
}
