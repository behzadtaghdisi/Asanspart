package sysinfo

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

var (
	ipMu   sync.Mutex
	ipAt   time.Time
	ipLast []string
)

// PublicIPs returns this server's public IPv4 address as seen from the
// internet, the address of its default route when that differs, such as
// behind NAT, and its global IPv6 address when it has one. The result is
// cached for an hour.
func PublicIPs(ctx context.Context) []string {
	ipMu.Lock()
	defer ipMu.Unlock()
	if ipLast != nil && time.Since(ipAt) < time.Hour {
		return ipLast
	}
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil && !seen[a.String()] {
			seen[a.String()] = true
			out = append(out, a.String())
		}
	}
	client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
		},
	}}
	for _, u := range []string{"https://api.ipify.org", "https://ipv4.icanhazip.com", "https://ifconfig.me/ip"} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		res, err := client.Do(req)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(res.Body, 64))
		res.Body.Close()
		if res.StatusCode == http.StatusOK {
			add(string(b))
			break
		}
	}
	// The source address of the default route needs no internet access.
	if c, err := net.Dial("udp4", "1.1.1.1:53"); err == nil {
		if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
			add(a.IP.String())
		}
		c.Close()
	}
	// The panel's IPv6 address too: a node reached by its IPv6 address (or
	// by a name with an AAAA record) sees the panel come from it, and
	// refused it before ("address not allowed"), so the node never
	// connected although nothing looked wrong.
	if c, err := net.Dial("udp6", "[2606:4700:4700::1111]:53"); err == nil {
		if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
			if ip, ok := netip.AddrFromSlice(a.IP); ok && ip.Is6() && !ip.Is4In6() && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				add(ip.String())
			}
		}
		c.Close()
	}
	ipLast, ipAt = out, time.Now()
	return out
}
