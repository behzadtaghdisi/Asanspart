// Package probe tests an outbound: it starts a private Xray with only that
// outbound and fetches a small page through it, reporting how long the first
// request took (which includes connecting), the round trip of the next ones,
// and the address and country the traffic comes out from.
package probe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all" // every protocol and transport

	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
)

// TraceURL answers with the visitor's address ("ip=") and country ("loc=").
var TraceURL = "https://www.cloudflare.com/cdn-cgi/trace"

// FallbackURLs are tried in order when TraceURL cannot be reached through
// the outbound, since one site may be blocked where another is not (in
// Iran www.cloudflare.com often is). Pages that are not a Cloudflare trace
// only show that the outbound works, without the exit address.
var FallbackURLs = []string{
	"https://1.1.1.1/cdn-cgi/trace",
	"http://www.cloudflare.com/cdn-cgi/trace",
	"https://www.gstatic.com/generate_204",
}

// Result is what a test found.
type Result struct {
	OK bool `json:"ok"`
	// ConnectMs is the first request, with the connection set up.
	ConnectMs int `json:"connectMs,omitempty"`
	// PingMs is the quickest of the later requests on the same connection.
	PingMs  int    `json:"pingMs,omitempty"`
	ExitIP  string `json:"exitIp,omitempty"`
	Country string `json:"country,omitempty"`
	Colo    string `json:"colo,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Outbound tests one Xray outbound. Panel keys (_asp) are ignored.
func Outbound(ctx context.Context, outbound json.RawMessage, timeout time.Duration) Result {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var ob map[string]any
	if err := json.Unmarshal(outbound, &ob); err != nil {
		return Result{Error: "invalid outbound: " + err.Error()}
	}
	ob["tag"] = "probe"
	delete(ob, "proxySettings") // a chained outbound is tested on its own
	cfg, _ := json.Marshal(map[string]any{
		"log":       map[string]any{"loglevel": "none"},
		"inbounds":  []any{map[string]any{"tag": "unused", "listen": "127.0.0.1", "port": 1, "protocol": "dokodemo-door", "settings": map[string]any{"address": "127.0.0.1", "port": 1, "network": "tcp"}}},
		"outbounds": []any{ob},
	})
	clean, _, err := xrayconf.Parse(cfg)
	if err != nil {
		return Result{Error: err.Error()}
	}
	// The placeholder inbound only satisfies the parser.
	var root map[string]json.RawMessage
	json.Unmarshal(clean, &root) //nolint:errcheck
	delete(root, "inbounds")
	clean, _ = json.Marshal(root)
	xc, err := serial.LoadJSONConfig(bytes.NewReader(clean))
	if err != nil {
		return Result{Error: "invalid outbound: " + err.Error()}
	}
	inst, err := core.New(xc)
	if err != nil {
		return Result{Error: err.Error()}
	}
	if err := inst.Start(); err != nil {
		return Result{Error: err.Error()}
	}
	defer inst.Close() //nolint:errcheck
	return Through(ctx, func(ctx context.Context, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		p, err := strconv.Atoi(port)
		if err != nil {
			return nil, err
		}
		return core.Dial(ctx, inst, xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(p)))
	})
}

// Through tests a way of dialing out, such as a SOCKS proxy.
func Through(ctx context.Context, dial func(ctx context.Context, addr string) (net.Conn, error)) Result {
	tr := &http.Transport{
		DialContext:         func(ctx context.Context, _, addr string) (net.Conn, error) { return dial(ctx, addr) },
		MaxIdleConnsPerHost: 1,
		ForceAttemptHTTP2:   false,
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr}
	get := func(url string) (string, time.Duration, error) {
		start := time.Now()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		res, err := hc.Do(req)
		if err != nil {
			return "", 0, err
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
		if err != nil {
			return "", 0, err
		}
		if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNoContent {
			return "", 0, fmt.Errorf("the test page answered %s", res.Status)
		}
		return string(body), time.Since(start), nil
	}
	var (
		body  string
		first time.Duration
		err   error
		url   string
	)
	for _, url = range append([]string{TraceURL}, FallbackURLs...) {
		if body, first, err = get(url); err == nil || ctx.Err() != nil {
			break
		}
		// The next site gets a fresh connection.
		tr.CloseIdleConnections()
	}
	if err != nil {
		return Result{Error: clean(err)}
	}
	r := Result{OK: true, ConnectMs: ms(first)}
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch k {
		case "ip":
			r.ExitIP = v
		case "loc":
			r.Country = v
		case "colo":
			r.Colo = v
		}
	}
	best := time.Duration(0)
	for range 3 {
		if _, d, err := get(url); err == nil && (best == 0 || d < best) {
			best = d
		}
	}
	if best == 0 {
		best = first
	}
	r.PingMs = ms(best)
	return r
}

func ms(d time.Duration) int { return max(1, int(d.Round(time.Millisecond)/time.Millisecond)) }

func clean(err error) string {
	var ue interface{ Unwrap() error }
	if errors.As(err, &ue) && errors.Is(err, context.DeadlineExceeded) {
		return "timed out: the outbound's server did not answer"
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "deadline exceeded") || strings.Contains(s, "Client.Timeout"):
		return "timed out: the outbound's server did not answer"
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || strings.HasSuffix(s, ": EOF") || strings.Contains(s, "connection reset"):
		// Xray closes the connection when the outbound fails, so the test
		// page sees only an empty answer.
		return "the outbound closed the connection: its server is not reachable from here, refused the settings (wrong key, UUID, SNI or transport), or the connection is filtered (" + s + ")"
	}
	return s
}
