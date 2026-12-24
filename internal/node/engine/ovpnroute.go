package engine

import (
	"encoding/json"
	"fmt"
	"hash/crc32"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/behzadtaghdisi/asanspart/internal/node/tunserver"
	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
)

// OpenVPN users' traffic goes through Xray, like everyone else's: routing
// rules, balancers and outbounds such as Psiphon and WARP apply to it. Each
// OpenVPN inbound gets a TUN interface of the node's own (see tunserver),
// and the kernel sends what OpenVPN's users send (from their address range)
// to that interface through a routing table of its own. The node hands the
// connections to Xray under the inbound's tag. Replies go back to OpenVPN by
// the normal routes. Traffic is still counted by OpenVPN, per user; these
// connections name no user, so nothing is counted twice.
//
// The interface does not belong to Xray, so it stays up when Xray restarts.
//
// An inbound with "_asp.direct": true skips Xray and goes straight out, as
// before.

// ovpnTun is the running interface of an OpenVPN inbound.
type ovpnTun struct {
	route ovpnRoute
	srv   *tunserver.Server
	close func()
}

type ovpnRoute struct {
	subnet netip.Prefix
	dev    string
	table  int
}

// ovpnTable is the routing table (and rule priority) of an inbound's tag.
func ovpnTable(tag string) int { return 20000 + int(crc32.ChecksumIEEE([]byte(tag))%9000) }

// ovpnDev is the TUN interface name of an inbound (at most 15 bytes).
func ovpnDev(tag string) string {
	return fmt.Sprintf(tunPrefix+"%08x", crc32.ChecksumIEEE([]byte(tag)))
}

// tunAvailable reports whether this server can make TUN interfaces; without
// them OpenVPN traffic goes straight out.
var tunAvailable = func() bool {
	if os.Geteuid() != 0 { // making interfaces needs root
		return false
	}
	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	f.Close()
	_, err = exec.LookPath("ip")
	return err == nil
}

// ovpnThroughXray returns the route for an OpenVPN inbound whose traffic
// goes through Xray, or false when it goes straight out.
func ovpnThroughXray(in *xrayconf.Inbound) (ovpnRoute, bool) {
	var raw struct {
		Settings struct {
			Subnet string `json:"subnet"`
		} `json:"settings"`
		Hints struct {
			Direct bool `json:"direct"`
		} `json:"_asp"`
	}
	json.Unmarshal(in.Raw, &raw) //nolint:errcheck
	if raw.Hints.Direct || !tunAvailable() {
		return ovpnRoute{}, false
	}
	subnet, err := netip.ParsePrefix(raw.Settings.Subnet)
	if err != nil {
		subnet = netip.MustParsePrefix("10.8.0.0/16")
	}
	return ovpnRoute{subnet: subnet.Masked(), dev: ovpnDev(in.Tag), table: ovpnTable(in.Tag)}, true
}

// tunPrefix starts the name of every TUN interface made here.
const tunPrefix = "aspv"

// openTun makes an interface; tests replace it.
var openTun = tunserver.Open

// startTuns runs the interfaces of these inbounds (by tag) and stops the
// others. One that runs already with the same settings is left alone.
func (e *Engine) startTuns(want map[string]ovpnRoute) error {
	for tag, t := range e.tuns {
		if rt, ok := want[tag]; !ok || rt != t.route {
			t.stop()
			delete(e.tuns, tag)
			e.unrouted = true
		}
	}
	var firstErr error
	for tag, rt := range want {
		if e.tuns[tag] != nil {
			continue
		}
		t, err := e.startTun(tag, rt)
		if err != nil {
			slog.Error("OpenVPN through Xray", "tag", tag, "error", err)
			firstErr = cmpErr(firstErr, fmt.Errorf("OpenVPN %s: routing does not apply to its users: %w", tag, err))
			continue
		}
		e.tuns[tag] = t
		e.unrouted = true
	}
	if e.unrouted {
		routes := make([]ovpnRoute, 0, len(e.tuns))
		for _, t := range e.tuns {
			routes = append(routes, t.route)
		}
		err := routeOpenVPN(routes)
		e.unrouted = err != nil
		firstErr = cmpErr(firstErr, err)
	}
	return firstErr
}

func (e *Engine) startTun(tag string, rt ovpnRoute) (*ovpnTun, error) {
	ep, closeDev, err := openTun(rt.dev, func(err error) { slog.Error("OpenVPN through Xray stopped", "tag", tag, "error", err) })
	if err != nil {
		return nil, err
	}
	srv, err := tunserver.Start(tag, ep, func() tunserver.Dispatcher {
		if d := e.disp.Load(); d != nil {
			return d
		}
		return nil
	}, nil)
	if err != nil {
		closeDev()
		return nil, err
	}
	t := &ovpnTun{route: rt, srv: srv, close: closeDev}
	if err := runIP("link", "set", "dev", rt.dev, "mtu", strconv.Itoa(tunserver.MTU), "up"); err != nil {
		t.stop()
		return nil, err
	}
	return t, nil
}

func (t *ovpnTun) stop() {
	t.srv.Close()
	t.close() // the interface goes with its last descriptor
}

var runIP = func(args ...string) error {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// routeOpenVPN points the kernel at the TUN interfaces and removes the rules
// of inbounds that are gone. Tests replace it.
var routeOpenVPN = func(routes []ovpnRoute) error {
	var firstErr error
	want := map[int]bool{}
	for _, r := range routes {
		want[r.table] = true
	}
	if out, err := exec.Command("ip", "rule", "show").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			prio, _, ok := strings.Cut(strings.TrimSpace(line), ":")
			p, err := strconv.Atoi(prio)
			if !ok || err != nil || p < 20000 || p >= 29000 || !strings.Contains(line, "lookup "+prio) || want[p] {
				continue
			}
			runIP("rule", "del", "priority", prio) //nolint:errcheck
		}
	}
	for _, r := range routes {
		t := strconv.Itoa(r.table)
		// Loose reverse-path checks: replies come in on the TUN interface
		// from addresses routed elsewhere.
		os.WriteFile("/proc/sys/net/ipv4/conf/"+r.dev+"/rp_filter", []byte("2"), 0o644) //nolint:errcheck
		if err := runIP("route", "replace", "default", "dev", r.dev, "table", t); err != nil {
			firstErr = cmpErr(firstErr, err)
			continue
		}
		// What the node itself sends to the tunnel's own addresses (from
		// the OpenVPN server's address, such as answers to a ping of
		// 10.8.0.1) goes back by the main table, not into Xray.
		runIP("route", "replace", "throw", r.subnet.String(), "table", t) //nolint:errcheck
		for runIP("rule", "del", "priority", t) == nil {
		}
		if err := runIP("rule", "add", "from", r.subnet.String(), "lookup", t, "priority", t); err != nil {
			firstErr = cmpErr(firstErr, err)
		}
	}
	return firstErr
}
