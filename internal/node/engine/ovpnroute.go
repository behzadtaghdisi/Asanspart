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
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
)

// OpenVPN users' traffic goes through Xray, like everyone else's: routing
// rules, balancers and outbounds such as Psiphon and WARP apply to it. Each
// OpenVPN inbound gets an Xray TUN inbound with the same tag, and the
// kernel sends what OpenVPN's users send (from their address range) to that
// interface through a routing table of its own. Replies go back to OpenVPN
// by the normal routes. Traffic is still counted by OpenVPN, per user; the
// TUN inbound has no users, so nothing is counted twice.
//
// An inbound with "_asp.direct": true skips Xray and goes straight out, as
// before.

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

// ovpnTunInbound is the Xray TUN inbound that takes an OpenVPN inbound's
// traffic, under its tag so rules about the inbound apply.
func ovpnTunInbound(tag string, r ovpnRoute) json.RawMessage {
	b, _ := json.Marshal(map[string]any{
		"tag": tag, "protocol": "tun", "port": 0,
		"settings": map[string]any{"name": r.dev, "MTU": 1500},
		"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true},
	})
	return b
}

// tunPrefix starts the name of every TUN interface made here.
const tunPrefix = "aspv"

// netClassDir lists the kernel's network interfaces; tests replace it.
var netClassDir = "/sys/class/net"

// freeTuns removes the TUN interfaces of an Xray that has stopped. Xray
// never closes a TUN inbound (its handler has no Close, and core.New makes
// the interface before Start), so the interface stays attached to this
// process after Close and after a failed start. Making it again under the
// same name then fails with "device or resource busy", and Xray does not
// start at all. Deleting the interface also ends the old reader. Call it
// only while no Xray of this engine runs.
func freeTuns() {
	for try := 0; try < 5; try++ {
		left := 0
		ents, err := os.ReadDir(netClassDir)
		if err != nil {
			return
		}
		for _, e := range ents {
			if !strings.HasPrefix(e.Name(), tunPrefix) {
				continue
			}
			if err := runIP("link", "del", "dev", e.Name()); err != nil {
				left++
				slog.Warn("free the OpenVPN TUN interface", "error", err)
			}
		}
		if left == 0 {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

var runIP = func(args ...string) error {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// routeOpenVPN points the kernel at the TUN interfaces of the running Xray.
// It runs after every start of Xray (which makes the interfaces anew) and
// removes the rules of inbounds that are gone.
func routeOpenVPN(routes []ovpnRoute) {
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
			slog.Warn("OpenVPN through Xray", "error", err)
			continue
		}
		// What the node itself sends to the tunnel's own addresses (from
		// the OpenVPN server's address, such as answers to a ping of
		// 10.8.0.1) goes back by the main table, not into Xray.
		runIP("route", "replace", "throw", r.subnet.String(), "table", t) //nolint:errcheck
		for runIP("rule", "del", "priority", t) == nil {
		}
		if err := runIP("rule", "add", "from", r.subnet.String(), "lookup", t, "priority", t); err != nil {
			slog.Warn("OpenVPN through Xray", "error", err)
		}
	}
}
