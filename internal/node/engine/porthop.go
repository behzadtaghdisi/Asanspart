package engine

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Port hopping for Hysteria2 on sing-box: users' apps jump between the UDP
// ports of a range ("_asp.portHop": "20000-40000"), which makes the
// connection much harder to throttle by port. The kernel sends every port of
// the range to the inbound's own port, in a NAT chain of its own.

const hopChain = "ASP_HOP"

var hopRange = regexp.MustCompile(`^(\d{1,5})-(\d{1,5})$`)

type portHop struct {
	from, to, port int
}

// parsePortHop reads "20000-40000"; false when empty or invalid.
func parsePortHop(s string, port int) (portHop, bool) {
	m := hopRange.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return portHop{}, false
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	if a < 1 || b > 65535 || a >= b || port < 1 {
		return portHop{}, false
	}
	return portHop{from: a, to: b, port: port}, true
}

// hopOf returns the hop range of a sing-box inbound, read from its panel
// hints.
func hopOf(raw json.RawMessage, port int) (portHop, bool) {
	var h struct {
		Hints struct {
			PortHop string `json:"portHop"`
		} `json:"_asp"`
	}
	json.Unmarshal(raw, &h) //nolint:errcheck
	return parsePortHop(h.Hints.PortHop, port)
}

var (
	hopMu   sync.Mutex
	hopLast = "-" // nothing applied yet
)

// runHop runs iptables or ip6tables; tests replace it.
var runHop = func(bin string, args ...string) error {
	out, err := exec.Command(bin, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v %s", bin, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// applyPortHops makes the NAT chain hold exactly these ranges. It does
// nothing when they did not change since the last call.
func applyPortHops(hops []portHop) {
	sort.Slice(hops, func(i, j int) bool { return hops[i].from < hops[j].from })
	key := fmt.Sprint(hops)
	hopMu.Lock()
	defer hopMu.Unlock()
	if key == hopLast {
		return
	}
	if runtime.GOOS != "linux" {
		hopLast = key
		return
	}
	if len(hops) == 0 {
		// Only empty the chain if an earlier run made it.
		for _, bin := range []string{"iptables", "ip6tables"} {
			if _, err := exec.LookPath(bin); err == nil {
				runHop(bin, "-t", "nat", "-F", hopChain) //nolint:errcheck
			}
		}
		hopLast = key
		return
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(bin); err != nil {
			if bin == "iptables" {
				slog.Warn("port hopping needs iptables")
			}
			continue
		}
		runHop(bin, "-t", "nat", "-N", hopChain) //nolint:errcheck // exists already
		if runHop(bin, "-t", "nat", "-C", "PREROUTING", "-j", hopChain) != nil {
			if err := runHop(bin, "-t", "nat", "-I", "PREROUTING", "-j", hopChain); err != nil {
				slog.Warn("port hopping", "error", err)
				continue
			}
		}
		runHop(bin, "-t", "nat", "-F", hopChain) //nolint:errcheck
		for _, h := range hops {
			if err := runHop(bin, "-t", "nat", "-A", hopChain, "-p", "udp", "--dport", fmt.Sprintf("%d:%d", h.from, h.to),
				"-j", "REDIRECT", "--to-ports", strconv.Itoa(h.port)); err != nil {
				slog.Warn("port hopping", "error", err)
			}
		}
	}
	hopLast = key
}
