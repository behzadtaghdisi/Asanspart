// Package engine runs Xray inside the node process. It starts Xray from the
// panel's config with the users injected, adds and removes users without a
// restart when only the users change, and reads per-user traffic and online
// addresses from Xray's stats.
package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all" // every protocol and transport
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	vlessin "github.com/xtls/xray-core/proxy/vless/inbound"
	vmessin "github.com/xtls/xray-core/proxy/vmess/inbound"
	"github.com/xtls/xray-core/transport/internet"

	"github.com/behzadtaghdisi/asanspart/internal/node/guard"
	"github.com/behzadtaghdisi/asanspart/internal/node/ovpn"
	"github.com/behzadtaghdisi/asanspart/internal/node/singbox"
	"github.com/behzadtaghdisi/asanspart/internal/node/wgserver"
	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
)

// State is what the panel wants the node to run.
type State struct {
	// Config is a full Xray config; the client lists of its inbounds are
	// replaced by Clients.
	Config json.RawMessage `json:"config"`
	// Clients lists the users allowed on each inbound tag.
	Clients map[string][]xrayconf.Client `json:"clients"`
}

// Traffic is bytes moved by one user.
type Traffic struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

// Version returns the embedded Xray version.
func Version() string { return core.Version() }

// Engine runs one Xray instance.
type Engine struct {
	mu       sync.Mutex
	inst     *core.Instance
	full     []byte // the running config, for falling back after a failed start
	baseHash string
	inbounds map[string]*running
	pending  map[int64]Traffic
	guard    *guard.Guard
	// wg are the WireGuard servers, by inbound tag; disp is the dispatcher
	// of the Xray that runs now, which they hand connections to.
	wg   map[string]*wgserver.Server
	disp atomic.Pointer[guard.Dispatcher]
	// vpn runs the OpenVPN inbounds, when the node has OpenVPN.
	vpn *ovpn.Manager
	// weights are the traffic multipliers of the managed inbounds, by tag.
	weights map[string]float64
	// tuns take OpenVPN users' traffic into Xray, by inbound tag (see
	// ovpnroute.go).
	tuns map[string]*ovpnTun
	// unrouted is set while the kernel's rules for tuns are not in place.
	unrouted bool
	// sideErr is set when Xray runs but a WireGuard or OpenVPN inbound next
	// to it does not; the next Apply tries only those again.
	sideErr error
	// failed is the config that did not start last (see failure).
	failed failure

	// sb runs the inbounds that need sing-box (see singbox.go); useSB is
	// whether it is installed, as of the last Apply.
	sb            *singbox.Manager
	useSB         bool
	sbPorts       map[string]int
	sbUsers       map[string]map[string]singbox.User
	sbApplied     map[string]map[string]string
	sbAppliedBase string
	sbErr         string
}

type running struct {
	in      xrayconf.Inbound
	clients map[string]string // email -> client JSON
	// sb is the inbound as configured, when sing-box serves it and in is
	// its bridge; bridge is the bridge's port.
	sb     *xrayconf.Inbound
	bridge int
}

// New returns an engine that runs nothing yet.
func New() *Engine {
	return &Engine{inbounds: map[string]*running{}, pending: map[int64]Traffic{}, wg: map[string]*wgserver.Server{},
		tuns: map[string]*ovpnTun{}, sbPorts: map[string]int{}}
}

// SetGuard puts g in front of Xray from the next start on: it enforces
// per-user limits and cuts off removed users' open connections.
func (e *Engine) SetGuard(g *guard.Guard) {
	e.mu.Lock()
	e.guard = g
	e.mu.Unlock()
}

// SetOpenVPN lets the engine run OpenVPN inbounds with m.
func (e *Engine) SetOpenVPN(m *ovpn.Manager) {
	e.mu.Lock()
	e.vpn = m
	e.mu.Unlock()
}

// Running reports whether Xray is running.
func (e *Engine) Running() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.inst != nil
}

// Result says what Apply did.
type Result struct {
	Restarted bool `json:"restarted"`
	Added     int  `json:"added"`
	Removed   int  `json:"removed"`
}

// Apply makes Xray run st. When only users change it adds and removes them
// in place, so open connections of other users stay up.
func (e *Engine) Apply(ctx context.Context, st State) (Result, error) {
	base, inbounds, err := prepare(st.Config)
	if err != nil {
		return Result{}, err
	}
	e.mu.Lock()
	sbm := e.sb
	e.mu.Unlock()
	useSB := sbm != nil && sbm.Ready()
	desired := map[string]map[string]string{}
	weights := map[string]float64{}
	sbUsers := map[string]map[string]singbox.User{}
	for i := range inbounds {
		in := &inbounds[i]
		if !in.Managed() {
			continue
		}
		weights[in.Tag] = in.TrafficMultiplier()
		m := map[string]string{}
		if useSB && in.WantsSingBox() {
			// Users reach Xray through the bridge, as VLESS users.
			bridge := bridgeInbound(in.Tag, 0)
			users := map[string]singbox.User{}
			for _, c := range st.Clients[in.Tag] {
				email := xrayconf.Email(c.ID)
				m[email] = string(xrayconf.ClientJSON(&bridge, c))
				users[email] = sbUserOf(in, c)
			}
			sbUsers[in.Tag] = users
		} else {
			for _, c := range st.Clients[in.Tag] {
				m[xrayconf.Email(c.ID)] = string(xrayconf.ClientJSON(in, c))
			}
		}
		desired[in.Tag] = m
	}
	// Whether sing-box is there decides how the inbounds run, so it is part
	// of what makes a restart.
	h := sha256.New()
	h.Write(base)
	fmt.Fprintf(h, "|singbox=%v", useSB)
	hash := hex.EncodeToString(h.Sum(nil))

	e.mu.Lock()
	defer e.mu.Unlock()
	e.weights = weights
	if e.guard != nil {
		e.guard.SetWeights(weights)
	}
	e.useSB, e.sbUsers = useSB, sbUsers
	if e.inst == nil || hash != e.baseHash {
		if err := e.failed.wait(hash); err != nil {
			return Result{}, err
		}
		if err := e.restart(base, inbounds, desired); err != nil {
			e.failed.add(hash, err, e.inst != nil)
			return Result{}, err
		}
		e.failed = failure{}
		e.baseHash = hash
		e.syncSingBox()
		return Result{Restarted: true}, e.sideErr
	}
	res, err := e.syncUsers(ctx, desired)
	if err == nil && e.sideErr != nil {
		e.startSides()
		err = e.sideErr
	}
	e.syncSingBox()
	return res, err
}

// failure remembers a config that did not start. The panel pushes a config
// again every few seconds until the node runs it, and each try stops the
// Xray that works, so a config with an error in it would cut everyone off
// every few seconds and keep the processor busy loading geo files. The same
// config is therefore tried again only after a pause that grows.
type failure struct {
	hash  string
	err   error
	tries int
	until time.Time
}

// Pauses between tries of a config that does not start.
const (
	firstPause = 20 * time.Second
	maxPause   = 10 * time.Minute
)

// wait returns the last error of a config while it is not time to try it
// again.
func (f *failure) wait(hash string) error {
	if f.err != nil && f.hash == hash && time.Now().Before(f.until) {
		return f.err
	}
	return nil
}

// add notes a failed try. The pause grows only while another config serves;
// with nothing running there is nobody to cut off, and the cause (a port
// another program held for a moment) may be gone soon.
func (f *failure) add(hash string, err error, serving bool) {
	if f.hash != hash {
		*f = failure{hash: hash}
	}
	pause := firstPause
	if serving {
		pause = min(firstPause<<min(f.tries, 10), maxPause)
	}
	f.err, f.until = err, time.Now().Add(pause)
	f.tries++
}

// prepare reads the config and turns on the per-user statistics the node
// reports. It returns the config without clients, which decides whether a
// restart is needed.
func prepare(config json.RawMessage) ([]byte, []xrayconf.Inbound, error) {
	stripped, inbounds, err := xrayconf.Parse(config)
	if err != nil {
		return nil, nil, err
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(stripped, &root); err != nil {
		return nil, nil, err
	}
	root["stats"] = json.RawMessage(`{}`)
	policy := map[string]json.RawMessage{}
	if root["policy"] != nil {
		json.Unmarshal(root["policy"], &policy) //nolint:errcheck
	}
	levels := map[string]map[string]any{}
	if policy["levels"] != nil {
		json.Unmarshal(policy["levels"], &levels) //nolint:errcheck
	}
	if levels["0"] == nil {
		levels["0"] = map[string]any{}
	}
	levels["0"]["statsUserUplink"] = true
	levels["0"]["statsUserDownlink"] = true
	levels["0"]["statsUserOnline"] = true
	policy["levels"], _ = json.Marshal(levels)
	root["policy"], _ = json.Marshal(policy)
	delete(root, "api") // the node talks to Xray in-process
	addDNSHijack(root, inbounds)
	base, err := json.Marshal(root)
	return base, inbounds, err
}

func (e *Engine) restart(base []byte, inbounds []xrayconf.Inbound, desired map[string]map[string]string) error {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(base, &root); err != nil {
		return err
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(root["inbounds"], &raws); err != nil {
		return err
	}
	run := map[string]*running{}
	e.sbErr = ""
	drop := map[int]bool{}
	for i := range inbounds {
		in := inbounds[i]
		if !in.Managed() {
			continue
		}
		if e.useSB && in.WantsSingBox() {
			// sing-box serves it; Xray gets its users on a local bridge.
			port, err := e.bridgePort(in.Tag)
			if err != nil {
				return err
			}
			bridge := bridgeInbound(in.Tag, port)
			clients := make([]json.RawMessage, 0, len(desired[in.Tag]))
			for _, c := range sortedValues(desired[in.Tag]) {
				clients = append(clients, json.RawMessage(c))
			}
			withClients, err := xrayconf.WithClients(&bridge, clients)
			if err != nil {
				return err
			}
			raws[i] = withClients
			orig := in
			run[in.Tag] = &running{in: bridge, clients: desired[in.Tag], sb: &orig, bridge: port}
			continue
		}
		if in.Protocol == xrayconf.SingBox {
			// It needs sing-box, which this node does not have (yet).
			drop[i] = true
			e.sbErr = "sing-box is not installed on this node, so " + in.Tag + " does not run; install it under Nodes → Cores"
			continue
		}
		if in.Protocol == xrayconf.WireGuard {
			// WireGuard runs on the node's own server, not in Xray.
			run[in.Tag], drop[i] = &running{in: in, clients: desired[in.Tag]}, true
			continue
		}
		if in.Protocol == xrayconf.OpenVPN {
			// OpenVPN runs as its own program; the node hands its users'
			// traffic to Xray under the inbound's tag, so routing (Psiphon,
			// WARP, balancers) applies to it too (see ovpnroute.go).
			run[in.Tag], drop[i] = &running{in: in, clients: desired[in.Tag]}, true
			continue
		}
		clients := make([]json.RawMessage, 0, len(desired[in.Tag]))
		for _, c := range sortedValues(desired[in.Tag]) {
			clients = append(clients, json.RawMessage(c))
		}
		withClients, err := xrayconf.WithClients(&in, clients)
		if err != nil {
			return err
		}
		raws[i] = withClients
		run[in.Tag] = &running{in: in, clients: desired[in.Tag]}
	}
	kept := raws[:0:0]
	for i, r := range raws {
		if !drop[i] {
			kept = append(kept, r)
		}
	}
	root["inbounds"], _ = json.Marshal(kept)
	full, err := json.Marshal(root)
	if err != nil {
		return err
	}
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(full))
	if err != nil {
		return fmt.Errorf("invalid Xray config: %w", err)
	}
	guard.Install(cfg, e.guard)

	// Making the new instance reads the geo files and checks every setting.
	// A config with a mistake in it ends here, while the old one serves.
	inst, err := core.New(cfg)
	if err != nil {
		e.keepDialer()
		return fmt.Errorf("start Xray: %w", err)
	}

	// Ports must be free before the new instance starts, so the old one
	// stops first; its traffic is read before it goes.
	old, oldFull := e.inst, e.full
	if old != nil {
		e.collectLocked()
		e.disp.Store(nil)
		old.Close() //nolint:errcheck
		e.inst = nil
	}
	if err := inst.Start(); err != nil {
		inst.Close() //nolint:errcheck
		if oldFull != nil {
			e.startFrom(oldFull) // keep serving the previous config
		}
		return fmt.Errorf("start Xray: %w", err)
	}
	e.inst, e.full, e.inbounds = inst, full, run
	e.setDispatcher()
	for _, t := range e.tuns {
		t.srv.Reset() // its connections ran through the old Xray
	}
	e.startSides()
	e.syncOpenVPN()
	return nil
}

// startSides runs what works next to Xray and hands it connections: the
// WireGuard servers and the interfaces of OpenVPN inbounds. Those that run
// already with the same settings are left alone.
func (e *Engine) startSides() {
	var wg []*running
	routes := map[string]ovpnRoute{}
	for tag, r := range e.inbounds {
		switch r.in.Protocol {
		case xrayconf.WireGuard:
			wg = append(wg, r)
		case xrayconf.OpenVPN:
			if rt, ok := ovpnThroughXray(&r.in); ok {
				routes[tag] = rt
			}
		}
	}
	e.sideErr = cmpErr(e.startTuns(routes), e.startWireGuard(wg))
}

// keepDialer points Xray's dialer back at the running instance: making
// another one, even one that fails, has replaced it.
func (e *Engine) keepDialer() {
	if e.inst == nil {
		return
	}
	dc, ok := e.inst.GetFeature(dns.ClientType()).(dns.Client)
	om, ok2 := e.inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if ok && ok2 {
		internet.InitSystemDialer(dc, om)
	}
}

func (e *Engine) startFrom(full []byte) {
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(full))
	if err != nil {
		return
	}
	guard.Install(cfg, e.guard)
	inst, err := core.New(cfg)
	if err != nil {
		slog.Error("the previous Xray config does not start either", "error", err)
		return
	}
	if err := inst.Start(); err != nil {
		inst.Close() //nolint:errcheck
		slog.Error("the previous Xray config does not start either", "error", err)
		return
	}
	e.inst = inst
	e.setDispatcher()
	for _, t := range e.tuns {
		t.srv.Reset()
	}
}

func sortedValues(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = m[k]
	}
	return out
}

func (e *Engine) syncUsers(ctx context.Context, desired map[string]map[string]string) (Result, error) {
	var res Result
	im, ok := e.inst.GetFeature(inbound.ManagerType()).(inbound.Manager)
	if !ok {
		return res, errors.New("xray has no inbound manager")
	}
	vpnChanged := false
	defer func() {
		if vpnChanged {
			e.syncOpenVPN()
		}
	}()
	for tag, r := range e.inbounds {
		want := desired[tag]
		if r.in.Protocol == xrayconf.WireGuard {
			if !sameClients(r.clients, want) {
				added, removed := diffCount(r.clients, want)
				if err := e.setPeers(r, want); err != nil {
					return res, fmt.Errorf("WireGuard %s: %w", tag, err)
				}
				res.Added += added
				res.Removed += removed
			}
			continue
		}
		if r.in.Protocol == xrayconf.OpenVPN {
			if !sameClients(r.clients, want) {
				added, removed := diffCount(r.clients, want)
				r.clients = want
				vpnChanged = true
				res.Added += added
				res.Removed += removed
			}
			continue
		}
		var toAdd []json.RawMessage
		var addEmails []string
		for email, cj := range r.clients {
			if want[email] != cj {
				if err := removeUser(ctx, im, tag, email); err != nil {
					return res, err
				}
				// Xray keeps a removed user's open connections; end them.
				if e.guard != nil {
					e.guard.Kill(email, tag)
				}
				delete(r.clients, email)
				res.Removed++
			}
		}
		for email, cj := range want {
			if _, ok := r.clients[email]; !ok {
				toAdd = append(toAdd, json.RawMessage(cj))
				addEmails = append(addEmails, email)
			}
		}
		if len(toAdd) == 0 {
			continue
		}
		users, err := buildUsers(&r.in, toAdd)
		if err != nil {
			return res, err
		}
		h, err := im.GetHandler(ctx, tag)
		if err != nil {
			return res, err
		}
		um, err := userManager(h)
		if err != nil {
			return res, err
		}
		for _, u := range users {
			mu, err := u.ToMemoryUser()
			if err != nil {
				return res, err
			}
			if err := um.AddUser(ctx, mu); err != nil {
				return res, fmt.Errorf("add user %s to %s: %w", u.Email, tag, err)
			}
		}
		for i, email := range addEmails {
			r.clients[email] = string(toAdd[i])
		}
		res.Added += len(toAdd)
	}
	return res, nil
}

func userManager(h inbound.Handler) (proxy.UserManager, error) {
	gi, ok := h.(proxy.GetInbound)
	if !ok {
		return nil, errors.New("inbound cannot manage users")
	}
	um, ok := gi.GetInbound().(proxy.UserManager)
	if !ok {
		return nil, errors.New("inbound cannot manage users")
	}
	return um, nil
}

func removeUser(ctx context.Context, im inbound.Manager, tag, email string) error {
	h, err := im.GetHandler(ctx, tag)
	if err != nil {
		return err
	}
	um, err := userManager(h)
	if err != nil {
		return err
	}
	if err := um.RemoveUser(ctx, email); err != nil && !strings.Contains(err.Error(), "not found") {
		return fmt.Errorf("remove user %s from %s: %w", email, tag, err)
	}
	return nil
}

// buildUsers turns client JSON into Xray users the way Xray's own config
// loader does, so every protocol and cipher is handled by Xray itself.
func buildUsers(in *xrayconf.Inbound, clients []json.RawMessage) ([]*protocol.User, error) {
	raw, err := xrayconf.WithClients(in, clients)
	if err != nil {
		return nil, err
	}
	var ib conf.InboundDetourConfig
	if err := json.Unmarshal(raw, &ib); err != nil {
		return nil, err
	}
	built, err := ib.Build()
	if err != nil {
		return nil, err
	}
	inst, err := built.ProxySettings.GetInstance()
	if err != nil {
		return nil, err
	}
	switch ty := inst.(type) {
	case *vlessin.Config:
		return ty.Clients, nil
	case *vmessin.Config:
		return ty.User, nil
	case *trojan.ServerConfig:
		return ty.Users, nil
	case *shadowsocks.ServerConfig:
		return ty.Users, nil
	case *shadowsocks_2022.MultiUserServerConfig:
		return ty.Users, nil
	case *hysteria.ServerConfig:
		return ty.Users, nil
	}
	return nil, fmt.Errorf("inbound %s: protocol %s has no users", in.Tag, in.Protocol)
}

type counterVisitor interface {
	VisitCounters(func(string, stats.Counter) bool)
}

// collectLocked moves Xray's per-user counters into pending.
func (e *Engine) collectLocked() {
	if e.inst == nil {
		return
	}
	sm, ok := e.inst.GetFeature(stats.ManagerType()).(counterVisitor)
	if !ok {
		return
	}
	sm.VisitCounters(func(name string, c stats.Counter) bool {
		// user>>>EMAIL>>>traffic>>>uplink
		parts := strings.Split(name, ">>>")
		if len(parts) != 4 || parts[0] != "user" || parts[2] != "traffic" {
			return true
		}
		id, ok := xrayconf.ParseEmail(parts[1])
		if !ok {
			return true
		}
		v := c.Set(0)
		if v <= 0 {
			return true
		}
		t := e.pending[id]
		if parts[3] == "uplink" {
			t.Up += v
		} else {
			t.Down += v
		}
		e.pending[id] = t
		return true
	})
}

// TakeTraffic returns and clears the traffic counted since the last call.
func (e *Engine) TakeTraffic() map[int64]Traffic {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.collectLocked()
	out := e.pending
	e.pending = map[int64]Traffic{}
	// Inbound multipliers: Xray counted the raw bytes, the guard counted
	// what the multipliers change.
	if e.guard != nil {
		for email, x := range e.guard.TakeExtra() {
			if id, ok := xrayconf.ParseEmail(email); ok {
				o := out[id]
				o.Up = max(0, o.Up+x[0])
				o.Down = max(0, o.Down+x[1])
				out[id] = o
			}
		}
	}
	if e.vpn != nil {
		mult := e.openVPNWeightLocked()
		for email, t := range e.vpn.TakeTraffic() {
			if id, ok := xrayconf.ParseEmail(email); ok {
				o := out[id]
				o.Up += int64(math.Round(float64(t.Up) * mult))
				o.Down += int64(math.Round(float64(t.Down) * mult))
				out[id] = o
			}
		}
	}
	return out
}

// openVPNWeightLocked returns the multiplier of the node's OpenVPN inbound
// (OpenVPN traffic is counted per user, not per inbound).
func (e *Engine) openVPNWeightLocked() float64 {
	for tag, r := range e.inbounds {
		if r.in.Protocol == xrayconf.OpenVPN {
			if w, ok := e.weights[tag]; ok {
				return w
			}
		}
	}
	return 1
}

// Online returns the addresses each connected user is using.
func (e *Engine) Online() map[int64][]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[int64][]string{}
	if e.vpn != nil {
		for email, ips := range e.vpn.Online() {
			if id, ok := xrayconf.ParseEmail(email); ok {
				out[id] = ips
			}
		}
	}
	if e.inst == nil {
		return out
	}
	sm, ok := e.inst.GetFeature(stats.ManagerType()).(stats.Manager)
	if !ok {
		return out
	}
	seen := map[string]bool{}
	for _, r := range e.inbounds {
		for email := range r.clients {
			if seen[email] {
				continue
			}
			seen[email] = true
			if om := sm.GetOnlineMap("user>>>" + email + ">>>online"); om != nil {
				if ips := om.List(); len(ips) > 0 {
					if id, ok := xrayconf.ParseEmail(email); ok {
						for _, ip := range ips {
							// Users of sing-box inbounds arrive from the
							// node itself.
							if ip == "127.0.0.1" || ip == "::1" {
								continue
							}
							if !slices.Contains(out[id], ip) {
								out[id] = append(out[id], ip)
							}
						}
					}
				}
			}
		}
	}
	return out
}

// Invalidate makes the next Apply restart Xray even when the config has not
// changed, for example after a geo file was replaced.
func (e *Engine) Invalidate() {
	e.mu.Lock()
	e.baseHash, e.failed = "", failure{}
	e.mu.Unlock()
}

// Close stops Xray.
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.inst == nil {
		return nil
	}
	e.collectLocked()
	err := e.inst.Close()
	e.inst = nil
	e.disp.Store(nil)
	for tag, w := range e.wg {
		w.Close()
		delete(e.wg, tag)
	}
	if e.vpn != nil {
		e.vpn.Close()
	}
	e.startTuns(nil) //nolint:errcheck // stops them all
	if e.sb != nil {
		e.sb.Sync(nil, nil) //nolint:errcheck
		e.sbApplied, e.sbAppliedBase = nil, ""
	}
	return err
}

// WireGuardTags lists the WireGuard inbounds that run.
func (e *Engine) WireGuardTags() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, 0, len(e.wg))
	for tag := range e.wg {
		out = append(out, tag)
	}
	sort.Strings(out)
	return out
}

// ResyncOpenVPN starts the OpenVPN inbounds again, after OpenVPN was
// installed.
func (e *Engine) ResyncOpenVPN() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.syncOpenVPN()
}

// syncOpenVPN runs the OpenVPN inbounds with their users.
func (e *Engine) syncOpenVPN() {
	var specs []ovpn.Spec
	for _, r := range e.inbounds {
		if r.in.Protocol == xrayconf.OpenVPN {
			specs = append(specs, openVPNSpec(r))
		}
	}
	if e.vpn == nil {
		return
	}
	e.vpn.Sync(specs)
}

func openVPNSpec(r *running) ovpn.Spec {
	var raw struct {
		Settings struct {
			Proto  string   `json:"proto"`
			Subnet string   `json:"subnet"`
			DNS    []string `json:"dns"`
			PKI    ovpn.PKI `json:"pki"`
		} `json:"settings"`
	}
	json.Unmarshal(r.in.Raw, &raw) //nolint:errcheck
	spec := ovpn.Spec{Tag: r.in.Tag, Port: r.in.Port, Proto: raw.Settings.Proto, DNS: raw.Settings.DNS, PKI: raw.Settings.PKI, Users: map[string]ovpn.User{}}
	if p, err := netip.ParsePrefix(raw.Settings.Subnet); err == nil {
		spec.Subnet = p
	}
	for email, cj := range r.clients {
		var c struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if json.Unmarshal([]byte(cj), &c) == nil && c.Username != "" {
			spec.Users[c.Username] = ovpn.User{Email: email, Password: c.Password}
		}
	}
	return spec
}

func sameClients(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func diffCount(have, want map[string]string) (added, removed int) {
	for k, v := range want {
		if have[k] != v {
			added++
		}
	}
	for k, v := range have {
		if want[k] != v {
			removed++
		}
	}
	return added, removed
}

func (e *Engine) setDispatcher() {
	if d, ok := e.inst.GetFeature(routing.DispatcherType()).(*guard.Dispatcher); ok {
		e.disp.Store(d)
	} else {
		e.disp.Store(nil)
	}
}

func (e *Engine) dispatcher() wgserver.Dispatcher {
	if d := e.disp.Load(); d != nil {
		return d
	}
	return nil
}

// startWireGuard runs a server for each WireGuard inbound, keeping the ones
// whose settings did not change, and stops the others.
func (e *Engine) startWireGuard(list []*running) error {
	want := map[string]bool{}
	var firstErr error
	for _, r := range list {
		want[r.in.Tag] = true
		cfg, err := wgConfig(&r.in)
		if err != nil {
			firstErr = cmpErr(firstErr, err)
			continue
		}
		if old := e.wg[r.in.Tag]; old != nil && old.Config() == cfg {
			if err := e.setPeers(r, r.clients); err != nil {
				firstErr = cmpErr(firstErr, err)
			}
			continue
		} else if old != nil {
			old.Close()
			delete(e.wg, r.in.Tag)
		}
		srv, err := wgserver.Start(cfg, e.dispatcher, nil)
		if err != nil {
			firstErr = cmpErr(firstErr, fmt.Errorf("WireGuard %s: %w", r.in.Tag, err))
			continue
		}
		e.wg[r.in.Tag] = srv
		if err := e.setPeers(r, r.clients); err != nil {
			firstErr = cmpErr(firstErr, err)
		}
	}
	for tag, w := range e.wg {
		if !want[tag] {
			w.Close()
			delete(e.wg, tag)
		}
	}
	return firstErr
}

func cmpErr(first, err error) error {
	if first != nil {
		return first
	}
	return err
}

func wgConfig(in *xrayconf.Inbound) (wgserver.Config, error) {
	var raw struct {
		Port     int `json:"port"`
		Settings struct {
			SecretKey string `json:"secretKey"`
			MTU       int    `json:"mtu"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(in.Raw, &raw); err != nil {
		return wgserver.Config{}, err
	}
	subnet, err := netip.ParsePrefix(in.WGSubnet)
	if err != nil {
		return wgserver.Config{}, err
	}
	cfg := wgserver.Config{Tag: in.Tag, Port: in.Port, PrivateKey: raw.Settings.SecretKey, Subnet: subnet, MTU: raw.Settings.MTU}
	if o := in.WGObfs(); o != nil {
		cfg.Obfs = wgserver.Obfs{Jc: o.Jc, Jmin: o.Jmin, Jmax: o.Jmax, S1: o.S1, S2: o.S2, H1: o.H1, H2: o.H2, H3: o.H3, H4: o.H4, I: o.I}
	}
	return cfg, nil
}

// setPeers gives a WireGuard server its users, without disturbing those who
// stay, and ends the connections of those who leave.
func (e *Engine) setPeers(r *running, want map[string]string) error {
	srv := e.wg[r.in.Tag]
	peers := make([]wgserver.Peer, 0, len(want))
	for email, cj := range want {
		id, ok := xrayconf.ParseEmail(email)
		if !ok {
			continue
		}
		var c struct {
			PublicKey string `json:"publicKey"`
		}
		json.Unmarshal([]byte(cj), &c) //nolint:errcheck
		peers = append(peers, wgserver.Peer{PublicKey: c.PublicKey, Address: r.in.WGPeerAddr(id), Email: email})
	}
	if srv != nil {
		if err := srv.SetPeers(peers); err != nil {
			return err
		}
	}
	for email := range r.clients {
		if _, ok := want[email]; !ok && e.guard != nil {
			e.guard.Kill(email, r.in.Tag)
		}
	}
	r.clients = map[string]string{}
	for k, v := range want {
		r.clients[k] = v
	}
	return nil
}
