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
	"sort"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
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

	"github.com/behzadtaghdisi/asanspart/internal/node/guard"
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
}

type running struct {
	in      xrayconf.Inbound
	clients map[string]string // email -> client JSON
}

// New returns an engine that runs nothing yet.
func New() *Engine {
	return &Engine{inbounds: map[string]*running{}, pending: map[int64]Traffic{}}
}

// SetGuard puts g in front of Xray from the next start on: it enforces
// per-user limits and cuts off removed users' open connections.
func (e *Engine) SetGuard(g *guard.Guard) {
	e.mu.Lock()
	e.guard = g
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
	desired := map[string]map[string]string{}
	for i := range inbounds {
		in := &inbounds[i]
		if !in.Managed() {
			continue
		}
		m := map[string]string{}
		for _, c := range st.Clients[in.Tag] {
			m[xrayconf.Email(c.ID)] = string(xrayconf.ClientJSON(in, c))
		}
		desired[in.Tag] = m
	}
	sum := sha256.Sum256(base)
	hash := hex.EncodeToString(sum[:])

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.inst == nil || hash != e.baseHash {
		if err := e.restart(base, inbounds, desired); err != nil {
			return Result{}, err
		}
		e.baseHash = hash
		return Result{Restarted: true}, nil
	}
	return e.syncUsers(ctx, desired)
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
	for i := range inbounds {
		in := inbounds[i]
		if !in.Managed() {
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
	root["inbounds"], _ = json.Marshal(raws)
	full, err := json.Marshal(root)
	if err != nil {
		return err
	}
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(full))
	if err != nil {
		return fmt.Errorf("invalid Xray config: %w", err)
	}
	guard.Install(cfg, e.guard)

	// Ports must be free before the new instance starts, so the old one
	// stops first; its traffic is read before it goes.
	old, oldFull := e.inst, e.full
	if old != nil {
		e.collectLocked()
		old.Close() //nolint:errcheck
		e.inst = nil
	}
	inst, err := core.New(cfg)
	if err == nil {
		err = inst.Start()
	}
	if err != nil {
		if inst != nil {
			inst.Close() //nolint:errcheck
		}
		if oldFull != nil {
			e.startFrom(oldFull) // keep serving the previous config
		}
		return fmt.Errorf("start Xray: %w", err)
	}
	e.inst, e.full, e.inbounds = inst, full, run
	return nil
}

func (e *Engine) startFrom(full []byte) {
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(full))
	if err != nil {
		return
	}
	guard.Install(cfg, e.guard)
	inst, err := core.New(cfg)
	if err != nil {
		return
	}
	if inst.Start() == nil {
		e.inst = inst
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
	for tag, r := range e.inbounds {
		want := desired[tag]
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
	return out
}

// Online returns the addresses each connected user is using.
func (e *Engine) Online() map[int64][]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[int64][]string{}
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
						out[id] = ips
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
	e.baseHash = ""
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
	return err
}
