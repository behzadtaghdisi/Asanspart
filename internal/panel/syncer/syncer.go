// Package syncer keeps nodes in line with the panel. Every few seconds it
// applies time-based changes to users, then for each node: reads its status,
// pushes the desired state when the node's differs, and collects its traffic.
package syncer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/internal/node/client"
	"github.com/behzadtaghdisi/asanspart/internal/node/nodeapi"
	"github.com/behzadtaghdisi/asanspart/internal/probe"
	"github.com/behzadtaghdisi/asanspart/internal/snitest"
	"github.com/behzadtaghdisi/asanspart/internal/warp"
)

// Syncer runs the sync loop.
type Syncer struct {
	svc      *core.Service
	log      *slog.Logger
	Interval time.Duration

	mu      sync.Mutex
	clients map[int64]cached
	// locks keeps one sync per node at a time: two overlapping traffic
	// calls to a node would each get batches the other is saving.
	locks map[int64]*sync.Mutex
	// limits is what each node was last sent, for sending only changes.
	limits map[int64]*sentLimits
	// online is each node's last report of who is connected from where.
	online map[int64]nodeOnline
}

type sentLimits struct {
	version uint64
	users   map[int64]nodeapi.UserLimit
}

type nodeOnline struct {
	at    time.Time
	users map[int64][]string
}

// onlineFresh is how long a node's report of connected addresses counts for
// other nodes' address limits.
const onlineFresh = 45 * time.Second

type cached struct {
	address string
	key     nodeapi.Key
	c       *client.Client
}

// New returns a syncer with a 10-second interval.
func New(svc *core.Service, log *slog.Logger) *Syncer {
	if log == nil {
		log = slog.Default()
	}
	return &Syncer{svc: svc, log: log, Interval: 10 * time.Second, clients: map[int64]cached{}, locks: map[int64]*sync.Mutex{},
		limits: map[int64]*sentLimits{}, online: map[int64]nodeOnline{}}
}

// Run syncs until ctx ends.
func (s *Syncer) Run(ctx context.Context) {
	t := time.NewTicker(s.Interval)
	defer t.Stop()
	for {
		s.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick does one round.
func (s *Syncer) Tick(ctx context.Context) {
	if err := s.svc.Maintenance(ctx); err != nil {
		s.log.Error("maintenance", "error", err)
	}
	targets, err := s.svc.NodeTargets(ctx)
	if err != nil {
		s.log.Error("list nodes", "error", err)
		return
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for _, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(t core.NodeTarget) {
			defer wg.Done()
			defer func() { <-sem }()
			s.SyncNode(ctx, t)
		}(t)
	}
	wg.Wait()
}

func (s *Syncer) client(t core.NodeTarget) *client.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.clients[t.ID]; ok && c.address == t.Address && c.key == t.Key {
		return c.c
	}
	if old, ok := s.clients[t.ID]; ok {
		old.c.Close()
	}
	c := client.New(t.Address, t.Key)
	s.clients[t.ID] = cached{address: t.Address, key: t.Key, c: c}
	return c
}

func (s *Syncer) lock(id int64) func() {
	s.mu.Lock()
	l := s.locks[id]
	if l == nil {
		l = &sync.Mutex{}
		s.locks[id] = l
	}
	s.mu.Unlock()
	l.Lock()
	return l.Unlock
}

// SyncNode syncs one node: it reads the node's status, saves its traffic
// (sending the limits it enforces on its own), then pushes the desired
// state. Traffic goes first so users who just ran out are already left out
// of that state.
func (s *Syncer) SyncNode(ctx context.Context, t core.NodeTarget) {
	defer s.lock(t.ID)()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	// The target was read before the lock; another sync may have saved
	// traffic meanwhile.
	if fresh, err := s.target(ctx, t.ID); err == nil {
		t = fresh
	}
	c := s.client(t)

	st, err := c.Status(ctx)
	if err != nil {
		s.forgetLimits(t.ID)
		s.record(ctx, t, nil, err)
		return
	}
	if !t.Enabled {
		// Switched off in the panel: Xray must not run, so users of this
		// node cannot connect. The traffic they made before still counts.
		if !st.Stopped {
			if err := c.Stop(ctx); err != nil {
				s.log.Warn("stop node", "node", t.Name, "error", err)
			} else {
				st.Stopped, st.Running, st.StateHash = true, false, "stopped"
				s.log.Info("stopped Xray on a switched-off node", "node", t.Name)
			}
		}
		s.collectTraffic(ctx, c, t, false)
		s.record(ctx, t, st, nil)
		return
	}
	// Files such as geoip.dat go first, so the Xray that the next step may
	// start finds them.
	if want, err := s.svc.AssetHashes(ctx); err != nil {
		s.log.Error("list assets", "error", err)
	} else {
		for name, sum := range want {
			if st.Assets[name] == sum {
				continue
			}
			content, sum, err := s.svc.AssetContent(ctx, name)
			if err == nil {
				err = c.PutAsset(ctx, name, content, sum)
			}
			if err != nil {
				s.log.Warn("send file to node", "node", t.Name, "file", name, "error", err)
				continue
			}
			s.log.Info("sent file to node", "node", t.Name, "file", name)
			st.StateHash = "" // the node restarts Xray with the new file
		}
	}

	s.collectTraffic(ctx, c, t, true)

	state, hash, err := s.svc.DesiredState(ctx, t.ID)
	switch {
	case errors.Is(err, core.ErrNoProfile):
		st.LastError = "the node has no profile"
	case err != nil:
		s.log.Error("desired state", "node", t.Name, "error", err)
	case st.StateHash != hash:
		if res, err := c.Apply(ctx, nodeapi.ApplyRequest{State: state, Hash: hash}); err != nil {
			st.LastError = err.Error()
			s.log.Warn("apply", "node", t.Name, "error", err)
		} else {
			st.StateHash, st.LastError, st.Stopped, st.Running = hash, "", false, true
			if res.Restarted {
				s.log.Info("node restarted Xray", "node", t.Name)
			}
		}
	}
	s.record(ctx, t, st, nil)
}

func (s *Syncer) target(ctx context.Context, id int64) (core.NodeTarget, error) {
	targets, err := s.svc.NodeTargets(ctx)
	if err != nil {
		return core.NodeTarget{}, err
	}
	for _, t := range targets {
		if t.ID == id {
			return t, nil
		}
	}
	return core.NodeTarget{}, core.ErrNodeNotFound
}

// collectTraffic acknowledges what the panel saved, sends limits when
// withLimits, and saves the traffic that came back.
func (s *Syncer) collectTraffic(ctx context.Context, c *client.Client, t core.NodeTarget, withLimits bool) {
	req := nodeapi.TrafficRequest{Ack: t.Batch, AckEpoch: t.Epoch}
	var sent *nodeapi.LimitsUpdate
	var want map[int64]nodeapi.UserLimit
	// A node that never answered with an epoch may be from before limits;
	// it gets them once it has, so it is not sent everything every round.
	if withLimits && t.Epoch != "" {
		var err error
		if want, err = s.svc.NodeLimits(ctx, t.ID); err != nil {
			s.log.Error("node limits", "node", t.Name, "error", err)
		} else {
			s.addRemoteIPs(t.ID, want)
			sent = s.limitsUpdate(ctx, t.ID, want)
			req.Limits = sent
		}
	}
	tr, err := c.Traffic(ctx, req)
	if err != nil {
		s.log.Warn("traffic", "node", t.Name, "error", err)
		s.forgetLimits(t.ID)
		return
	}
	s.mu.Lock()
	if sent != nil {
		if tr.LimitsVersion == sent.Version {
			s.limits[t.ID] = &sentLimits{version: sent.Version, users: want}
		} else {
			delete(s.limits, t.ID) // the node holds other limits: send all next time
		}
	}
	s.online[t.ID] = nodeOnline{at: time.Now(), users: tr.Online}
	s.mu.Unlock()
	report := core.TrafficReport{Epoch: tr.Epoch, Batches: tr.Batches, Batch: tr.Batch, Users: tr.Users, Online: tr.Online}
	if tr.Guard != nil {
		report.IPRejected = tr.Guard.IPRejected
		if len(tr.Guard.Cut) > 0 {
			s.log.Info("node cut off users out of traffic or time", "node", t.Name, "users", tr.Guard.Cut)
		}
	}
	if err := s.svc.ApplyTraffic(ctx, t.ID, report); err != nil {
		s.log.Error("save traffic", "node", t.Name, "error", err)
	}
}

func (s *Syncer) forgetLimits(id int64) {
	s.mu.Lock()
	delete(s.limits, id)
	s.mu.Unlock()
}

// addRemoteIPs adds, for users with an address limit, the addresses they
// are connected from on other nodes.
func (s *Syncer) addRemoteIPs(nodeID int64, want map[int64]nodeapi.UserLimit) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for id, l := range want {
		if l.IPs <= 0 {
			continue
		}
		seen := map[string]bool{}
		for other, on := range s.online {
			if other == nodeID || now.Sub(on.at) > onlineFresh {
				continue
			}
			for _, ip := range on.users[id] {
				seen[ip] = true
			}
		}
		if len(seen) == 0 {
			continue
		}
		l.RemoteIPs = make([]string, 0, len(seen))
		for ip := range seen {
			l.RemoteIPs = append(l.RemoteIPs, ip)
		}
		sort.Strings(l.RemoteIPs)
		want[id] = l
	}
}

// limitsUpdate returns what to send a node: all limits when the node's are
// unknown, otherwise only the changes.
func (s *Syncer) limitsUpdate(ctx context.Context, nodeID int64, want map[int64]nodeapi.UserLimit) *nodeapi.LimitsUpdate {
	set, err := s.svc.LimitSettings(ctx)
	if err != nil {
		set = core.DefaultLimitSettings()
	}
	s.mu.Lock()
	prev := s.limits[nodeID]
	s.mu.Unlock()
	version := uint64(time.Now().UnixNano())
	if prev == nil {
		return &nodeapi.LimitsUpdate{Version: version, Full: true, Exact: set.Exact, Users: want}
	}
	u := &nodeapi.LimitsUpdate{Version: version, Base: prev.version, Exact: set.Exact, Users: map[int64]nodeapi.UserLimit{}}
	for id, l := range want {
		if old, ok := prev.users[id]; !ok || !sameLimit(old, l) {
			u.Users[id] = l
		}
	}
	for id := range prev.users {
		if _, ok := want[id]; !ok {
			u.Remove = append(u.Remove, id)
		}
	}
	return u
}

func sameLimit(a, b nodeapi.UserLimit) bool {
	if a.SpeedUp != b.SpeedUp || a.SpeedDown != b.SpeedDown || a.IPs != b.IPs || a.Expire != b.Expire ||
		(a.Quota == nil) != (b.Quota == nil) || (a.Quota != nil && *a.Quota != *b.Quota) || len(a.RemoteIPs) != len(b.RemoteIPs) {
		return false
	}
	for i := range a.RemoteIPs {
		if a.RemoteIPs[i] != b.RemoteIPs[i] {
			return false
		}
	}
	return true
}

// UserConnections returns the addresses a user is connected from, per node,
// as the nodes last reported.
func (s *Syncer) UserConnections(userID int64) []core.UserConnection {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []core.UserConnection{}
	now := time.Now()
	for id, on := range s.online {
		if now.Sub(on.at) > onlineFresh {
			continue
		}
		if ips := on.users[userID]; len(ips) > 0 {
			out = append(out, core.UserConnection{NodeID: id, IPs: ips})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// NodeAction runs an action on one node right away: "sync", "restart-xray",
// "restart-service" or "stop".
func (s *Syncer) NodeAction(ctx context.Context, nodeID int64, action string) error {
	targets, err := s.svc.NodeTargets(ctx)
	if err != nil {
		return err
	}
	for _, t := range targets {
		if t.ID != nodeID {
			continue
		}
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		c := s.client(t)
		switch action {
		case "sync":
			s.SyncNode(ctx, t)
			return nil
		case "restart-xray":
			return c.Restart(ctx, "xray")
		case "restart-service":
			return c.Restart(ctx, "service")
		case "update":
			// The node gets this panel's own program (same version, no
			// download on the node: many nodes cannot reach GitHub), and
			// its updater installs it. A node of another processor type
			// downloads the newest release itself.
			st, err := c.Status(ctx)
			if err != nil {
				return err
			}
			if st.System == nil || st.System.Arch != runtime.GOARCH {
				return c.Restart(ctx, "update")
			}
			prog, err := os.ReadFile(selfPath())
			if err != nil {
				return c.Restart(ctx, "update")
			}
			sum := sha256.Sum256(prog)
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
				defer cancel()
				if err := s.client(t).PutProgram(ctx, prog, hex.EncodeToString(sum[:])); err != nil {
					s.log.Error("update node", "node", t.Name, "error", err)
					return
				}
				s.log.Info("update sent to node", "node", t.Name)
			}()
			return nil
		case "singbox-install", "singbox-update":
			if err := c.SingBox(ctx, "install", ""); err != nil {
				return err
			}
			go s.afterCore(t, func(st *nodeapi.Status) bool { return !st.Cores.SingBox.Installing })
			return nil
		case "singbox-uninstall":
			if err := c.SingBox(ctx, "uninstall", ""); err != nil {
				return err
			}
			go s.afterCore(t, func(st *nodeapi.Status) bool { return !st.Cores.SingBox.Removing })
			return nil
		case "stop":
			return c.Stop(ctx)
		case "openvpn-install", "openvpn-uninstall":
			name, act, _ := strings.Cut(action, "-")
			if err := c.Core(ctx, name, act); err != nil {
				return err
			}
			// Show the new state soon, and run the OpenVPN inbounds once
			// it is installed.
			go func() {
				for i := 0; i < 60; i++ {
					time.Sleep(5 * time.Second)
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					st, err := s.client(t).Status(ctx)
					cancel()
					if err != nil || st.Cores == nil {
						continue
					}
					if !st.Cores.OpenVPN.Installing && !st.Cores.OpenVPN.Removing {
						ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
						s.SyncNode(ctx, t)
						cancel()
						return
					}
				}
			}()
			return nil
		}
		return fmt.Errorf("unknown action %q", action)
	}
	return core.ErrNodeNotFound
}

func (s *Syncer) record(ctx context.Context, t core.NodeTarget, st *nodeapi.Status, callErr error) {
	if err := s.svc.RecordNodeStatus(ctx, t.ID, st, callErr); err != nil {
		s.log.Error("record node status", "node", t.Name, "error", err)
	}
}

// Probe tests an outbound or a Psiphon tunnel from a node.
func (s *Syncer) Probe(ctx context.Context, nodeID int64, req nodeapi.ProbeRequest) (*probe.Result, error) {
	t, err := s.target(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	return s.client(t).Probe(ctx, req)
}

// SNI tests server names from a node.
func (s *Syncer) SNI(ctx context.Context, nodeID int64, req snitest.Request) (*snitest.Report, error) {
	t, err := s.target(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	return s.client(t).SNI(ctx, req)
}

// Warp registers a WARP device from a node's network.
func (s *Syncer) Warp(ctx context.Context, nodeID int64, license string) (*warp.Account, error) {
	t, err := s.target(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	return s.client(t).Warp(ctx, license)
}

// ACMEChallenge makes a node answer an ACME HTTP-01 challenge.
func (s *Syncer) ACMEChallenge(ctx context.Context, nodeID int64, token, keyAuth string) error {
	t, err := s.target(ctx, nodeID)
	if err != nil {
		return err
	}
	return s.client(t).ACMEChallenge(ctx, token, keyAuth)
}

// selfPath is this program's file.
func selfPath() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "/usr/local/bin/asanspart"
}

// afterCore syncs a node again once a core finished installing or being
// removed (done says so), so its inbounds start or stop.
func (s *Syncer) afterCore(t core.NodeTarget, done func(*nodeapi.Status) bool) {
	for i := 0; i < 120; i++ {
		time.Sleep(5 * time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		st, err := s.client(t).Status(ctx)
		cancel()
		if err != nil || st.Cores == nil || !done(st) {
			continue
		}
		ctx, cancel = context.WithTimeout(context.Background(), time.Minute)
		s.SyncNode(ctx, t)
		cancel()
		return
	}
}

// UploadSingBox installs sing-box on a node from a file the panel was given
// (a release archive or the program).
func (s *Syncer) UploadSingBox(ctx context.Context, nodeID int64, archive []byte) error {
	targets, err := s.svc.NodeTargets(ctx)
	if err != nil {
		return err
	}
	for _, t := range targets {
		if t.ID != nodeID {
			continue
		}
		ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
		defer cancel()
		if err := s.client(t).UploadSingBox(ctx, archive); err != nil {
			return err
		}
		go s.afterCore(t, func(st *nodeapi.Status) bool { return !st.Cores.SingBox.Installing })
		return nil
	}
	return core.ErrNodeNotFound
}
