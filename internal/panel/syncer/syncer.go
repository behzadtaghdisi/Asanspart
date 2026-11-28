// Package syncer keeps nodes in line with the panel. Every few seconds it
// applies time-based changes to users, then for each node: reads its status,
// pushes the desired state when the node's differs, and collects its traffic.
package syncer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/internal/node/client"
	"github.com/behzadtaghdisi/asanspart/internal/node/nodeapi"
)

// Syncer runs the sync loop.
type Syncer struct {
	svc      *core.Service
	log      *slog.Logger
	Interval time.Duration

	mu      sync.Mutex
	clients map[int64]cached
}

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
	return &Syncer{svc: svc, log: log, Interval: 10 * time.Second, clients: map[int64]cached{}}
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

// SyncNode syncs one node.
func (s *Syncer) SyncNode(ctx context.Context, t core.NodeTarget) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	c := s.client(t)

	st, err := c.Status(ctx)
	if err != nil {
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
		s.collectTraffic(ctx, c, t)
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

	s.collectTraffic(ctx, c, t)
	s.record(ctx, t, st, nil)
}

func (s *Syncer) collectTraffic(ctx context.Context, c *client.Client, t core.NodeTarget) {
	tr, err := c.Traffic(ctx, t.Batch)
	if err != nil {
		s.log.Warn("traffic", "node", t.Name, "error", err)
	} else if err := s.svc.ApplyTraffic(ctx, t.ID, core.TrafficReport{Batch: tr.Batch, Users: tr.Users, Online: tr.Online}); err != nil {
		s.log.Error("save traffic", "node", t.Name, "error", err)
	}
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
		case "stop":
			return c.Stop(ctx)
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
