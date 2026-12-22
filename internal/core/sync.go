package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/behzadtaghdisi/asanspart/internal/node/engine"
	"github.com/behzadtaghdisi/asanspart/internal/node/nodeapi"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
)

// ErrNoProfile is returned for a node that has no profile to run.
var ErrNoProfile = errors.New("the node has no profile")

// NodeTarget is what the syncer needs to reach a node.
type NodeTarget struct {
	ID         int64
	Name       string
	Address    string
	Key        nodeapi.Key
	Multiplier float64
	Batch      uint64
	// Epoch names the node's traffic log Batch belongs to.
	Epoch string
	// Enabled is false for a node switched off in the panel: the syncer
	// stops its Xray.
	Enabled bool
}

// ErrNodeNotFound is returned for an action on a node that does not exist.
var ErrNodeNotFound = errNotFound("node")

// NodeTargets returns every node, switched off ones too, so the syncer can
// keep them stopped.
func (s *Service) NodeTargets(ctx context.Context) ([]NodeTarget, error) {
	rows, err := s.DB.Query(ctx, `SELECT id, name, address, api_port, cert_sha256, secret, traffic_multiplier, traffic_batch, enabled, traffic_epoch
		FROM nodes ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodeTarget
	for rows.Next() {
		var t NodeTarget
		var sealed string
		var batch int64
		if err := rows.Scan(&t.ID, &t.Name, &t.Address, &t.Key.Port, &t.Key.CertSHA256, &sealed, &t.Multiplier, &batch, &t.Enabled, &t.Epoch); err != nil {
			return nil, err
		}
		secret, err := s.Box.Open(sealed)
		if err != nil {
			return nil, err
		}
		t.Key.Secret, t.Batch = secret, uint64(batch)
		out = append(out, t)
	}
	return out, rows.Err()
}

// suspendedOwners returns the accounts whose users must not connect: those
// switched off, and those expired or out of traffic whose limits say to stop
// their users, together with everything below them.
func (s *Service) suspendedOwners(ctx context.Context, q querier) (map[int64]bool, error) {
	rows, err := q.Query(ctx, adminSelect)
	if err != nil {
		return nil, err
	}
	all := map[int64]*Admin{}
	for rows.Next() {
		a, err := scanAdmin(rows, s.now())
		if err != nil {
			rows.Close()
			return nil, err
		}
		all[a.ID] = a
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := map[int64]bool{}
	for id, a := range all {
		var chain []*Admin
		for _, x := range pathIDs(a.path) {
			if c, ok := all[x]; ok {
				chain = append(chain, c)
			}
		}
		for i, lvl := range chain {
			if lvl.IsOwner {
				continue
			}
			if policy.SuspendsUsers(lvl.State, effective(chain[:i+1]).Exhaustion()) {
				out[id] = true
				break
			}
		}
	}
	return out, nil
}

// DesiredState returns what a node should run and a hash of it: its
// profile's config limited to the node's inbounds, and on each inbound the
// users allowed there. Users that are on hold are included so their first
// connection can start their days.
func (s *Service) DesiredState(ctx context.Context, nodeID int64) (engine.State, string, error) {
	var config []byte
	err := s.DB.QueryRow(ctx, `SELECT p.config FROM nodes n JOIN config_profiles p ON p.id = n.profile_id WHERE n.id = $1`, nodeID).Scan(&config)
	if errors.Is(err, pgx.ErrNoRows) {
		return engine.State{}, "", ErrNoProfile
	}
	if err != nil {
		return engine.State{}, "", err
	}
	// Nodes older than sing-box support would hand a sing-box inbound to
	// Xray, which refuses the whole config; they do not get one. A node that
	// supports it reports a "singbox" core.
	var cores []byte
	if err := s.DB.QueryRow(ctx, `SELECT coalesce(cores::text, '') FROM nodes WHERE id = $1`, nodeID).Scan(&cores); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return engine.State{}, "", err
	}
	singBoxOK := strings.Contains(string(cores), `"singbox"`)
	rows, err := s.DB.Query(ctx, `SELECT i.id, i.tag, i.protocol FROM node_inbounds ni JOIN inbounds i ON i.id = ni.inbound_id WHERE ni.node_id = $1`, nodeID)
	if err != nil {
		return engine.State{}, "", err
	}
	tagOf := map[int64]string{}
	active := map[string]bool{}
	var ids []int64
	for rows.Next() {
		var id int64
		var tag, protocol string
		if err := rows.Scan(&id, &tag, &protocol); err != nil {
			rows.Close()
			return engine.State{}, "", err
		}
		if protocol == xrayconf.SingBox && !singBoxOK {
			continue
		}
		tagOf[id], active[tag] = tag, true
		ids = append(ids, id)
	}
	rows.Close()

	filtered, err := keepInbounds(config, active)
	if err != nil {
		return engine.State{}, "", err
	}
	// Rules limited to cores (OpenVPN, AmneziaWG, sing-box…) get the tags
	// of this node's inbounds of those cores.
	if filtered, err = xrayconf.ExpandCoreRules(filtered); err != nil {
		return engine.State{}, "", err
	}
	if filtered, err = s.injectCertificates(ctx, filtered); err != nil {
		return engine.State{}, "", err
	}
	if filtered, err = s.injectOpenVPN(ctx, filtered); err != nil {
		return engine.State{}, "", err
	}
	st := engine.State{Config: filtered, Clients: map[string][]xrayconf.Client{}}
	for _, tag := range tagOf {
		st.Clients[tag] = []xrayconf.Client{}
	}

	suspended, err := s.suspendedOwners(ctx, s.DB)
	if err != nil {
		return engine.State{}, "", err
	}
	if len(ids) > 0 {
		rows, err = s.DB.Query(ctx, `SELECT DISTINCT i.id, u.id, u.owner_id, u.vless_uuid::text, u.trojan_password, u.ss_password, u.username
			FROM users u
			JOIN user_groups ug ON ug.user_id = u.id
			JOIN groups g ON g.id = ug.group_id AND g.enabled
			JOIN inbounds i ON i.id = ANY($1)
			WHERE u.status IN ('active', 'on_hold')
			  AND (g.all_inbounds OR EXISTS (SELECT 1 FROM group_inbounds gi WHERE gi.group_id = g.id AND gi.inbound_id = i.id))
			ORDER BY i.id, u.id`, ids)
		if err != nil {
			return engine.State{}, "", err
		}
		for rows.Next() {
			var inboundID, owner int64
			var c xrayconf.Client
			if err := rows.Scan(&inboundID, &c.ID, &owner, &c.UUID, &c.Password, &c.SSKey, &c.Username); err != nil {
				rows.Close()
				return engine.State{}, "", err
			}
			if !suspended[owner] {
				st.Clients[tagOf[inboundID]] = append(st.Clients[tagOf[inboundID]], c)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return engine.State{}, "", err
		}
	}
	b, err := json.Marshal(st)
	if err != nil {
		return engine.State{}, "", err
	}
	sum := sha256.Sum256(b)
	return st, hex.EncodeToString(sum[:]), nil
}

// keepInbounds drops the user inbounds a node does not run. Other inbounds,
// such as a local SOCKS one, stay.
func keepInbounds(config []byte, active map[string]bool) (json.RawMessage, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(config, &root); err != nil {
		return nil, err
	}
	var inbounds []map[string]json.RawMessage
	if err := json.Unmarshal(root["inbounds"], &inbounds); err != nil {
		return nil, err
	}
	kept := []map[string]json.RawMessage{}
	for _, in := range inbounds {
		var tag, proto string
		json.Unmarshal(in["tag"], &tag)        //nolint:errcheck
		json.Unmarshal(in["protocol"], &proto) //nolint:errcheck
		if !xrayconf.Managed(proto) || active[tag] {
			kept = append(kept, in)
		}
	}
	root["inbounds"], _ = json.Marshal(kept)
	return json.Marshal(root)
}

// RecordNodeStatus saves what the syncer learned about a node.
func (s *Service) RecordNodeStatus(ctx context.Context, nodeID int64, st *nodeapi.Status, callErr error) error {
	if callErr != nil {
		_, err := s.DB.Exec(ctx, "UPDATE nodes SET connected = false, last_error = $2 WHERE id = $1", nodeID, truncate(callErr.Error(), 500))
		return err
	}
	_, err := s.DB.Exec(ctx, `UPDATE nodes SET connected = true, last_seen_at = $2, last_error = $3, xray_version = $4,
		node_version = $5, state_hash = $6, system = $7, stopped = $8, psiphon = $9, cores = $10 WHERE id = $1`, nodeID, s.now(), st.LastError, st.XrayVersion, st.Version,
		st.StateHash, st.System, st.Stopped, st.Psiphon, st.Cores)
	return err
}

// TrafficReport is the traffic a node has not had saved yet.
type TrafficReport struct {
	// Epoch names the node's traffic log and Batches are its unsaved
	// batches. Nodes before batches send no epoch, only Batch (the newest
	// number) and Users (the traffic since the last saved report).
	Epoch   string
	Batches []nodeapi.TrafficBatch
	Batch   uint64
	Users   map[int64]engine.Traffic
	Online  map[int64][]string
	// IPRejected counts connections the node refused per user for their
	// address limit.
	IPRejected map[int64]int
}

// ApplyTraffic saves a node's traffic once: each batch number is counted
// once, so a batch sent again, or by two overlapping syncs, is not charged
// twice. It charges each user with the node's multiplier, starts the days of
// users on hold at their first connection, updates statuses, charges
// usage-mode pools and records hourly usage.
func (s *Service) ApplyTraffic(ctx context.Context, nodeID int64, r TrafficReport) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var stored int64
		var storedEpoch string
		var mult float64
		if err := tx.QueryRow(ctx, "SELECT traffic_batch, traffic_epoch, traffic_multiplier FROM nodes WHERE id = $1 FOR UPDATE",
			nodeID).Scan(&stored, &storedEpoch, &mult); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errNotFound("node")
			}
			return err
		}
		newest, epoch := uint64(stored), storedEpoch
		traffic := map[int64]engine.Traffic{}
		if r.Epoch == "" {
			if uint64(stored) != r.Batch {
				traffic, newest = r.Users, r.Batch
			}
		} else {
			// A log the panel has not seen (a reinstalled node) starts from
			// nothing. A panel that knew the node before epochs counted in
			// the same log, so its number holds.
			base := uint64(stored)
			if storedEpoch != "" && storedEpoch != r.Epoch {
				base, newest = 0, 0
			}
			for _, b := range r.Batches {
				if b.N <= base {
					continue
				}
				for id, t := range b.Users {
					x := traffic[id]
					x.Up += t.Up
					x.Down += t.Down
					traffic[id] = x
				}
				newest = max(newest, b.N)
			}
			epoch = r.Epoch
		}
		r.Users = traffic
		for id, n := range r.IPRejected {
			if _, err := tx.Exec(ctx, "UPDATE users SET ip_limit_hits = ip_limit_hits + $2, ip_limit_hit_at = $3 WHERE id = $1",
				id, n, s.now()); err != nil {
				return err
			}
		}
		if len(traffic) == 0 && len(r.Online) == 0 && newest == uint64(stored) && epoch == storedEpoch {
			return nil
		}
		now := s.now()
		hour := now.Truncate(time.Hour)

		var realUp, realDown int64
		ids := make([]int64, 0, len(r.Users)+len(r.Online))
		seen := map[int64]bool{}
		for id, t := range r.Users {
			realUp += t.Up
			realDown += t.Down
			ids, seen[id] = append(ids, id), true
		}
		for id := range r.Online {
			if !seen[id] {
				ids = append(ids, id)
			}
		}

		ownerCharge := map[int64]int64{}
		if len(ids) > 0 {
			rows, err := tx.Query(ctx, `SELECT id, owner_id, enabled, hold_days, first_used_at, expire_at, traffic_limit_bytes,
				traffic_used_bytes FROM users WHERE id = ANY($1) ORDER BY id FOR UPDATE`, ids)
			if err != nil {
				return err
			}
			type row struct {
				id, owner     int64
				st            policy.UserState
				up, down, add int64
			}
			var users []row
			for rows.Next() {
				var x row
				if err := rows.Scan(&x.id, &x.owner, &x.st.Enabled, &x.st.HoldDays, &x.st.FirstUsedAt, &x.st.ExpireAt,
					&x.st.TrafficLimit, &x.st.TrafficUsed); err != nil {
					rows.Close()
					return err
				}
				t := r.Users[x.id]
				x.up = int64(math.Round(float64(t.Up) * mult))
				x.down = int64(math.Round(float64(t.Down) * mult))
				x.add = x.up + x.down
				users = append(users, x)
			}
			rows.Close()
			for _, x := range users {
				if x.st.HoldDays > 0 && x.st.FirstUsedAt == nil {
					x.st.FirstUsedAt = &now
					expire := now.Add(time.Duration(x.st.HoldDays) * 24 * time.Hour)
					x.st.ExpireAt = &expire
				}
				x.st.TrafficUsed += x.add
				if _, err := tx.Exec(ctx, `UPDATE users SET traffic_used_bytes = traffic_used_bytes + $2,
					lifetime_used_bytes = lifetime_used_bytes + $2, last_online_at = $3, first_used_at = $4, expire_at = $5,
					status = $6 WHERE id = $1`, x.id, x.add, now, x.st.FirstUsedAt, x.st.ExpireAt, x.st.Status(now)); err != nil {
					return err
				}
				if x.add > 0 {
					if _, err := tx.Exec(ctx, `INSERT INTO user_usage (user_id, node_id, hour, up_bytes, down_bytes) VALUES ($1, $2, $3, $4, $5)
						ON CONFLICT (user_id, node_id, hour) DO UPDATE SET up_bytes = user_usage.up_bytes + EXCLUDED.up_bytes,
						down_bytes = user_usage.down_bytes + EXCLUDED.down_bytes`, x.id, nodeID, hour, x.up, x.down); err != nil {
						return err
					}
					ownerCharge[x.owner] += x.add
				}
			}
		}

		for owner, charge := range ownerCharge {
			oc, err := s.loadContext(ctx, tx, owner, true)
			if err != nil {
				return err
			}
			if oc.acct.Pool == nil || oc.eff.Mode() != policy.PoolUsage {
				continue
			}
			if m := oc.eff.TrafficMultiplier; m != nil {
				charge = int64(math.Round(float64(charge) * *m))
			}
			// Usage is charged without a ledger row per batch; hourly usage
			// is in user_usage.
			if _, err := tx.Exec(ctx, "UPDATE admins SET pool_used_bytes = pool_used_bytes + $2 WHERE id = $1", owner, charge); err != nil {
				return err
			}
		}

		if realUp+realDown > 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO node_usage (node_id, hour, up_bytes, down_bytes) VALUES ($1, $2, $3, $4)
				ON CONFLICT (node_id, hour) DO UPDATE SET up_bytes = node_usage.up_bytes + EXCLUDED.up_bytes,
				down_bytes = node_usage.down_bytes + EXCLUDED.down_bytes`, nodeID, hour, realUp, realDown); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `UPDATE nodes SET traffic_batch = $2, traffic_up_bytes = traffic_up_bytes + $3,
			traffic_down_bytes = traffic_down_bytes + $4, online_users = $5, traffic_epoch = $6 WHERE id = $1`,
			nodeID, int64(newest), realUp, realDown, len(r.Online), epoch)
		return err
	})
}

// Maintenance applies what time changes: users past their end date expire,
// users due for a periodic reset get it, and users with a next plan move on
// to it when their plan runs out. In allocation mode resets and next plans
// are paid from the owner's pool; when the pool cannot pay, they wait.
func (s *Service) Maintenance(ctx context.Context) error {
	now := s.now()
	if _, err := s.DB.Exec(ctx, `UPDATE users SET status = 'expired', updated_at = $1
		WHERE enabled AND expire_at <= $1 AND status IN ('active', 'limited')`, now); err != nil {
		return err
	}
	if err := s.runResets(ctx, now); err != nil {
		return err
	}
	return s.runNextPlans(ctx, now)
}

func (s *Service) runResets(ctx context.Context, now time.Time) error {
	rows, err := s.DB.Query(ctx, `SELECT id, reset_strategy, reset_interval_days, coalesce(first_used_at, created_at),
		coalesce(last_reset_at, created_at) FROM users WHERE enabled AND reset_strategy <> 'never' AND status <> 'on_hold'`)
	if err != nil {
		return err
	}
	var due []int64
	for rows.Next() {
		var id int64
		var strategy string
		var interval int
		var anchor, last time.Time
		if err := rows.Scan(&id, &strategy, &interval, &anchor, &last); err != nil {
			rows.Close()
			return err
		}
		if s.Calendar.ResetDue(strategy, interval, anchor, last, now) {
			due = append(due, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range due {
		err := s.inTx(ctx, func(tx pgx.Tx) error {
			u, err := s.getUser(ctx, tx, id, true)
			if err != nil {
				return err
			}
			oc, err := s.loadContext(ctx, tx, u.OwnerID, true)
			if err != nil {
				return err
			}
			charge := int64(0)
			if oc.acct.Pool != nil {
				charge = policy.ResetCharge(oc.eff.Mode(), u.TrafficUsedBytes)
				if policy.CheckCharge(oc.acct.Pool, charge) != nil {
					return nil // the pool cannot pay; try again later
				}
				if err := chargePool(ctx, tx, oc.acct.ID, "user_auto_reset", charge, &u.ID, u.Username, 0); err != nil {
					return err
				}
			}
			u.TrafficUsedBytes = 0
			u.LastResetAt = &now
			return s.saveUser(ctx, tx, u, now)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) runNextPlans(ctx context.Context, now time.Time) error {
	rows, err := s.DB.Query(ctx, `SELECT id FROM users WHERE enabled AND (next_plan_id IS NOT NULL OR next_plan IS NOT NULL)
		AND status IN ('expired', 'limited')`)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		err := s.inTx(ctx, func(tx pgx.Tx) error {
			u, err := s.getUser(ctx, tx, id, true)
			if err != nil || (u.NextPlanID == nil && u.NextPlan == nil) {
				return err
			}
			var plan *Plan
			if u.NextPlanID != nil {
				if plan, err = s.getPlan(ctx, tx, *u.NextPlanID); err != nil {
					return err
				}
			} else {
				// A hand-made next plan changes traffic and days only.
				c := u.NextPlan
				plan = &Plan{TrafficLimitBytes: c.TrafficLimitBytes, DurationDays: c.DurationDays, StartOnFirstUse: c.StartOnFirstUse,
					DeviceLimit: u.DeviceLimit, IPLimit: u.IPLimit, SpeedDownMbps: u.SpeedDownMbps, SpeedUpMbps: u.SpeedUpMbps,
					ResetStrategy: u.ResetStrategy, ResetIntervalDays: u.ResetIntervalDays}
			}
			oc, err := s.loadContext(ctx, tx, u.OwnerID, true)
			if err != nil {
				return err
			}
			if oc.acct.Pool != nil {
				if oc.eff.Mode() == policy.PoolAllocation && plan.TrafficLimitBytes == 0 {
					return nil
				}
				charge := policy.CreateCharge(oc.eff.Mode(), plan.TrafficLimitBytes)
				if policy.CheckCharge(oc.acct.Pool, charge) != nil {
					return nil
				}
				if err := chargePool(ctx, tx, oc.acct.ID, "user_next_plan", charge, &u.ID, u.Username, 0); err != nil {
					return err
				}
			}
			u.TrafficLimitBytes, u.TrafficUsedBytes = plan.TrafficLimitBytes, 0
			u.DeviceLimit, u.IPLimit = plan.DeviceLimit, plan.IPLimit
			u.SpeedDownMbps, u.SpeedUpMbps = plan.SpeedDownMbps, plan.SpeedUpMbps
			u.ResetStrategy, u.ResetIntervalDays = plan.ResetStrategy, plan.ResetIntervalDays
			u.LastResetAt = &now
			u.NextPlanID, u.NextPlan = nil, nil
			u.ExpireAt, u.HoldDays = nil, 0
			switch {
			case plan.StartOnFirstUse:
				u.HoldDays = plan.DurationDays
				if _, err := tx.Exec(ctx, "UPDATE users SET first_used_at = NULL WHERE id = $1", u.ID); err != nil {
					return err
				}
				u.FirstUsedAt = nil
			case plan.DurationDays > 0:
				t := now.Add(time.Duration(plan.DurationDays) * 24 * time.Hour)
				u.ExpireAt = &t
			}
			if plan.ID != 0 {
				if _, err := tx.Exec(ctx, "UPDATE users SET plan_id = $2 WHERE id = $1", u.ID, plan.ID); err != nil {
					return err
				}
			}
			if err := s.saveUser(ctx, tx, u, now); err != nil {
				return err
			}
			return audit(ctx, tx, nil, "user.next-plan", "user", u.ID, u.Username, map[string]any{"planId": plan.ID,
				"trafficBytes": plan.TrafficLimitBytes, "days": plan.DurationDays})
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// ConnectedNodes returns the nodes that answered the last sync and run Xray,
// for tests and tools that need a node; the first is the oldest.
func (s *Service) ConnectedNodes(ctx context.Context) ([]NodeTarget, error) {
	targets, err := s.NodeTargets(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.Query(ctx, "SELECT id FROM nodes WHERE connected AND enabled AND NOT stopped")
	if err != nil {
		return nil, err
	}
	up := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		up[id] = true
	}
	rows.Close()
	var out []NodeTarget
	for _, t := range targets {
		if up[t.ID] {
			out = append(out, t)
		}
	}
	return out, nil
}
