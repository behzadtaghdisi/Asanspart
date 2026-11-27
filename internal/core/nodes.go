package core

import (
	"github.com/behzadtaghdisi/asanspart/internal/sysinfo"

	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/behzadtaghdisi/asanspart/internal/node/nodeapi"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// Node is a server that runs inbounds for the panel.
type Node struct {
	ID                int64         `json:"id"`
	Name              string        `json:"name"`
	Address           string        `json:"address"`
	APIPort           int           `json:"apiPort"`
	Country           string        `json:"country"`
	TrafficMultiplier float64       `json:"trafficMultiplier"`
	Enabled           bool          `json:"enabled"`
	ProfileID         *int64        `json:"profileId,omitempty"`
	InboundIDs        []int64       `json:"inboundIds"`
	Note              string        `json:"note"`
	SortOrder         int           `json:"sortOrder"`
	Connected         bool          `json:"connected"`
	LastSeenAt        *time.Time    `json:"lastSeenAt,omitempty"`
	LastError         string        `json:"lastError,omitempty"`
	XrayVersion       string        `json:"xrayVersion,omitempty"`
	NodeVersion       string        `json:"nodeVersion,omitempty"`
	TrafficUpBytes    int64         `json:"trafficUpBytes"`
	TrafficDownBytes  int64         `json:"trafficDownBytes"`
	OnlineUsers       int           `json:"onlineUsers"`
	CreatedAt         time.Time     `json:"createdAt"`
	System            *sysinfo.Info `json:"system,omitempty"`
}

const nodeSelect = `SELECT n.id, n.name, n.address, n.api_port, n.country, n.traffic_multiplier, n.enabled, n.profile_id,
	array(SELECT ni.inbound_id FROM node_inbounds ni WHERE ni.node_id = n.id ORDER BY ni.inbound_id),
	n.note, n.sort_order, n.connected, n.last_seen_at, n.last_error, n.xray_version, n.node_version,
	n.traffic_up_bytes, n.traffic_down_bytes, n.online_users, n.created_at, n.system FROM nodes n`

func scanNode(row pgx.Row) (*Node, error) {
	var n Node
	err := row.Scan(&n.ID, &n.Name, &n.Address, &n.APIPort, &n.Country, &n.TrafficMultiplier, &n.Enabled, &n.ProfileID,
		&n.InboundIDs, &n.Note, &n.SortOrder, &n.Connected, &n.LastSeenAt, &n.LastError, &n.XrayVersion, &n.NodeVersion,
		&n.TrafficUpBytes, &n.TrafficDownBytes, &n.OnlineUsers, &n.CreatedAt, &n.System)
	if n.InboundIDs == nil {
		n.InboundIDs = []int64{}
	}
	return &n, err
}

func (s *Service) getNode(ctx context.Context, q querier, id int64) (*Node, error) {
	n, err := scanNode(q.QueryRow(ctx, nodeSelect+" WHERE n.id = $1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("node")
	}
	return n, err
}

// NodeInput creates or changes a node. Key is the line the node printed;
// when editing, an empty key keeps the current one. InboundIDs are the
// inbounds of the node's profile it runs; nil runs all of them.
type NodeInput struct {
	Name              string   `json:"name"`
	Address           string   `json:"address"`
	Key               string   `json:"key"`
	Country           string   `json:"country"`
	TrafficMultiplier *float64 `json:"trafficMultiplier"`
	Enabled           *bool    `json:"enabled"`
	ProfileID         *int64   `json:"profileId"`
	InboundIDs        []int64  `json:"inboundIds"`
	Note              string   `json:"note"`
	SortOrder         int      `json:"sortOrder"`
}

// GetNode returns one node.
func (s *Service) GetNode(ctx context.Context, a *Actor, id int64) (*Node, error) {
	if a.Scope(policy.NodesView) == policy.ScopeNone && a.Scope(policy.NodesManage) == policy.ScopeNone {
		return nil, errForbidden("you may not see nodes")
	}
	return s.getNode(ctx, s.DB, id)
}

// ListNodes returns every node.
func (s *Service) ListNodes(ctx context.Context, a *Actor) ([]*Node, error) {
	if a.Scope(policy.NodesView) == policy.ScopeNone && a.Scope(policy.NodesManage) == policy.ScopeNone {
		return nil, errForbidden("you may not see nodes")
	}
	rows, err := s.DB.Query(ctx, nodeSelect+" ORDER BY n.sort_order, n.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Node{}
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (in *NodeInput) validate(creating bool) (*nodeapi.Key, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Address = strings.TrimSpace(in.Address)
	if in.Name == "" || len(in.Name) > 40 {
		return nil, errInvalid("name", "invalid", "the name must have 1 to 40 characters")
	}
	if net.ParseIP(in.Address) == nil && (in.Address == "" || strings.ContainsAny(in.Address, " /:@?#")) {
		return nil, errInvalid("address", "invalid", "the address must be a domain or an IP address")
	}
	if m := in.TrafficMultiplier; m != nil && (*m < 0 || *m > 100) {
		return nil, errInvalid("trafficMultiplier", "invalid", "the multiplier must be between 0 and 100")
	}
	if creating && in.Key == "" {
		return nil, errInvalid("key", "required", "paste the key the node printed when it was installed")
	}
	if in.Key == "" {
		return nil, nil
	}
	k, err := nodeapi.ParseKey(in.Key)
	if err != nil {
		return nil, errInvalid("key", "invalid", err.Error())
	}
	return &k, nil
}

// setNodeInbounds sets the inbounds a node runs; they must belong to its
// profile. nil means all of the profile's inbounds.
func setNodeInbounds(ctx context.Context, tx pgx.Tx, nodeID int64, profileID *int64, ids []int64) error {
	if _, err := tx.Exec(ctx, "DELETE FROM node_inbounds WHERE node_id = $1", nodeID); err != nil {
		return err
	}
	if profileID == nil {
		return nil
	}
	if ids == nil {
		_, err := tx.Exec(ctx, "INSERT INTO node_inbounds (node_id, inbound_id) SELECT $1, id FROM inbounds WHERE profile_id = $2", nodeID, *profileID)
		return err
	}
	ids = uniqueIDs(ids)
	var n int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM inbounds WHERE id = ANY($1) AND profile_id = $2", ids, *profileID).Scan(&n); err != nil {
		return err
	}
	if n != len(ids) {
		return errInvalid("inboundIds", "not_in_profile", "choose inbounds of the node's profile")
	}
	_, err := tx.Exec(ctx, "INSERT INTO node_inbounds (node_id, inbound_id) SELECT $1, unnest($2::bigint[])", nodeID, ids)
	return err
}

// CreateNode adds a node.
func (s *Service) CreateNode(ctx context.Context, a *Actor, in NodeInput) (*Node, error) {
	if a.Scope(policy.NodesManage) == policy.ScopeNone {
		return nil, errForbidden("you may not manage nodes")
	}
	key, err := in.validate(true)
	if err != nil {
		return nil, err
	}
	mult := 1.0
	if in.TrafficMultiplier != nil {
		mult = *in.TrafficMultiplier
	}
	enabled := in.Enabled == nil || *in.Enabled
	var id int64
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		if in.ProfileID != nil {
			if _, err := s.getProfile(ctx, tx, *in.ProfileID); err != nil {
				return errInvalid("profileId", "not_found", "profile not found")
			}
		}
		if err := tx.QueryRow(ctx, `INSERT INTO nodes (name, address, api_port, cert_sha256, secret, country, traffic_multiplier,
			enabled, profile_id, note, sort_order) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id`,
			in.Name, in.Address, key.Port, key.CertSHA256, s.Box.Seal(key.Secret), strings.ToUpper(in.Country), mult, enabled,
			in.ProfileID, in.Note, in.SortOrder).Scan(&id); err != nil {
			return uniqueViolation(err, "name", "a node with this name already exists")
		}
		if err := setNodeInbounds(ctx, tx, id, in.ProfileID, in.InboundIDs); err != nil {
			return err
		}
		return audit(ctx, tx, a, "node.create", "node", id, in.Name, map[string]any{"address": in.Address})
	})
	if err != nil {
		return nil, err
	}
	return s.getNode(ctx, s.DB, id)
}

// UpdateNode replaces a node's settings. A new key (after reinstalling the
// node) restarts traffic batch numbering.
func (s *Service) UpdateNode(ctx context.Context, a *Actor, id int64, in NodeInput) (*Node, error) {
	if a.Scope(policy.NodesManage) == policy.ScopeNone {
		return nil, errForbidden("you may not manage nodes")
	}
	key, err := in.validate(false)
	if err != nil {
		return nil, err
	}
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		cur, err := s.getNode(ctx, tx, id)
		if err != nil {
			return err
		}
		mult := cur.TrafficMultiplier
		if in.TrafficMultiplier != nil {
			mult = *in.TrafficMultiplier
		}
		enabled := cur.Enabled
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		if in.ProfileID != nil {
			if _, err := s.getProfile(ctx, tx, *in.ProfileID); err != nil {
				return errInvalid("profileId", "not_found", "profile not found")
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE nodes SET name = $2, address = $3, country = $4, traffic_multiplier = $5, enabled = $6,
			profile_id = $7, note = $8, sort_order = $9, state_hash = '', updated_at = now() WHERE id = $1`,
			id, in.Name, in.Address, strings.ToUpper(in.Country), mult, enabled, in.ProfileID, in.Note, in.SortOrder); err != nil {
			return uniqueViolation(err, "name", "a node with this name already exists")
		}
		if key != nil {
			if _, err := tx.Exec(ctx, `UPDATE nodes SET api_port = $2, cert_sha256 = $3, secret = $4, traffic_batch = 0 WHERE id = $1`,
				id, key.Port, key.CertSHA256, s.Box.Seal(key.Secret)); err != nil {
				return err
			}
		}
		if err := setNodeInbounds(ctx, tx, id, in.ProfileID, in.InboundIDs); err != nil {
			return err
		}
		return audit(ctx, tx, a, "node.update", "node", id, in.Name, nil)
	})
	if err != nil {
		return nil, err
	}
	return s.getNode(ctx, s.DB, id)
}

// DeleteNode removes a node from the panel. The node keeps running its last
// state until it is uninstalled.
func (s *Service) DeleteNode(ctx context.Context, a *Actor, id int64) error {
	if a.Scope(policy.NodesManage) == policy.ScopeNone {
		return errForbidden("you may not manage nodes")
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(ctx, "DELETE FROM nodes WHERE id = $1 RETURNING name", id).Scan(&name); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errNotFound("node")
			}
			return err
		}
		return audit(ctx, tx, a, "node.delete", "node", id, name, nil)
	})
}

// Host is an address users connect to for an inbound, with overrides.
type Host struct {
	ID            int64  `json:"id"`
	InboundID     int64  `json:"inboundId"`
	Remark        string `json:"remark"`
	Address       string `json:"address"`
	Port          int    `json:"port"`
	SNI           string `json:"sni"`
	HostHeader    string `json:"hostHeader"`
	Path          string `json:"path"`
	ALPN          string `json:"alpn"`
	Fingerprint   string `json:"fingerprint"`
	AllowInsecure bool   `json:"allowInsecure"`
	Enabled       bool   `json:"enabled"`
	SortOrder     int    `json:"sortOrder"`
}

const hostSelect = `SELECT id, inbound_id, remark, address, port, sni, host_header, path, alpn, fingerprint, allow_insecure,
	enabled, sort_order FROM hosts`

func scanHost(row pgx.Row) (*Host, error) {
	var h Host
	err := row.Scan(&h.ID, &h.InboundID, &h.Remark, &h.Address, &h.Port, &h.SNI, &h.HostHeader, &h.Path, &h.ALPN,
		&h.Fingerprint, &h.AllowInsecure, &h.Enabled, &h.SortOrder)
	return &h, err
}

// ListHosts returns every host.
func (s *Service) ListHosts(ctx context.Context, a *Actor) ([]*Host, error) {
	if a.Scope(policy.InboundsView) == policy.ScopeNone && a.Scope(policy.InboundsManage) == policy.ScopeNone {
		return nil, errForbidden("you may not see hosts")
	}
	rows, err := s.DB.Query(ctx, hostSelect+" ORDER BY sort_order, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Host{}
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (h *Host) validate() error {
	h.Remark, h.Address = strings.TrimSpace(h.Remark), strings.TrimSpace(h.Address)
	if h.Remark == "" || len(h.Remark) > 100 {
		return errInvalid("remark", "invalid", "the remark must have 1 to 100 characters")
	}
	if h.Address == "" {
		return errInvalid("address", "required", "the address is required")
	}
	if h.Port < 0 || h.Port > 65535 {
		return errInvalid("port", "invalid", "the port must be 0 (the inbound's) to 65535")
	}
	return nil
}

// SaveHost creates (ID 0) or replaces a host.
func (s *Service) SaveHost(ctx context.Context, a *Actor, h Host) (*Host, error) {
	if a.Scope(policy.InboundsManage) == policy.ScopeNone {
		return nil, errForbidden("you may not manage hosts")
	}
	if err := h.validate(); err != nil {
		return nil, err
	}
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if err := checkInboundsExist(ctx, tx, "inboundId", []int64{h.InboundID}); err != nil {
			return err
		}
		if h.ID == 0 {
			if err := tx.QueryRow(ctx, `INSERT INTO hosts (inbound_id, remark, address, port, sni, host_header, path, alpn,
				fingerprint, allow_insecure, enabled, sort_order) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING id`,
				h.InboundID, h.Remark, h.Address, h.Port, h.SNI, h.HostHeader, h.Path, h.ALPN, h.Fingerprint, h.AllowInsecure,
				h.Enabled, h.SortOrder).Scan(&h.ID); err != nil {
				return err
			}
			return audit(ctx, tx, a, "host.create", "host", h.ID, h.Remark, nil)
		}
		tag, err := tx.Exec(ctx, `UPDATE hosts SET inbound_id = $2, remark = $3, address = $4, port = $5, sni = $6, host_header = $7,
			path = $8, alpn = $9, fingerprint = $10, allow_insecure = $11, enabled = $12, sort_order = $13, updated_at = now() WHERE id = $1`,
			h.ID, h.InboundID, h.Remark, h.Address, h.Port, h.SNI, h.HostHeader, h.Path, h.ALPN, h.Fingerprint, h.AllowInsecure,
			h.Enabled, h.SortOrder)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNotFound("host")
		}
		return audit(ctx, tx, a, "host.update", "host", h.ID, h.Remark, nil)
	})
	if err != nil {
		return nil, err
	}
	return &h, nil
}

// DeleteHost removes a host.
func (s *Service) DeleteHost(ctx context.Context, a *Actor, id int64) error {
	if a.Scope(policy.InboundsManage) == policy.ScopeNone {
		return errForbidden("you may not manage hosts")
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var remark string
		if err := tx.QueryRow(ctx, "DELETE FROM hosts WHERE id = $1 RETURNING remark", id).Scan(&remark); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errNotFound("host")
			}
			return err
		}
		return audit(ctx, tx, a, "host.delete", "host", id, remark, nil)
	})
}
