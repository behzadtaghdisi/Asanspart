package core

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/behzadtaghdisi/asanspart/internal/node/psiphon"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/behzadtaghdisi/asanspart/internal/node/agent"
	"github.com/behzadtaghdisi/asanspart/internal/node/nodeapi"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
	"github.com/behzadtaghdisi/asanspart/internal/sysinfo"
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
	// Managed is true when the panel made the node's identity, so it can show
	// the install command.
	Managed bool `json:"managed"`
	// Stopped is true when Xray on the node is stopped because the node is
	// switched off.
	Stopped bool `json:"stopped"`
	// Psiphon is the state of the node's Psiphon tunnels.
	Psiphon []psiphon.Status `json:"psiphon,omitempty"`
	// Cores is the state of the node's WireGuard and OpenVPN.
	Cores *nodeapi.Cores `json:"cores,omitempty"`
}

const nodeSelect = `SELECT n.id, n.name, n.address, n.api_port, n.country, n.traffic_multiplier, n.enabled, n.profile_id,
	array(SELECT ni.inbound_id FROM node_inbounds ni WHERE ni.node_id = n.id ORDER BY ni.inbound_id),
	n.note, n.sort_order, n.connected, n.last_seen_at, n.last_error, n.xray_version, n.node_version,
	n.traffic_up_bytes, n.traffic_down_bytes, n.online_users, n.created_at, n.system, n.identity IS NOT NULL, n.stopped, n.psiphon, n.cores FROM nodes n`

func scanNode(row pgx.Row) (*Node, error) {
	var n Node
	err := row.Scan(&n.ID, &n.Name, &n.Address, &n.APIPort, &n.Country, &n.TrafficMultiplier, &n.Enabled, &n.ProfileID,
		&n.InboundIDs, &n.Note, &n.SortOrder, &n.Connected, &n.LastSeenAt, &n.LastError, &n.XrayVersion, &n.NodeVersion,
		&n.TrafficUpBytes, &n.TrafficDownBytes, &n.OnlineUsers, &n.CreatedAt, &n.System, &n.Managed, &n.Stopped, &n.Psiphon, &n.Cores)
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
	// APIPort is the node's API port when the panel makes the node's
	// identity (no key given). Default 62050.
	APIPort int `json:"apiPort"`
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
	if in.APIPort != 0 && (in.APIPort < 1 || in.APIPort > 65535) {
		return nil, errInvalid("apiPort", "invalid", "the port must be 1 to 65535")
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
	// Without a key the panel makes the node's identity; the node is then
	// installed with the setup key (see NodeSetup).
	var identity string
	if key == nil {
		id, err := agent.NewIdentity()
		if err != nil {
			return nil, err
		}
		port := in.APIPort
		if port == 0 {
			port = nodeapi.DefaultPort
		}
		k, err := id.Key(port)
		if err != nil {
			return nil, err
		}
		key = &k
		b, _ := json.Marshal(id)
		identity = s.Box.Seal(string(b))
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
			enabled, profile_id, note, sort_order, identity) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NULLIF($12, '')) RETURNING id`,
			in.Name, in.Address, key.Port, key.CertSHA256, s.Box.Seal(key.Secret), strings.ToUpper(in.Country), mult, enabled,
			in.ProfileID, in.Note, in.SortOrder, identity).Scan(&id); err != nil {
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
			if _, err := tx.Exec(ctx, `UPDATE nodes SET api_port = $2, cert_sha256 = $3, secret = $4, traffic_batch = 0, traffic_epoch = '', identity = NULL WHERE id = $1`,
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
	// Security overrides the inbound's: "" keeps it, "tls" gives users a TLS
	// link (TLS served in front of the node, such as by a CDN) and "none" a
	// plain one. REALITY is never removed.
	Security  string `json:"security"`
	Enabled   bool   `json:"enabled"`
	SortOrder int    `json:"sortOrder"`

	// Set for the automatic host of a node, when an inbound has no hosts.
	auto        bool
	nodeName    string
	nodeCountry string
}

const hostSelect = `SELECT id, inbound_id, remark, address, port, sni, host_header, path, alpn, fingerprint, allow_insecure,
	enabled, sort_order, security FROM hosts`

func scanHost(row pgx.Row) (*Host, error) {
	var h Host
	err := row.Scan(&h.ID, &h.InboundID, &h.Remark, &h.Address, &h.Port, &h.SNI, &h.HostHeader, &h.Path, &h.ALPN,
		&h.Fingerprint, &h.AllowInsecure, &h.Enabled, &h.SortOrder, &h.Security)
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
	switch h.Security {
	case "", "tls", "none":
	default:
		return errInvalid("security", "invalid", "security must be empty (the inbound's), tls or none")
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
			if h.SortOrder == 0 {
				// New hosts go last.
				if err := tx.QueryRow(ctx, "SELECT coalesce(max(sort_order), 0) + 10 FROM hosts").Scan(&h.SortOrder); err != nil {
					return err
				}
			}
			if err := tx.QueryRow(ctx, `INSERT INTO hosts (inbound_id, remark, address, port, sni, host_header, path, alpn,
				fingerprint, allow_insecure, enabled, sort_order, security) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
				RETURNING id`,
				h.InboundID, h.Remark, h.Address, h.Port, h.SNI, h.HostHeader, h.Path, h.ALPN, h.Fingerprint, h.AllowInsecure,
				h.Enabled, h.SortOrder, h.Security).Scan(&h.ID); err != nil {
				return err
			}
			return audit(ctx, tx, a, "host.create", "host", h.ID, h.Remark, nil)
		}
		tag, err := tx.Exec(ctx, `UPDATE hosts SET inbound_id = $2, remark = $3, address = $4, port = $5, sni = $6, host_header = $7,
			path = $8, alpn = $9, fingerprint = $10, allow_insecure = $11, enabled = $12, sort_order = $13, security = $14,
			updated_at = now() WHERE id = $1`,
			h.ID, h.InboundID, h.Remark, h.Address, h.Port, h.SNI, h.HostHeader, h.Path, h.ALPN, h.Fingerprint, h.AllowInsecure,
			h.Enabled, h.SortOrder, h.Security)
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

// OrderHosts puts hosts in the order given: users see their links (and
// the panel its list) in this order. Hosts left out keep their place after
// the ones listed.
func (s *Service) OrderHosts(ctx context.Context, a *Actor, ids []int64) error {
	if a.Scope(policy.InboundsManage) == policy.ScopeNone {
		return errForbidden("you may not manage hosts")
	}
	if len(ids) == 0 || len(ids) > 10000 {
		return errInvalid("ids", "invalid", "give the host IDs in their new order")
	}
	seen := map[int64]bool{}
	for _, id := range ids {
		if seen[id] {
			return errInvalid("ids", "duplicate", "a host is listed twice")
		}
		seen[id] = true
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		for i, id := range ids {
			tag, err := tx.Exec(ctx, "UPDATE hosts SET sort_order = $2, updated_at = now() WHERE id = $1", id, (i+1)*10)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return errNotFound("host")
			}
		}
		// The rest follow, in their old order.
		if _, err := tx.Exec(ctx, `UPDATE hosts h SET sort_order = $1 + o.n * 10 FROM (
			SELECT id, row_number() OVER (ORDER BY sort_order, id) AS n FROM hosts WHERE NOT (id = ANY($2))) o
			WHERE h.id = o.id`, (len(ids)+1)*10, ids); err != nil {
			return err
		}
		return audit(ctx, tx, a, "host.order", "host", nil, "", map[string]any{"ids": ids})
	})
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

// AuditNodeAction records an action run on a node.
func (s *Service) AuditNodeAction(ctx context.Context, a *Actor, id int64, action string) error {
	return audit(ctx, s.DB, a, "node."+action, "node", id, "", nil)
}

// NodeSetup is what the panel shows after creating a node: the setup key and
// the command that installs the node with it.
type NodeSetup struct {
	SetupKey string   `json:"setupKey"`
	Command  string   `json:"command"`
	PanelIPs []string `json:"panelIps"`
}

// InstallScriptURL is where the installer is downloaded from.
const InstallScriptURL = "https://raw.githubusercontent.com/behzadtaghdisi/Asanspart/main/install.sh"

// NodeSetup returns the setup key of a node the panel made, with the panel
// addresses the node should accept. The key holds the node's private key and
// secret, so only accounts that manage nodes see it.
func (s *Service) NodeSetup(ctx context.Context, a *Actor, id int64) (*NodeSetup, error) {
	if a.Scope(policy.NodesManage) == policy.ScopeNone {
		return nil, errForbidden("you may not manage nodes")
	}
	var sealed *string
	var port int
	var sealedSecret string
	err := s.DB.QueryRow(ctx, "SELECT identity, api_port, secret FROM nodes WHERE id = $1", id).Scan(&sealed, &port, &sealedSecret)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("node")
	}
	if err != nil {
		return nil, err
	}
	if sealed == nil {
		return nil, errInvalid("node", "not_managed", "this node was added with a key; reinstall it with \"New node\" to get a command")
	}
	plain, err := s.Box.Open(*sealed)
	if err != nil {
		return nil, err
	}
	var idn agent.Identity
	if err := json.Unmarshal([]byte(plain), &idn); err != nil {
		return nil, err
	}
	var ips []string
	if s.PanelIPs != nil {
		ips = s.PanelIPs(ctx)
	}
	key := nodeapi.Setup{Port: port, CertPEM: idn.CertPEM, KeyPEM: idn.KeyPEM, Secret: idn.Secret, PanelIPs: ips}.Encode()
	if err := audit(ctx, s.DB, a, "node.setup_key", "node", id, "", nil); err != nil {
		return nil, err
	}
	return &NodeSetup{SetupKey: key, PanelIPs: ips,
		Command: "bash <(curl -fsSL " + InstallScriptURL + ") node --setup '" + key + "'"}, nil
}
