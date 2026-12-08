package core

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/behzadtaghdisi/asanspart/internal/policy"
	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
)

// Profile is a full Xray server config that nodes run.
type Profile struct {
	ID        int64           `json:"id"`
	Name      string          `json:"name"`
	Config    json.RawMessage `json:"config"`
	Inbounds  []InboundInfo   `json:"inbounds"`
	NodeCount int             `json:"nodeCount"`
	CreatedAt time.Time       `json:"createdAt"`
}

// InboundInfo is one inbound of a profile.
type InboundInfo struct {
	ID          int64  `json:"id"`
	ProfileID   int64  `json:"profileId"`
	ProfileName string `json:"profileName"`
	Tag         string `json:"tag"`
	Protocol    string `json:"protocol"`
	Port        int    `json:"port"`
	Network     string `json:"network"`
	Security    string `json:"security"`
	Flow        string `json:"flow,omitempty"`
}

// ProfileInput creates or replaces a profile.
type ProfileInput struct {
	Name   string          `json:"name"`
	Config json.RawMessage `json:"config"`
}

func (s *Service) inboundsOf(ctx context.Context, q querier, profileID int64) ([]InboundInfo, error) {
	where, args := "", []any{}
	if profileID != 0 {
		where, args = " WHERE i.profile_id = $1", []any{profileID}
	}
	rows, err := q.Query(ctx, `SELECT i.id, i.profile_id, p.name, i.tag, i.protocol, i.port, i.network, i.security, i.flow
		FROM inbounds i JOIN config_profiles p ON p.id = i.profile_id`+where+` ORDER BY i.profile_id, i.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InboundInfo{}
	for rows.Next() {
		var x InboundInfo
		if err := rows.Scan(&x.ID, &x.ProfileID, &x.ProfileName, &x.Tag, &x.Protocol, &x.Port, &x.Network, &x.Security, &x.Flow); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Service) getProfile(ctx context.Context, q querier, id int64) (*Profile, error) {
	var p Profile
	err := q.QueryRow(ctx, `SELECT id, name, config, created_at, (SELECT count(*) FROM nodes n WHERE n.profile_id = p.id)
		FROM config_profiles p WHERE id = $1`, id).Scan(&p.ID, &p.Name, &p.Config, &p.CreatedAt, &p.NodeCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("profile")
	}
	if err != nil {
		return nil, err
	}
	p.Inbounds, err = s.inboundsOf(ctx, q, id)
	return &p, err
}

// GetProfile returns one profile.
func (s *Service) GetProfile(ctx context.Context, a *Actor, id int64) (*Profile, error) {
	if a.Scope(policy.InboundsView) == policy.ScopeNone && a.Scope(policy.InboundsManage) == policy.ScopeNone {
		return nil, errForbidden("you may not see profiles")
	}
	return s.getProfile(ctx, s.DB, id)
}

// ListProfiles returns every profile.
func (s *Service) ListProfiles(ctx context.Context, a *Actor) ([]*Profile, error) {
	if a.Scope(policy.InboundsView) == policy.ScopeNone && a.Scope(policy.InboundsManage) == policy.ScopeNone {
		return nil, errForbidden("you may not see profiles")
	}
	rows, err := s.DB.Query(ctx, "SELECT id FROM config_profiles ORDER BY id")
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	out := []*Profile{}
	for _, id := range ids {
		p, err := s.getProfile(ctx, s.DB, id)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// ListInbounds returns every inbound of every profile, for pickers.
func (s *Service) ListInbounds(ctx context.Context, a *Actor) ([]InboundInfo, error) {
	if a.Scope(policy.InboundsView) == policy.ScopeNone && a.Scope(policy.InboundsManage) == policy.ScopeNone &&
		a.Scope(policy.GroupsManage) == policy.ScopeNone {
		return nil, errForbidden("you may not see inbounds")
	}
	return s.inboundsOf(ctx, s.DB, 0)
}

func (in *ProfileInput) validate() ([]xrayconf.Inbound, json.RawMessage, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 64 {
		return nil, nil, errInvalid("name", "invalid", "the name must have 1 to 64 characters")
	}
	stripped, inbounds, err := xrayconf.ParseForPanel(in.Config)
	if err != nil {
		return nil, nil, errInvalid("config", "invalid_config", err.Error())
	}
	managed := 0
	for _, x := range inbounds {
		if x.Managed() {
			managed++
		}
	}
	if managed == 0 {
		return nil, nil, errInvalid("config", "no_user_inbounds", "the config needs at least one VLESS, VMess, Trojan, Shadowsocks, Hysteria, WireGuard, OpenVPN or sing-box inbound")
	}
	return inbounds, stripped, nil
}

// syncInbounds makes the inbound rows match a profile's config, keeping the
// ids of inbounds whose tag stays, so groups, hosts and nodes keep them.
//
// A new inbound goes to the profile's nodes that run all of its inbounds;
// nodes that run a chosen few keep their choice.
func syncInbounds(ctx context.Context, tx pgx.Tx, profileID int64, inbounds []xrayconf.Inbound) error {
	var tags []string
	for _, in := range inbounds {
		if in.Managed() {
			tags = append(tags, in.Tag)
		}
	}
	if tags == nil {
		tags = []string{}
	}
	if _, err := tx.Exec(ctx, "DELETE FROM inbounds WHERE profile_id = $1 AND NOT (tag = ANY($2))", profileID, tags); err != nil {
		return err
	}
	var allNodes []int64
	rows, err := tx.Query(ctx, `SELECT n.id FROM nodes n WHERE n.profile_id = $1
		AND (SELECT count(*) FROM node_inbounds ni JOIN inbounds i ON i.id = ni.inbound_id WHERE ni.node_id = n.id AND i.profile_id = $1)
		  = (SELECT count(*) FROM inbounds WHERE profile_id = $1)`, profileID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		allNodes = append(allNodes, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, in := range inbounds {
		if !in.Managed() {
			continue
		}
		var id int64
		var inserted bool
		if err := tx.QueryRow(ctx, `INSERT INTO inbounds (profile_id, tag, protocol, port, network, security, flow, ss_method, raw)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			ON CONFLICT (profile_id, tag) DO UPDATE SET protocol = EXCLUDED.protocol, port = EXCLUDED.port,
			network = EXCLUDED.network, security = EXCLUDED.security, flow = EXCLUDED.flow, ss_method = EXCLUDED.ss_method,
			raw = EXCLUDED.raw
			RETURNING id, xmax = 0`,
			profileID, in.Tag, in.Protocol, in.Port, in.Network, in.Security, in.Flow, in.SSMethod, in.Raw).Scan(&id, &inserted); err != nil {
			return err
		}
		if inserted && len(allNodes) > 0 {
			if _, err := tx.Exec(ctx, "INSERT INTO node_inbounds (node_id, inbound_id) SELECT unnest($1::bigint[]), $2 ON CONFLICT DO NOTHING",
				allNodes, id); err != nil {
				return err
			}
		}
	}
	return nil
}

// CreateProfile adds a profile from an Xray config. Client lists in the
// config are dropped: the panel fills them from its users.
func (s *Service) CreateProfile(ctx context.Context, a *Actor, in ProfileInput) (*Profile, error) {
	if a.Scope(policy.InboundsManage) == policy.ScopeNone {
		return nil, errForbidden("you may not manage profiles")
	}
	inbounds, stripped, err := in.validate()
	if err != nil {
		return nil, err
	}
	var id int64
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "INSERT INTO config_profiles (name, config) VALUES ($1, $2) RETURNING id", in.Name, stripped).Scan(&id); err != nil {
			return uniqueViolation(err, "name", "a profile with this name already exists")
		}
		if err := syncInbounds(ctx, tx, id, inbounds); err != nil {
			return err
		}
		return audit(ctx, tx, a, "profile.create", "profile", id, in.Name, nil)
	})
	if err != nil {
		return nil, err
	}
	return s.getProfile(ctx, s.DB, id)
}

// UpdateProfile replaces a profile's config. Nodes on it pick up the change
// on their next sync.
func (s *Service) UpdateProfile(ctx context.Context, a *Actor, id int64, in ProfileInput) (*Profile, error) {
	if a.Scope(policy.InboundsManage) == policy.ScopeNone {
		return nil, errForbidden("you may not manage profiles")
	}
	inbounds, stripped, err := in.validate()
	if err != nil {
		return nil, err
	}
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE config_profiles SET name = $2, config = $3, updated_at = now() WHERE id = $1", id, in.Name, stripped)
		if err != nil {
			return uniqueViolation(err, "name", "a profile with this name already exists")
		}
		if tag.RowsAffected() == 0 {
			return errNotFound("profile")
		}
		if err := syncInbounds(ctx, tx, id, inbounds); err != nil {
			return err
		}
		return audit(ctx, tx, a, "profile.update", "profile", id, in.Name, nil)
	})
	if err != nil {
		return nil, err
	}
	return s.getProfile(ctx, s.DB, id)
}

// DeleteProfile removes a profile; nodes on it stop serving until they get
// another.
func (s *Service) DeleteProfile(ctx context.Context, a *Actor, id int64) error {
	if a.Scope(policy.InboundsManage) == policy.ScopeNone {
		return errForbidden("you may not manage profiles")
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(ctx, "DELETE FROM config_profiles WHERE id = $1 RETURNING name", id).Scan(&name); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errNotFound("profile")
			}
			return err
		}
		return audit(ctx, tx, a, "profile.delete", "profile", id, name, nil)
	})
}

func checkInboundsExist(ctx context.Context, q querier, field string, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	var n int
	if err := q.QueryRow(ctx, "SELECT count(*) FROM inbounds WHERE id = ANY($1)", ids).Scan(&n); err != nil {
		return err
	}
	if n != len(uniqueIDs(ids)) {
		return errInvalid(field, "not_found", "an inbound does not exist")
	}
	return nil
}
