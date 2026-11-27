package core

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// Group decides which inbounds its users get.
type Group struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Note        string    `json:"note"`
	AllInbounds bool      `json:"allInbounds"`
	Enabled     bool      `json:"enabled"`
	UserCount   int       `json:"userCount"`
	CreatedAt   time.Time `json:"createdAt"`
	// InboundIDs are the inbounds the group gives, unless AllInbounds.
	InboundIDs []int64 `json:"inboundIds"`
}

// GroupInput creates or replaces a group.
type GroupInput struct {
	Name        string  `json:"name"`
	Note        string  `json:"note"`
	AllInbounds bool    `json:"allInbounds"`
	InboundIDs  []int64 `json:"inboundIds"`
	Enabled     *bool   `json:"enabled"`
}

const groupSelect = `SELECT g.id, g.name, g.note, g.all_inbounds, g.enabled, g.created_at,
	(SELECT count(*) FROM user_groups ug WHERE ug.group_id = g.id),
	array(SELECT gi.inbound_id FROM group_inbounds gi WHERE gi.group_id = g.id ORDER BY gi.inbound_id) FROM groups g`

func scanGroup(row pgx.Row) (*Group, error) {
	var g Group
	err := row.Scan(&g.ID, &g.Name, &g.Note, &g.AllInbounds, &g.Enabled, &g.CreatedAt, &g.UserCount, &g.InboundIDs)
	if g.InboundIDs == nil {
		g.InboundIDs = []int64{}
	}
	return &g, err
}

// effectiveOf returns the effective limits of the actor's account.
func (s *Service) effectiveOf(ctx context.Context, q querier, a *Actor) (policy.Effective, error) {
	if a.Owner {
		return policy.Unlimited(), nil
	}
	c, err := s.loadContext(ctx, q, a.ID, false)
	if err != nil {
		return policy.Effective{}, err
	}
	return c.eff, nil
}

// ListGroups returns the groups the actor may see: all for managers, and for
// resellers the groups their limits allow.
func (s *Service) ListGroups(ctx context.Context, a *Actor) ([]*Group, error) {
	if a.Scope(policy.GroupsView) == policy.ScopeNone && a.Scope(policy.GroupsManage) == policy.ScopeNone {
		return nil, errForbidden("you may not see groups")
	}
	var allowed *policy.IDSet
	if a.Scope(policy.GroupsManage) == policy.ScopeNone {
		eff, err := s.effectiveOf(ctx, s.DB, a)
		if err != nil {
			return nil, err
		}
		allowed = eff.Groups
	}
	rows, err := s.DB.Query(ctx, groupSelect+" ORDER BY g.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Group
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		if allowed == nil || allowed.Has(g.ID) {
			out = append(out, g)
		}
	}
	return out, rows.Err()
}

func (in *GroupInput) validate() error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 64 {
		return errInvalid("name", "invalid", "the name must have 1 to 64 characters")
	}
	return nil
}

// CreateGroup adds a group.
func (s *Service) CreateGroup(ctx context.Context, a *Actor, in GroupInput) (*Group, error) {
	if a.Scope(policy.GroupsManage) == policy.ScopeNone {
		return nil, errForbidden("you may not manage groups")
	}
	if err := in.validate(); err != nil {
		return nil, err
	}
	enabled := in.Enabled == nil || *in.Enabled
	var id int64
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO groups (name, note, all_inbounds, enabled) VALUES ($1, $2, $3, $4) RETURNING id`,
			in.Name, in.Note, in.AllInbounds, enabled).Scan(&id); err != nil {
			return uniqueViolation(err, "name", "a group with this name already exists")
		}
		if err := setGroupInbounds(ctx, tx, id, in.InboundIDs); err != nil {
			return err
		}
		return audit(ctx, tx, a, "group.create", "group", id, in.Name, nil)
	})
	if err != nil {
		return nil, err
	}
	return s.getGroup(ctx, id)
}

func (s *Service) getGroup(ctx context.Context, id int64) (*Group, error) {
	g, err := scanGroup(s.DB.QueryRow(ctx, groupSelect+" WHERE g.id = $1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("group")
	}
	return g, err
}

// UpdateGroup replaces a group.
func (s *Service) UpdateGroup(ctx context.Context, a *Actor, id int64, in GroupInput) (*Group, error) {
	if a.Scope(policy.GroupsManage) == policy.ScopeNone {
		return nil, errForbidden("you may not manage groups")
	}
	if err := in.validate(); err != nil {
		return nil, err
	}
	enabled := in.Enabled == nil || *in.Enabled
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE groups SET name = $2, note = $3, all_inbounds = $4, enabled = $5, updated_at = now() WHERE id = $1`,
			id, in.Name, in.Note, in.AllInbounds, enabled)
		if err != nil {
			return uniqueViolation(err, "name", "a group with this name already exists")
		}
		if tag.RowsAffected() == 0 {
			return errNotFound("group")
		}
		if err := setGroupInbounds(ctx, tx, id, in.InboundIDs); err != nil {
			return err
		}
		return audit(ctx, tx, a, "group.update", "group", id, in.Name, nil)
	})
	if err != nil {
		return nil, err
	}
	return s.getGroup(ctx, id)
}

// DeleteGroup removes a group; its users lose the inbounds it gave them.
func (s *Service) DeleteGroup(ctx context.Context, a *Actor, id int64) error {
	if a.Scope(policy.GroupsManage) == policy.ScopeNone {
		return errForbidden("you may not manage groups")
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(ctx, "DELETE FROM groups WHERE id = $1 RETURNING name", id).Scan(&name); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errNotFound("group")
			}
			return err
		}
		return audit(ctx, tx, a, "group.delete", "group", id, name, nil)
	})
}

// checkGroupsExist fails if any id is not a group.
func checkGroupsExist(ctx context.Context, q querier, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	var n int
	if err := q.QueryRow(ctx, "SELECT count(*) FROM groups WHERE id = ANY($1)", ids).Scan(&n); err != nil {
		return err
	}
	if n != len(uniqueIDs(ids)) {
		return errInvalid("groupIds", "not_found", "a group does not exist")
	}
	return nil
}

func uniqueIDs(ids []int64) []int64 {
	seen := map[int64]bool{}
	var out []int64
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func setGroupInbounds(ctx context.Context, q querier, groupID int64, ids []int64) error {
	ids = uniqueIDs(ids)
	if err := checkInboundsExist(ctx, q, "inboundIds", ids); err != nil {
		return err
	}
	if _, err := q.Exec(ctx, "DELETE FROM group_inbounds WHERE group_id = $1", groupID); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	_, err := q.Exec(ctx, "INSERT INTO group_inbounds (group_id, inbound_id) SELECT $1, unnest($2::bigint[])", groupID, ids)
	return err
}
