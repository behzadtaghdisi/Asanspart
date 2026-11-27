package core

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// Role is a named set of permissions with default limits.
type Role struct {
	ID          int64              `json:"id"`
	Name        string             `json:"name"`
	Builtin     bool               `json:"builtin"`
	Permissions policy.Permissions `json:"permissions"`
	Limits      policy.Limits      `json:"limits"`
	Accounts    int                `json:"accounts"`
	CreatedAt   time.Time          `json:"createdAt"`
}

const roleSelect = `SELECT r.id, r.name, r.builtin, r.permissions, r.limits, r.created_at,
	(SELECT count(*) FROM admins a WHERE a.role_id = r.id) FROM roles r`

func scanRole(row pgx.Row) (*Role, error) {
	var r Role
	if err := row.Scan(&r.ID, &r.Name, &r.Builtin, &r.Permissions, &r.Limits, &r.CreatedAt, &r.Accounts); err != nil {
		return nil, err
	}
	if r.Permissions == nil {
		r.Permissions = policy.Permissions{}
	}
	return &r, nil
}

// ListRoles returns the roles the actor can give to accounts: all for owners,
// and for others the roles within their own permissions.
func (s *Service) ListRoles(ctx context.Context, a *Actor) ([]*Role, error) {
	if !a.Owner && a.Scope(policy.AdminsManage) == policy.ScopeNone {
		return nil, errForbidden("you may not manage panel accounts")
	}
	rows, err := s.DB.Query(ctx, roleSelect+" ORDER BY r.builtin DESC, r.name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Role
	for rows.Next() {
		r, err := scanRole(rows)
		if err != nil {
			return nil, err
		}
		if a.Owner || r.Permissions.WithinOf(a.Perms) == nil {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

// RoleInput creates or replaces a role.
type RoleInput struct {
	Name        string             `json:"name"`
	Permissions policy.Permissions `json:"permissions"`
	Limits      policy.Limits      `json:"limits"`
}

func (in *RoleInput) validate() error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 64 {
		return errInvalid("name", "invalid", "the name must have 1 to 64 characters")
	}
	if in.Permissions == nil {
		in.Permissions = policy.Permissions{}
	}
	if err := in.Permissions.Validate(); err != nil {
		return errInvalid("permissions", "invalid", err.Error())
	}
	if errs := in.Limits.Validate(); len(errs) > 0 {
		return errFields(errs)
	}
	return nil
}

// CreateRole adds a custom role. Roles are managed by owners only.
func (s *Service) CreateRole(ctx context.Context, a *Actor, in RoleInput) (*Role, error) {
	if !a.Owner {
		return nil, errForbidden("only owners manage roles")
	}
	if err := in.validate(); err != nil {
		return nil, err
	}
	var id int64
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO roles (name, permissions, limits) VALUES ($1, $2, $3) RETURNING id`,
			in.Name, in.Permissions, in.Limits).Scan(&id); err != nil {
			return uniqueViolation(err, "name", "a role with this name already exists")
		}
		return audit(ctx, tx, a, "role.create", "role", id, in.Name, nil)
	})
	if err != nil {
		return nil, err
	}
	return s.GetRole(ctx, a, id)
}

// GetRole returns one role.
func (s *Service) GetRole(ctx context.Context, a *Actor, id int64) (*Role, error) {
	r, err := scanRole(s.DB.QueryRow(ctx, roleSelect+" WHERE r.id = $1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("role")
	}
	if err != nil {
		return nil, err
	}
	if !a.Owner && (a.Scope(policy.AdminsManage) == policy.ScopeNone || r.Permissions.WithinOf(a.Perms) != nil) {
		return nil, errNotFound("role")
	}
	return r, nil
}

// UpdateRole replaces a custom role. Accounts on it get the change at once.
func (s *Service) UpdateRole(ctx context.Context, a *Actor, id int64, in RoleInput) (*Role, error) {
	if !a.Owner {
		return nil, errForbidden("only owners manage roles")
	}
	if err := in.validate(); err != nil {
		return nil, err
	}
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		var builtin bool
		if err := tx.QueryRow(ctx, "SELECT builtin FROM roles WHERE id = $1 FOR UPDATE", id).Scan(&builtin); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errNotFound("role")
			}
			return err
		}
		if builtin {
			return errConflict("", "builtin", "built-in roles cannot be changed; duplicate one instead")
		}
		if _, err := tx.Exec(ctx, `UPDATE roles SET name = $2, permissions = $3, limits = $4, updated_at = now() WHERE id = $1`,
			id, in.Name, in.Permissions, in.Limits); err != nil {
			return uniqueViolation(err, "name", "a role with this name already exists")
		}
		return audit(ctx, tx, a, "role.update", "role", id, in.Name, nil)
	})
	if err != nil {
		return nil, err
	}
	return s.GetRole(ctx, a, id)
}

// DeleteRole removes a custom role that no account uses.
func (s *Service) DeleteRole(ctx context.Context, a *Actor, id int64) error {
	if !a.Owner {
		return errForbidden("only owners manage roles")
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		r, err := scanRole(tx.QueryRow(ctx, roleSelect+" WHERE r.id = $1", id))
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound("role")
		}
		if err != nil {
			return err
		}
		if r.Builtin {
			return errConflict("", "builtin", "built-in roles cannot be deleted")
		}
		if r.Accounts > 0 {
			return errConflict("", "in_use", "accounts still use this role")
		}
		if _, err := tx.Exec(ctx, "DELETE FROM roles WHERE id = $1", id); err != nil {
			return err
		}
		return audit(ctx, tx, a, "role.delete", "role", id, r.Name, nil)
	})
}
