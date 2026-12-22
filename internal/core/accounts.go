package core

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/behzadtaghdisi/asanspart/internal/auth"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// Admin is a panel account: an owner, an admin or a reseller.
type Admin struct {
	ID          int64               `json:"id"`
	Username    string              `json:"username"`
	IsOwner     bool                `json:"isOwner"`
	RoleID      *int64              `json:"roleId,omitempty"`
	RoleName    string              `json:"roleName,omitempty"`
	ParentID    *int64              `json:"parentId,omitempty"`
	Enabled     bool                `json:"enabled"`
	ExpireAt    *time.Time          `json:"expireAt,omitempty"`
	Pool        *policy.Pool        `json:"pool,omitempty"`
	Limits      policy.Limits       `json:"limits"`
	State       policy.AccountState `json:"state"`
	TOTPEnabled bool                `json:"totpEnabled"`
	Note        string              `json:"note"`
	LastLoginAt *time.Time          `json:"lastLoginAt,omitempty"`
	CreatedAt   time.Time           `json:"createdAt"`
	UserCount   int                 `json:"userCount"`

	path       string
	roleLimits policy.Limits
	rolePerms  policy.Permissions
}

const adminSelect = `SELECT a.id, a.username, a.is_owner, a.role_id, coalesce(r.name, ''), a.parent_id, a.path,
	a.enabled, a.expire_at, a.pool_bytes, a.pool_used_bytes, a.limits, coalesce(r.limits, '{}'::jsonb),
	coalesce(r.permissions, '{}'::jsonb), a.totp_enabled, a.note, a.last_login_at, a.created_at,
	(SELECT count(*) FROM users u WHERE u.owner_id = a.id)
	FROM admins a LEFT JOIN roles r ON r.id = a.role_id`

func scanAdmin(row pgx.Row, now time.Time) (*Admin, error) {
	var a Admin
	var poolBytes *int64
	var poolUsed int64
	if err := row.Scan(&a.ID, &a.Username, &a.IsOwner, &a.RoleID, &a.RoleName, &a.ParentID, &a.path,
		&a.Enabled, &a.ExpireAt, &poolBytes, &poolUsed, &a.Limits, &a.roleLimits, &a.rolePerms,
		&a.TOTPEnabled, &a.Note, &a.LastLoginAt, &a.CreatedAt, &a.UserCount); err != nil {
		return nil, err
	}
	if poolBytes != nil {
		a.Pool = &policy.Pool{Total: *poolBytes, Used: poolUsed}
	}
	a.State = policy.StateOf(a.Enabled, a.ExpireAt, a.Pool, now)
	return &a, nil
}

func (s *Service) getAdmin(ctx context.Context, q querier, id int64, lock bool) (*Admin, error) {
	sql := adminSelect + " WHERE a.id = $1"
	if lock {
		sql += " FOR UPDATE OF a"
	}
	a, err := scanAdmin(q.QueryRow(ctx, sql, id), s.now())
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("account")
	}
	return a, err
}

// permissions returns what the account may do.
func (a *Admin) permissions() policy.Permissions {
	if a.IsOwner {
		return policy.OwnerPermissions()
	}
	return a.rolePerms
}

// chain returns the account and its ancestors, root first.
func (s *Service) chain(ctx context.Context, q querier, a *Admin) ([]*Admin, error) {
	ids := pathIDs(a.path)
	rows, err := q.Query(ctx, adminSelect+" WHERE a.id = ANY($1)", ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byID := map[int64]*Admin{}
	for rows.Next() {
		x, err := scanAdmin(rows, s.now())
		if err != nil {
			return nil, err
		}
		byID[x.ID] = x
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]*Admin, 0, len(ids))
	for _, id := range ids {
		if x, ok := byID[id]; ok {
			if id == a.ID {
				x = a // keep the caller's (possibly locked and fresher) copy
			}
			out = append(out, x)
		}
	}
	if len(out) == 0 || out[len(out)-1].ID != a.ID {
		out = append(out, a)
	}
	return out, nil
}

// effective combines the limits of a chain of accounts.
func effective(chain []*Admin) policy.Effective {
	levels := make([][2]*policy.Limits, 0, len(chain))
	for _, a := range chain {
		if a.IsOwner {
			levels = append(levels, [2]*policy.Limits{nil, nil})
			continue
		}
		rl, own := a.roleLimits, a.Limits
		levels = append(levels, [2]*policy.Limits{&rl, &own})
	}
	return policy.Chain(levels...)
}

// blockedBy returns the first account in the chain that is not active, or nil.
func blockedBy(chain []*Admin) *Admin {
	for _, a := range chain {
		if a.State != policy.AccountActive {
			return a
		}
	}
	return nil
}

// accountContext is an account with its ancestors and effective limits.
type accountContext struct {
	acct  *Admin
	chain []*Admin
	eff   policy.Effective
}

func (s *Service) loadContext(ctx context.Context, q querier, id int64, lock bool) (*accountContext, error) {
	a, err := s.getAdmin(ctx, q, id, lock)
	if err != nil {
		return nil, err
	}
	chain, err := s.chain(ctx, q, a)
	if err != nil {
		return nil, err
	}
	return &accountContext{acct: a, chain: chain, eff: effective(chain)}, nil
}

// requireActive refuses changes by an account that is switched off, expired
// or out of traffic, or whose parent is.
func (c *accountContext) requireActive() error { return c.require(false) }

// requireUsable is requireActive but lets an account that is only out of
// traffic make changes that take nothing from its pool, such as deleting or
// shrinking users to free traffic. Charges are checked separately.
func (c *accountContext) requireUsable() error { return c.require(true) }

func (c *accountContext) require(allowExhausted bool) error {
	if c.acct.IsOwner {
		return nil
	}
	var b *Admin
	for _, a := range c.chain {
		if a.State != policy.AccountActive && !(allowExhausted && a.State == policy.AccountExhausted) {
			b = a
			break
		}
	}
	if b != nil {
		who := "your account"
		if b.ID != c.acct.ID {
			who = "the account above yours (" + b.Username + ")"
		}
		return &Error{Kind: KindLimit, Code: "account_" + string(b.State),
			Message: who + " is " + stateWords(b.State) + "; changes are off until it is renewed"}
	}
	return nil
}

func stateWords(s policy.AccountState) string {
	switch s {
	case policy.AccountDisabled:
		return "switched off"
	case policy.AccountExpired:
		return "past its end date"
	case policy.AccountExhausted:
		return "out of traffic"
	}
	return string(s)
}

// EnsureBuiltinRoles creates or refreshes the built-in roles.
func (s *Service) EnsureBuiltinRoles(ctx context.Context) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		for _, r := range policy.BuiltinRoles() {
			tag, err := tx.Exec(ctx, `UPDATE roles SET permissions = $2, limits = $3, builtin = true, updated_at = now()
				WHERE lower(name) = lower($1)`, r.Name, r.Permissions, r.Limits)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				if _, err := tx.Exec(ctx, `INSERT INTO roles (name, builtin, permissions, limits) VALUES ($1, true, $2, $3)`,
					r.Name, r.Permissions, r.Limits); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// HasOwner reports whether any owner account exists.
func (s *Service) HasOwner(ctx context.Context) (bool, error) {
	var n int
	err := s.DB.QueryRow(ctx, "SELECT count(*) FROM admins WHERE is_owner").Scan(&n)
	return n > 0, err
}

// CreateOwner creates an owner account from the command line. An empty
// password is replaced by a random one, which is returned.
func (s *Service) CreateOwner(ctx context.Context, username, password string) (string, error) {
	if err := policy.ValidateUsername(username); err != nil {
		return "", errInvalid("username", "invalid", err.Error())
	}
	if password == "" {
		password = auth.RandomPassword(20)
	} else if err := auth.CheckPasswordStrength(password); err != nil {
		return "", errInvalid("password", "weak", err.Error())
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return "", err
	}
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		var id int64
		if err := tx.QueryRow(ctx, `INSERT INTO admins (username, password_hash, is_owner) VALUES ($1, $2, true) RETURNING id`,
			username, hash).Scan(&id); err != nil {
			return uniqueViolation(err, "username", "an account with this name already exists")
		}
		if _, err := tx.Exec(ctx, "UPDATE admins SET path = $2 WHERE id = $1", id, "/"+strconv.FormatInt(id, 10)+"/"); err != nil {
			return err
		}
		return audit(ctx, tx, nil, "admin.create-owner", "admin", id, username, nil)
	})
	return password, err
}

// ResetPassword sets an account's password from the command line, signs it
// out everywhere and turns off its two-factor sign-in if asked. An empty
// password is replaced by a random one, which is returned.
func (s *Service) ResetPassword(ctx context.Context, username, password string, disable2FA bool) (string, error) {
	if password == "" {
		password = auth.RandomPassword(20)
	} else if err := auth.CheckPasswordStrength(password); err != nil {
		return "", errInvalid("password", "weak", err.Error())
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return "", err
	}
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		var id int64
		err := tx.QueryRow(ctx, `UPDATE admins SET password_hash = $2, updated_at = now() WHERE lower(username) = lower($1) RETURNING id`,
			username, hash).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound("account")
		}
		if err != nil {
			return err
		}
		if disable2FA {
			if err := clearTOTP(ctx, tx, id); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE admin_id = $1", id); err != nil {
			return err
		}
		return audit(ctx, tx, nil, "admin.password", "admin", id, username, map[string]any{"disable2fa": disable2FA})
	})
	return password, err
}

// AdminInput creates a panel account.
type AdminInput struct {
	Username  string        `json:"username"`
	Password  string        `json:"password"`
	IsOwner   bool          `json:"isOwner"`
	RoleID    int64         `json:"roleId"`
	Enabled   *bool         `json:"enabled"`
	ExpireAt  *time.Time    `json:"expireAt"`
	PoolBytes *int64        `json:"poolBytes"`
	Limits    policy.Limits `json:"limits"`
	Note      string        `json:"note"`
}

// canManage reports whether the actor may change the account.
func (a *Actor) canManage(target *Admin) bool {
	if target.ID == a.ID {
		return false
	}
	if target.IsOwner {
		// Not with an API token: setting another owner's password would
		// turn a leaked token into a full sign-in.
		return a.Owner && a.Via != "token"
	}
	switch a.Scope(policy.AdminsManage) {
	case policy.ScopeAll:
		return true
	case policy.ScopeSubtree:
		return strings.HasPrefix(target.path, a.Path)
	}
	return false
}

func (a *Actor) canView(target *Admin) bool {
	if target.ID == a.ID || a.canManage(target) {
		return true
	}
	switch a.Scope(policy.AdminsView) {
	case policy.ScopeAll:
		return true
	case policy.ScopeSubtree:
		return strings.HasPrefix(target.path, a.Path)
	}
	return false
}

func (s *Service) getRole(ctx context.Context, q querier, id int64) (*Role, error) {
	r, err := scanRole(q.QueryRow(ctx, roleSelect+" WHERE r.id = $1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errInvalid("roleId", "not_found", "role not found")
	}
	return r, err
}

// CreateAdmin creates a panel account under the actor. A reseller can only
// give a sub-account a role and limits within its own, and the sub-account's
// traffic pool is paid from the reseller's pool.
func (s *Service) CreateAdmin(ctx context.Context, a *Actor, in AdminInput) (*Admin, error) {
	if a.Scope(policy.AdminsManage) == policy.ScopeNone {
		return nil, errForbidden("you may not create panel accounts")
	}
	if err := policy.ValidateUsername(in.Username); err != nil {
		return nil, errInvalid("username", "invalid", err.Error())
	}
	if err := auth.CheckPasswordStrength(in.Password); err != nil {
		return nil, errInvalid("password", "weak", err.Error())
	}
	if in.PoolBytes != nil && *in.PoolBytes < 0 {
		return nil, errInvalid("poolBytes", "negative", "cannot be negative")
	}
	if errs := in.Limits.Validate(); len(errs) > 0 {
		return nil, errFields(errs)
	}
	var role *Role
	if in.IsOwner {
		if !a.Owner {
			return nil, errForbidden("only owners can create owners")
		}
		if a.Via == "token" {
			return nil, errForbidden("API tokens cannot create owners; sign in to the panel")
		}
	} else {
		r, err := s.getRole(ctx, s.DB, in.RoleID)
		if err != nil {
			return nil, err
		}
		if !a.Owner {
			if err := r.Permissions.WithinOf(a.Perms); err != nil {
				return nil, errInvalid("roleId", "role_above_yours", err.Error())
			}
		}
		role = r
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		return nil, err
	}
	enabled := in.Enabled == nil || *in.Enabled

	var id int64
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		parent, err := s.loadContext(ctx, tx, a.ID, true)
		if err != nil {
			return err
		}
		if err := parent.requireActive(); err != nil {
			return err
		}
		var charge int64
		if !in.IsOwner {
			if errs := policy.ExceedsParent(in.Limits, parent.eff); len(errs) > 0 {
				return errFields(errs)
			}
			if l := parent.eff.MaxSubLevels; l != nil && *l <= 0 {
				return errLimit("max_sub_levels", "accounts at your level cannot create sub-accounts")
			}
			// The sub-account limit of this account and of every account
			// above it covers its whole tree, so an account cannot get round
			// it through sub-accounts of its sub-accounts.
			for k := len(parent.chain) - 1; k >= 0; k-- {
				anc := parent.chain[k]
				if anc.IsOwner {
					continue
				}
				m := effective(parent.chain[:k+1]).MaxSubAccounts
				if m == nil {
					continue
				}
				var n int
				if err := tx.QueryRow(ctx, "SELECT count(*) FROM admins WHERE path LIKE $1 AND id <> $2",
					anc.path+"%", anc.ID).Scan(&n); err != nil {
					return err
				}
				if n >= *m {
					if anc.ID == a.ID {
						return errLimit("max_sub_accounts", "you have reached your limit of "+strconv.Itoa(*m)+" sub-accounts (at all levels below you)")
					}
					return errLimit("max_sub_accounts", "the account above yours ("+anc.Username+") has reached its limit of "+strconv.Itoa(*m)+" sub-accounts")
				}
			}
			if parent.acct.Pool != nil {
				if in.PoolBytes == nil {
					return errInvalid("poolBytes", "required", "give the account a traffic pool; it is paid from yours")
				}
				charge = *in.PoolBytes
				if err := policy.CheckCharge(parent.acct.Pool, charge); err != nil {
					return errPool(err)
				}
			}
			if pe := parent.acct.ExpireAt; pe != nil && (in.ExpireAt == nil || in.ExpireAt.After(*pe)) {
				return errInvalid("expireAt", "after_parent", "the end date cannot be after your own ("+pe.Format(time.DateOnly)+")")
			}
		}
		var roleID *int64
		if role != nil {
			roleID = &role.ID
		}
		if err := tx.QueryRow(ctx, `INSERT INTO admins (username, password_hash, is_owner, role_id, parent_id, enabled,
				expire_at, pool_bytes, limits, note) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id`,
			in.Username, hash, in.IsOwner, roleID, a.ID, enabled, in.ExpireAt, in.PoolBytes, in.Limits, in.Note).Scan(&id); err != nil {
			return uniqueViolation(err, "username", "an account with this name already exists")
		}
		if _, err := tx.Exec(ctx, "UPDATE admins SET path = $2 WHERE id = $1", id, parent.acct.path+strconv.FormatInt(id, 10)+"/"); err != nil {
			return err
		}
		if in.PoolBytes != nil {
			if err := ledger(ctx, tx, id, "pool_add", *in.PoolBytes, nil, "", a.ID, "initial pool"); err != nil {
				return err
			}
		}
		if charge > 0 {
			if err := chargePool(ctx, tx, a.ID, "sub_allocate", charge, nil, in.Username, a.ID); err != nil {
				return err
			}
		}
		return audit(ctx, tx, a, "admin.create", "admin", id, in.Username, map[string]any{"owner": in.IsOwner, "roleId": in.RoleID, "poolBytes": in.PoolBytes})
	})
	if err != nil {
		return nil, err
	}
	return s.getAdmin(ctx, s.DB, id, false)
}

// AdminPatch changes a panel account. Absent fields stay as they are.
type AdminPatch struct {
	Username *string             `json:"username"`
	Enabled  *bool               `json:"enabled"`
	RoleID   *int64              `json:"roleId"`
	ExpireAt Nullable[time.Time] `json:"expireAt"`
	Limits   *policy.Limits      `json:"limits"`
	Note     *string             `json:"note"`
}

// UpdateAdmin changes an account the actor manages.
func (s *Service) UpdateAdmin(ctx context.Context, a *Actor, id int64, p AdminPatch) (*Admin, error) {
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		t, err := s.getAdmin(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if !a.canManage(t) {
			if t.ID == a.ID {
				return errForbidden("change your own account under My account")
			}
			return errNotFound("account")
		}
		parentEff := policy.Unlimited()
		var parent *Admin
		if t.ParentID != nil {
			pc, err := s.loadContext(ctx, tx, *t.ParentID, false)
			if err != nil {
				return err
			}
			parentEff, parent = pc.eff, pc.acct
		}
		var changes []string
		if p.Username != nil && *p.Username != t.Username {
			if err := policy.ValidateUsername(*p.Username); err != nil {
				return errInvalid("username", "invalid", err.Error())
			}
			if _, err := tx.Exec(ctx, "UPDATE admins SET username = $2 WHERE id = $1", id, *p.Username); err != nil {
				return uniqueViolation(err, "username", "an account with this name already exists")
			}
			changes = append(changes, "username")
		}
		if p.Enabled != nil && *p.Enabled != t.Enabled {
			if _, err := tx.Exec(ctx, "UPDATE admins SET enabled = $2 WHERE id = $1", id, *p.Enabled); err != nil {
				return err
			}
			if !*p.Enabled {
				if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE admin_id = $1", id); err != nil {
					return err
				}
			}
			changes = append(changes, "enabled")
		}
		if p.RoleID != nil && !t.IsOwner && (t.RoleID == nil || *p.RoleID != *t.RoleID) {
			r, err := s.getRole(ctx, tx, *p.RoleID)
			if err != nil {
				return err
			}
			if !a.Owner {
				if err := r.Permissions.WithinOf(a.Perms); err != nil {
					return errInvalid("roleId", "role_above_yours", err.Error())
				}
			}
			if _, err := tx.Exec(ctx, "UPDATE admins SET role_id = $2 WHERE id = $1", id, r.ID); err != nil {
				return err
			}
			changes = append(changes, "role")
		}
		if p.ExpireAt.Set {
			if parent != nil && parent.ExpireAt != nil && !t.IsOwner &&
				(p.ExpireAt.Value == nil || p.ExpireAt.Value.After(*parent.ExpireAt)) {
				return errInvalid("expireAt", "after_parent", "the end date cannot be after the parent account's ("+parent.ExpireAt.Format(time.DateOnly)+")")
			}
			if _, err := tx.Exec(ctx, "UPDATE admins SET expire_at = $2 WHERE id = $1", id, p.ExpireAt.Value); err != nil {
				return err
			}
			changes = append(changes, "expireAt")
		}
		if p.Limits != nil && !t.IsOwner {
			if errs := p.Limits.Validate(); len(errs) > 0 {
				return errFields(errs)
			}
			if errs := policy.ExceedsParent(*p.Limits, parentEff); len(errs) > 0 {
				return errFields(errs)
			}
			if _, err := tx.Exec(ctx, "UPDATE admins SET limits = $2 WHERE id = $1", id, *p.Limits); err != nil {
				return err
			}
			changes = append(changes, "limits")
		}
		if p.Note != nil {
			if _, err := tx.Exec(ctx, "UPDATE admins SET note = $2 WHERE id = $1", id, *p.Note); err != nil {
				return err
			}
			changes = append(changes, "note")
		}
		if len(changes) == 0 {
			return nil
		}
		if _, err := tx.Exec(ctx, "UPDATE admins SET updated_at = now() WHERE id = $1", id); err != nil {
			return err
		}
		return audit(ctx, tx, a, "admin.update", "admin", id, t.Username, map[string]any{"changed": changes})
	})
	if err != nil {
		return nil, err
	}
	return s.getAdmin(ctx, s.DB, id, false)
}

// TopUp adds traffic or days to an account the actor manages. Traffic is
// paid from the parent account's pool when it has one.
type TopUp struct {
	AddBytes  int64 `json:"addBytes"`
	AddDays   int   `json:"addDays"`
	ResetUsed bool  `json:"resetUsed"`
}

// TopUpAdmin applies a TopUp.
func (s *Service) TopUpAdmin(ctx context.Context, a *Actor, id int64, in TopUp) (*Admin, error) {
	if in.AddBytes < 0 || in.AddDays < 0 {
		return nil, errInvalid("addBytes", "negative", "top-ups cannot be negative")
	}
	if in.AddBytes == 0 && in.AddDays == 0 && !in.ResetUsed {
		return nil, errInvalid("addBytes", "empty", "nothing to add")
	}
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		t, err := s.getAdmin(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if !a.canManage(t) || t.IsOwner {
			return errNotFound("account")
		}
		var parent *accountContext
		if t.ParentID != nil {
			if parent, err = s.loadContext(ctx, tx, *t.ParentID, true); err != nil {
				return err
			}
		}
		charge := in.AddBytes
		if in.ResetUsed && t.Pool != nil {
			charge += t.Pool.Used
		}
		if parent != nil && parent.acct.Pool != nil && charge > 0 {
			if !a.Owner {
				if err := parent.requireActive(); err != nil {
					return err
				}
			}
			if err := policy.CheckCharge(parent.acct.Pool, charge); err != nil {
				return errPool(err)
			}
			if err := chargePool(ctx, tx, parent.acct.ID, "sub_allocate", charge, nil, t.Username, a.ID); err != nil {
				return err
			}
		}
		if in.AddBytes > 0 {
			if _, err := tx.Exec(ctx, "UPDATE admins SET pool_bytes = coalesce(pool_bytes, 0) + $2 WHERE id = $1", id, in.AddBytes); err != nil {
				return err
			}
			if err := ledger(ctx, tx, id, "pool_add", in.AddBytes, nil, "", a.ID, ""); err != nil {
				return err
			}
		}
		if in.ResetUsed && t.Pool != nil && t.Pool.Used != 0 {
			if _, err := tx.Exec(ctx, "UPDATE admins SET pool_used_bytes = 0 WHERE id = $1", id); err != nil {
				return err
			}
			if err := ledger(ctx, tx, id, "pool_reset", -t.Pool.Used, nil, "", a.ID, ""); err != nil {
				return err
			}
		}
		if in.AddDays > 0 {
			base := s.now()
			if t.ExpireAt != nil && t.ExpireAt.After(base) {
				base = *t.ExpireAt
			}
			newExpire := base.AddDate(0, 0, in.AddDays)
			if parent != nil && parent.acct.ExpireAt != nil && newExpire.After(*parent.acct.ExpireAt) {
				return errInvalid("addDays", "after_parent", "the end date cannot pass the parent account's ("+parent.acct.ExpireAt.Format(time.DateOnly)+")")
			}
			if _, err := tx.Exec(ctx, "UPDATE admins SET expire_at = $2 WHERE id = $1", id, newExpire); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE admins SET updated_at = now() WHERE id = $1", id); err != nil {
			return err
		}
		return audit(ctx, tx, a, "admin.topup", "admin", id, t.Username, in)
	})
	if err != nil {
		return nil, err
	}
	return s.getAdmin(ctx, s.DB, id, false)
}

// DeleteAdminOptions says what happens to the users of a deleted account.
type DeleteAdminOptions struct {
	MoveUsersTo int64 `json:"moveUsersTo"`
	DeleteUsers bool  `json:"deleteUsers"`
}

// DeleteAdmin deletes an account the actor manages. Its sub-accounts must be
// gone first; its users move to another account or are deleted. Unused pool
// traffic goes back to the parent if the parent's refunds are on.
func (s *Service) DeleteAdmin(ctx context.Context, a *Actor, id int64, opt DeleteAdminOptions) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		t, err := s.getAdmin(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if !a.canManage(t) {
			if t.ID == a.ID {
				return errForbidden("you cannot delete your own account")
			}
			return errNotFound("account")
		}
		if t.IsOwner {
			var owners int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM admins WHERE is_owner").Scan(&owners); err != nil {
				return err
			}
			if owners <= 1 {
				return errConflict("", "last_owner", "the last owner cannot be deleted")
			}
		}
		var children int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM admins WHERE parent_id = $1", id).Scan(&children); err != nil {
			return err
		}
		if children > 0 {
			return errConflict("", "has_sub_accounts", "delete or move its sub-accounts first")
		}
		if t.UserCount > 0 {
			switch {
			case opt.MoveUsersTo != 0:
				dest, err := s.getAdmin(ctx, tx, opt.MoveUsersTo, false)
				if err != nil || dest.ID == id || (dest.ID != a.ID && !a.canManage(dest)) {
					return errInvalid("moveUsersTo", "invalid", "choose an account you manage to receive the users")
				}
				if _, err := tx.Exec(ctx, "UPDATE users SET owner_id = $2, updated_at = now() WHERE owner_id = $1", id, dest.ID); err != nil {
					return err
				}
			case opt.DeleteUsers:
				if a.Scope(policy.UsersDelete) == policy.ScopeNone {
					return errForbidden("you may not delete users")
				}
				if _, err := tx.Exec(ctx, "DELETE FROM users WHERE owner_id = $1", id); err != nil {
					return err
				}
			default:
				return errConflict("", "has_users", "the account owns "+strconv.Itoa(t.UserCount)+" users; move them or delete them")
			}
		}
		if t.ParentID != nil && t.Pool != nil {
			parent, err := s.loadContext(ctx, tx, *t.ParentID, true)
			if err != nil {
				return err
			}
			if left := t.Pool.Remaining(); left > 0 && parent.acct.Pool != nil && parent.eff.RefundsEnabled() {
				if err := chargePool(ctx, tx, parent.acct.ID, "sub_refund", -left, nil, t.Username, a.ID); err != nil {
					return err
				}
			}
		}
		if _, err := tx.Exec(ctx, "DELETE FROM admins WHERE id = $1", id); err != nil {
			return err
		}
		return audit(ctx, tx, a, "admin.delete", "admin", id, t.Username, opt)
	})
}

// SetAdminPassword sets another account's password and signs it out.
func (s *Service) SetAdminPassword(ctx context.Context, a *Actor, id int64, password string) error {
	if err := auth.CheckPasswordStrength(password); err != nil {
		return errInvalid("password", "weak", err.Error())
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		t, err := s.getAdmin(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if !a.canManage(t) {
			return errNotFound("account")
		}
		if _, err := tx.Exec(ctx, "UPDATE admins SET password_hash = $2, updated_at = now() WHERE id = $1", id, hash); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE admin_id = $1", id); err != nil {
			return err
		}
		return audit(ctx, tx, a, "admin.password", "admin", id, t.Username, nil)
	})
}

// ResetAdminTOTP turns off another account's two-factor sign-in.
func (s *Service) ResetAdminTOTP(ctx context.Context, a *Actor, id int64) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		t, err := s.getAdmin(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if !a.canManage(t) {
			return errNotFound("account")
		}
		if err := clearTOTP(ctx, tx, id); err != nil {
			return err
		}
		return audit(ctx, tx, a, "admin.reset-2fa", "admin", id, t.Username, nil)
	})
}

// GetAdmin returns an account the actor can see.
func (s *Service) GetAdmin(ctx context.Context, a *Actor, id int64) (*Admin, error) {
	t, err := s.getAdmin(ctx, s.DB, id, false)
	if err != nil {
		return nil, err
	}
	if !a.canView(t) {
		return nil, errNotFound("account")
	}
	return t, nil
}

// ListAdmins returns the accounts the actor can see, except itself.
func (s *Service) ListAdmins(ctx context.Context, a *Actor, page Page) ([]*Admin, int, error) {
	page = page.norm(100, 500)
	where, args := "a.id <> $1", []any{a.ID}
	view := max(a.Scope(policy.AdminsView), a.Scope(policy.AdminsManage))
	switch {
	case a.Owner || view == policy.ScopeAll:
	case view == policy.ScopeSubtree:
		where += " AND a.path LIKE $2"
		args = append(args, a.Path+"%")
	default:
		return nil, 0, errForbidden("you may not see panel accounts")
	}
	var total int
	if err := s.DB.QueryRow(ctx, "SELECT count(*) FROM admins a WHERE "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, page.Limit, page.Offset)
	rows, err := s.DB.Query(ctx, adminSelect+" WHERE "+where+" ORDER BY a.id LIMIT $"+strconv.Itoa(len(args)-1)+" OFFSET $"+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []*Admin
	for rows.Next() {
		x, err := scanAdmin(rows, s.now())
		if err != nil {
			return nil, 0, err
		}
		out = append(out, x)
	}
	return out, total, rows.Err()
}

// AccountView is an account with its effective limits and usage, for the
// account's own dashboard and for the accounts above it.
type AccountView struct {
	Account     *Admin             `json:"account"`
	Effective   policy.Effective   `json:"effective"`
	Permissions policy.Permissions `json:"permissions"`
	// BlockedBy names the account (itself or above) that stops changes.
	BlockedBy   string `json:"blockedBy,omitempty"`
	ActiveUsers int    `json:"activeUsers"`
	SubAccounts int    `json:"subAccounts"`
}

// AccountOverview returns the view of an account the actor can see.
func (s *Service) AccountOverview(ctx context.Context, a *Actor, id int64) (*AccountView, error) {
	c, err := s.loadContext(ctx, s.DB, id, false)
	if err != nil {
		return nil, err
	}
	if !a.canView(c.acct) {
		return nil, errNotFound("account")
	}
	v := &AccountView{Account: c.acct, Effective: c.eff, Permissions: c.acct.permissions()}
	if b := blockedBy(c.chain); b != nil && !c.acct.IsOwner {
		v.BlockedBy = b.Username
	}
	if err := s.DB.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM users WHERE owner_id = $1 AND status IN ('active', 'on_hold')),
		(SELECT count(*) FROM admins WHERE parent_id = $1)`, id).Scan(&v.ActiveUsers, &v.SubAccounts); err != nil {
		return nil, err
	}
	return v, nil
}

// LedgerEntry is one change to an account's pool or one user it created.
type LedgerEntry struct {
	ID       int64     `json:"id"`
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"`
	Bytes    int64     `json:"bytes"`
	UserID   *int64    `json:"userId,omitempty"`
	Username string    `json:"username,omitempty"`
	ActorID  *int64    `json:"actorId,omitempty"`
	Note     string    `json:"note,omitempty"`
}

// Ledger lists an account's ledger, newest first.
func (s *Service) Ledger(ctx context.Context, a *Actor, id int64, page Page) ([]LedgerEntry, error) {
	t, err := s.getAdmin(ctx, s.DB, id, false)
	if err != nil {
		return nil, err
	}
	if !a.canView(t) {
		return nil, errNotFound("account")
	}
	page = page.norm(100, 1000)
	rows, err := s.DB.Query(ctx, `SELECT id, at, kind, bytes, user_id, username, actor_id, note FROM admin_ledger
		WHERE admin_id = $1 ORDER BY at DESC, id DESC LIMIT $2 OFFSET $3`, id, page.Limit, page.Offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LedgerEntry
	for rows.Next() {
		var e LedgerEntry
		if err := rows.Scan(&e.ID, &e.At, &e.Kind, &e.Bytes, &e.UserID, &e.Username, &e.ActorID, &e.Note); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func ledger(ctx context.Context, q querier, adminID int64, kind string, bytes int64, userID *int64, username string, actorID int64, note string) error {
	var actor *int64
	if actorID != 0 {
		actor = &actorID
	}
	_, err := q.Exec(ctx, `INSERT INTO admin_ledger (admin_id, kind, bytes, user_id, username, actor_id, note)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`, adminID, kind, bytes, userID, username, actor, note)
	return err
}

// chargePool adds charge to an account's used pool traffic (a negative charge
// refunds) and records it. It does nothing for accounts without a pool, apart
// from user creations, which are always recorded for the per-hour limits.
func chargePool(ctx context.Context, q querier, adminID int64, kind string, charge int64, userID *int64, username string, actorID int64) error {
	if charge != 0 {
		tag, err := q.Exec(ctx, `UPDATE admins SET pool_used_bytes = greatest(pool_used_bytes + $2, 0)
			WHERE id = $1 AND pool_bytes IS NOT NULL`, adminID, charge)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			charge = 0
		}
	}
	if charge == 0 && kind != "user_create" {
		return nil
	}
	return ledger(ctx, q, adminID, kind, charge, userID, username, actorID, "")
}
