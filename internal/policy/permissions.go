// Package policy decides what a panel account may do: its permissions, the
// limits a reseller works within, and how its traffic pool is charged. It is
// pure logic; the core package loads the data and applies the decisions.
package policy

import (
	"encoding/json"
	"fmt"
	"sort"
)

// Scope is how far a permission reaches.
type Scope int

const (
	// ScopeNone grants nothing.
	ScopeNone Scope = iota
	// ScopeOwn covers what the account itself owns.
	ScopeOwn
	// ScopeSubtree covers the account and every account below it.
	ScopeSubtree
	// ScopeAll covers everything in the panel.
	ScopeAll
)

var scopeNames = []string{"none", "own", "subtree", "all"}

func (s Scope) String() string {
	if s < 0 || int(s) >= len(scopeNames) {
		return "invalid"
	}
	return scopeNames[s]
}

// MarshalJSON writes the scope as its name.
func (s Scope) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// UnmarshalJSON reads a scope name.
func (s *Scope) UnmarshalJSON(b []byte) error {
	var name string
	if err := json.Unmarshal(b, &name); err != nil {
		return err
	}
	for i, n := range scopeNames {
		if n == name {
			*s = Scope(i)
			return nil
		}
	}
	return fmt.Errorf("unknown scope %q", name)
}

// Permission names one action on one kind of object.
type Permission string

const (
	UsersView       Permission = "users.view"
	UsersCreate     Permission = "users.create"
	UsersEdit       Permission = "users.edit"
	UsersDelete     Permission = "users.delete"
	UsersReset      Permission = "users.reset"
	UsersDisconnect Permission = "users.disconnect"
	UsersRevoke     Permission = "users.revoke"
	UsersBulk       Permission = "users.bulk"
	UsersViewIPs    Permission = "users.ips"
	GroupsView      Permission = "groups.view"
	GroupsManage    Permission = "groups.manage"
	PlansView       Permission = "plans.view"
	PlansManage     Permission = "plans.manage"
	AdminsView      Permission = "admins.view"
	AdminsManage    Permission = "admins.manage"
	NodesView       Permission = "nodes.view"
	NodesManage     Permission = "nodes.manage"
	InboundsView    Permission = "inbounds.view"
	InboundsManage  Permission = "inbounds.manage"
	OutboundsManage Permission = "outbounds.manage"
	TunnelsManage   Permission = "tunnels.manage"
	AuditView       Permission = "audit.view"
	WebhooksManage  Permission = "webhooks.manage"
	APITokens       Permission = "api.tokens"
)

// permissionScopes lists the scopes each permission can take. Objects that
// belong to nobody in particular, such as groups or nodes, are all or nothing.
var permissionScopes = map[Permission][]Scope{
	UsersView:       {ScopeNone, ScopeOwn, ScopeSubtree, ScopeAll},
	UsersCreate:     {ScopeNone, ScopeOwn, ScopeSubtree, ScopeAll},
	UsersEdit:       {ScopeNone, ScopeOwn, ScopeSubtree, ScopeAll},
	UsersDelete:     {ScopeNone, ScopeOwn, ScopeSubtree, ScopeAll},
	UsersReset:      {ScopeNone, ScopeOwn, ScopeSubtree, ScopeAll},
	UsersDisconnect: {ScopeNone, ScopeOwn, ScopeSubtree, ScopeAll},
	UsersRevoke:     {ScopeNone, ScopeOwn, ScopeSubtree, ScopeAll},
	UsersBulk:       {ScopeNone, ScopeOwn, ScopeSubtree, ScopeAll},
	UsersViewIPs:    {ScopeNone, ScopeOwn, ScopeSubtree, ScopeAll},
	GroupsView:      {ScopeNone, ScopeAll},
	GroupsManage:    {ScopeNone, ScopeAll},
	PlansView:       {ScopeNone, ScopeAll},
	PlansManage:     {ScopeNone, ScopeAll},
	AdminsView:      {ScopeNone, ScopeSubtree, ScopeAll},
	AdminsManage:    {ScopeNone, ScopeSubtree, ScopeAll},
	NodesView:       {ScopeNone, ScopeAll},
	NodesManage:     {ScopeNone, ScopeAll},
	InboundsView:    {ScopeNone, ScopeAll},
	InboundsManage:  {ScopeNone, ScopeAll},
	OutboundsManage: {ScopeNone, ScopeAll},
	TunnelsManage:   {ScopeNone, ScopeAll},
	AuditView:       {ScopeNone, ScopeOwn, ScopeSubtree, ScopeAll},
	WebhooksManage:  {ScopeNone, ScopeOwn, ScopeAll},
	APITokens:       {ScopeNone, ScopeOwn},
}

// AllPermissions returns every permission in a stable order.
func AllPermissions() []Permission {
	out := make([]Permission, 0, len(permissionScopes))
	for p := range permissionScopes {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// ScopesFor returns the scopes a permission can take.
func ScopesFor(p Permission) []Scope { return permissionScopes[p] }

// Permissions maps permissions to scopes. A missing permission is ScopeNone.
type Permissions map[Permission]Scope

// Scope returns the scope granted for p.
func (ps Permissions) Scope(p Permission) Scope { return ps[p] }

// Validate rejects unknown permissions and scopes a permission cannot take.
func (ps Permissions) Validate() error {
	for p, s := range ps {
		allowed, ok := permissionScopes[p]
		if !ok {
			return fmt.Errorf("unknown permission %q", p)
		}
		valid := false
		for _, a := range allowed {
			if a == s {
				valid = true
			}
		}
		if !valid {
			return fmt.Errorf("permission %s cannot have scope %s", p, s)
		}
	}
	return nil
}

// WithinOf reports the first permission where ps grants more than parent.
// An account can only give a sub-account a role within its own.
func (ps Permissions) WithinOf(parent Permissions) error {
	for _, p := range AllPermissions() {
		if ps.Scope(p) > parent.Scope(p) {
			return fmt.Errorf("permission %s: %s is more than your own %s", p, ps.Scope(p), parent.Scope(p))
		}
	}
	return nil
}

// Intersect returns the permissions both sets grant, at the smaller scope.
// API tokens with chosen scopes use it.
func (ps Permissions) Intersect(other Permissions) Permissions {
	out := Permissions{}
	for p, s := range ps {
		if o := other.Scope(p); o < s {
			s = o
		}
		if s > ScopeNone {
			out[p] = s
		}
	}
	return out
}

// OwnerPermissions grants everything.
func OwnerPermissions() Permissions {
	out := Permissions{}
	for p, scopes := range permissionScopes {
		out[p] = scopes[len(scopes)-1]
	}
	return out
}

// Built-in roles. They cannot be edited; owners duplicate them to make their own.
const (
	RoleAdmin    = "admin"
	RoleReseller = "reseller"
)

// BuiltinRole is a role the panel creates on its own.
type BuiltinRole struct {
	Name        string
	Permissions Permissions
	Limits      Limits
}

// BuiltinRoles returns the admin and reseller roles.
func BuiltinRoles() []BuiltinRole {
	admin := OwnerPermissions()
	admin[APITokens] = ScopeOwn

	reseller := Permissions{
		UsersView: ScopeSubtree, UsersCreate: ScopeOwn, UsersEdit: ScopeSubtree,
		UsersDelete: ScopeSubtree, UsersReset: ScopeSubtree, UsersDisconnect: ScopeSubtree,
		UsersRevoke: ScopeSubtree, UsersBulk: ScopeSubtree, UsersViewIPs: ScopeSubtree,
		GroupsView: ScopeAll, PlansView: ScopeAll,
		AdminsView: ScopeSubtree, AdminsManage: ScopeSubtree,
		AuditView: ScopeSubtree, WebhooksManage: ScopeOwn, APITokens: ScopeOwn,
	}
	zero := 0
	none := IDSet{}
	no := false
	alloc := PoolAllocation
	block := ExhaustBlockNew
	resellerLimits := Limits{
		PoolMode:              &alloc,
		OnExhaustion:          &block,
		MaxSubAccounts:        &zero,
		MaxSubLevels:          ptr(1),
		Groups:                &none,
		RequireGroup:          ptr(true),
		AllowUnlimitedTraffic: &no,
		AllowUnlimitedDays:    &no,
	}
	return []BuiltinRole{
		{Name: RoleAdmin, Permissions: admin},
		{Name: RoleReseller, Permissions: reseller, Limits: resellerLimits},
	}
}

func ptr[T any](v T) *T { return &v }
