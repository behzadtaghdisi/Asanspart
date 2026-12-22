// Package core holds the panel's operations: accounts, sign-in, groups,
// plans and users. Every operation takes the Actor doing it, checks its
// permissions and limits with the policy package, and applies the change,
// its pool charges, ledger entries and audit record in one transaction.
package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/behzadtaghdisi/asanspart/internal/auth"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// Service runs the panel's operations.
type Service struct {
	DB  *pgxpool.Pool
	Box *auth.SecretBox
	// Now is the clock; tests replace it.
	Now func() time.Time
	// SessionIdle signs a browser out after this long without activity.
	SessionIdle time.Duration
	// SessionMax is the longest a browser session lasts.
	SessionMax time.Duration
	// Issuer names the panel in authenticator apps.
	Issuer string
	// Calendar decides when traffic-reset periods start.
	Calendar policy.Calendar

	// PanelIPs returns the addresses nodes see the panel connect from; they go
	// into node setup keys.
	PanelIPs func(context.Context) []string

	settings settingsCache
}

// New returns a service with default settings.
func New(db *pgxpool.Pool, box *auth.SecretBox) *Service {
	return &Service{
		DB:          db,
		Box:         box,
		Now:         time.Now,
		SessionIdle: 12 * time.Hour,
		SessionMax:  30 * 24 * time.Hour,
		Issuer:      "Asanspart",
		Calendar:    policy.Calendar{Loc: time.Local, WeekStart: time.Monday},
	}
}

// now returns the time at the database's precision.
func (s *Service) now() time.Time { return s.Now().UTC().Truncate(time.Microsecond) }

// Actor is the panel account performing an operation.
type Actor struct {
	ID       int64
	Username string
	Owner    bool
	Perms    policy.Permissions
	// Path is the account's place in the tree, such as "/1/5/".
	Path string
	// Via is "session", "token" or "cli".
	Via       string
	IP        string
	SessionID int64
	TokenID   int64
}

// RequireOwnerSession allows only an owner who is signed in to the panel.
// API tokens are refused even when an owner made them: what this guards
// (backups with the panel's secret key, restores, replacing the program)
// would hand the whole server to whoever finds a bot's token.
func (a *Actor) RequireOwnerSession() error {
	if !a.Owner {
		return errForbidden("only the owner may do this")
	}
	if a.Via == "token" {
		return errForbidden("API tokens may not do this; sign in to the panel")
	}
	return nil
}

// Scope returns the scope the actor has for a permission.
func (a *Actor) Scope(p policy.Permission) policy.Scope { return a.Perms.Scope(p) }

// reaches reports whether a permission covers an object owned by the account
// with ownerID and ownerPath.
func (a *Actor) reaches(p policy.Permission, ownerID int64, ownerPath string) bool {
	switch a.Scope(p) {
	case policy.ScopeAll:
		return true
	case policy.ScopeSubtree:
		return strings.HasPrefix(ownerPath, a.Path)
	case policy.ScopeOwn:
		return ownerID == a.ID
	}
	return false
}

// Kind classifies errors for the API layer.
type Kind int

const (
	KindInvalid Kind = iota + 1
	KindUnauthorized
	KindForbidden
	KindNotFound
	KindConflict
	// KindLimit is a refusal by a limit, a pool or a lockout.
	KindLimit
)

// Error is an error the API shows to the admin.
type Error struct {
	Kind    Kind                `json:"-"`
	Code    string              `json:"code"`
	Field   string              `json:"field,omitempty"`
	Message string              `json:"error"`
	Fields  []policy.FieldError `json:"fields,omitempty"`
	Params  map[string]any      `json:"params,omitempty"`
}

func (e *Error) Error() string {
	if e.Field != "" {
		return e.Field + ": " + e.Message
	}
	return e.Message
}

// KindOf returns the kind of err, or 0 for unexpected errors.
func KindOf(err error) Kind {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return 0
}

func errInvalid(field, code, msg string) *Error {
	return &Error{Kind: KindInvalid, Field: field, Code: code, Message: msg}
}

func errFields(fields []policy.FieldError) *Error {
	e := &Error{Kind: KindInvalid, Code: "invalid", Message: fields[0].Message, Field: fields[0].Field, Fields: fields}
	return e
}

func errUnauthorized(code, msg string) *Error {
	return &Error{Kind: KindUnauthorized, Code: code, Message: msg}
}

func errForbidden(msg string) *Error {
	return &Error{Kind: KindForbidden, Code: "forbidden", Message: msg}
}

func errNotFound(what string) *Error {
	return &Error{Kind: KindNotFound, Code: "not_found", Message: what + " not found"}
}

func errConflict(field, code, msg string) *Error {
	return &Error{Kind: KindConflict, Field: field, Code: code, Message: msg}
}

func errLimit(code, msg string) *Error {
	return &Error{Kind: KindLimit, Code: code, Message: msg}
}

func errPool(err error) error {
	var ip *policy.InsufficientPool
	if errors.As(err, &ip) {
		return &Error{Kind: KindLimit, Code: "pool_insufficient", Message: ip.Error(),
			Params: map[string]any{"needBytes": ip.Need, "leftBytes": ip.Left}}
	}
	return err
}

// uniqueViolation turns a duplicate key into a conflict on field.
func uniqueViolation(err error, field, msg string) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return errConflict(field, "exists", msg)
	}
	return err
}

// querier is satisfied by the pool and by transactions.
type querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (s *Service) inTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.DB, fn)
}

// Nullable is a JSON field that can be absent, null or a value. It lets
// PATCH-style updates clear a field by sending null.
type Nullable[T any] struct {
	Set   bool
	Value *T
}

// UnmarshalJSON records that the field was present.
func (n *Nullable[T]) UnmarshalJSON(b []byte) error {
	n.Set = true
	if string(b) == "null" {
		n.Value = nil
		return nil
	}
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	n.Value = &v
	return nil
}

// MarshalJSON writes the value or null.
func (n Nullable[T]) MarshalJSON() ([]byte, error) {
	if n.Value == nil {
		return []byte("null"), nil
	}
	return json.Marshal(n.Value)
}

// Page is a window into a list.
type Page struct {
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}

func (p Page) norm(def, maxLimit int) Page {
	if p.Limit <= 0 {
		p.Limit = def
	}
	if p.Limit > maxLimit {
		p.Limit = maxLimit
	}
	if p.Offset < 0 {
		p.Offset = 0
	}
	return p
}

// pathIDs turns "/1/5/9/" into [1 5 9].
func pathIDs(path string) []int64 {
	var out []int64
	for _, part := range strings.Split(strings.Trim(path, "/"), "/") {
		if id, err := strconv.ParseInt(part, 10, 64); err == nil {
			out = append(out, id)
		}
	}
	return out
}

// audit records an action. details may be nil.
func audit(ctx context.Context, q querier, a *Actor, action, targetType string, targetID any, targetName string, details any) error {
	var adminID *int64
	name, ip, via := "system", "", "cli"
	if a != nil {
		if a.ID != 0 {
			adminID = &a.ID
		}
		name, ip, via = a.Username, a.IP, a.Via
	}
	if details == nil {
		details = map[string]any{}
	}
	id := ""
	if targetID != nil {
		id = fmt.Sprint(targetID)
	}
	_, err := q.Exec(ctx, `INSERT INTO audit_log (admin_id, admin_name, action, target_type, target_id, target_name, details, ip, via)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, adminID, name, action, targetType, id, targetName, details, ip, via)
	return err
}

// Invalid returns an error the API shows to the user as a bad request.
func Invalid(field, code, msg string) *Error { return errInvalid(field, code, msg) }

// Forbidden returns an error the API shows as forbidden.
func Forbidden(msg string) *Error { return errForbidden(msg) }
