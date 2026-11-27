package core

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// AuditEntry is one recorded action.
type AuditEntry struct {
	ID         int64           `json:"id"`
	At         time.Time       `json:"at"`
	AdminID    *int64          `json:"adminId,omitempty"`
	AdminName  string          `json:"adminName"`
	Action     string          `json:"action"`
	TargetType string          `json:"targetType,omitempty"`
	TargetID   string          `json:"targetId,omitempty"`
	TargetName string          `json:"targetName,omitempty"`
	Details    json.RawMessage `json:"details,omitempty"`
	IP         string          `json:"ip,omitempty"`
	Via        string          `json:"via,omitempty"`
}

// AuditFilter narrows ListAudit.
type AuditFilter struct {
	AdminID int64  `json:"adminId"`
	Action  string `json:"action"`
	// Before returns entries older than this id, for paging back.
	Before int64 `json:"before"`
	Limit  int   `json:"limit"`
}

// ListAudit returns recorded actions the actor may see, newest first: its own,
// its subtree's or everyone's, depending on its audit.view scope.
func (s *Service) ListAudit(ctx context.Context, a *Actor, f AuditFilter) ([]AuditEntry, error) {
	var conds []string
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	switch a.Scope(policy.AuditView) {
	case policy.ScopeAll:
	case policy.ScopeSubtree:
		conds = append(conds, "l.admin_id IN (SELECT id FROM admins WHERE path LIKE "+arg(a.Path+"%")+")")
	case policy.ScopeOwn:
		conds = append(conds, "l.admin_id = "+arg(a.ID))
	default:
		return nil, errForbidden("you may not see the activity log")
	}
	if f.AdminID != 0 {
		conds = append(conds, "l.admin_id = "+arg(f.AdminID))
	}
	if f.Action != "" {
		conds = append(conds, "l.action LIKE "+arg(strings.ReplaceAll(f.Action, "%", "")+"%"))
	}
	if f.Before > 0 {
		conds = append(conds, "l.id < "+arg(f.Before))
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	rows, err := s.DB.Query(ctx, `SELECT l.id, l.at, l.admin_id, l.admin_name, l.action, l.target_type, l.target_id,
		l.target_name, l.details, l.ip, l.via FROM audit_log l`+where+" ORDER BY l.id DESC LIMIT "+arg(limit), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.At, &e.AdminID, &e.AdminName, &e.Action, &e.TargetType, &e.TargetID,
			&e.TargetName, &e.Details, &e.IP, &e.Via); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
