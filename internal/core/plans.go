package core

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// Plan is a ready-made set of user settings, also called a template.
type Plan struct {
	ID                int64     `json:"id"`
	Name              string    `json:"name"`
	TrafficLimitBytes int64     `json:"trafficLimitBytes"`
	DurationDays      int       `json:"durationDays"`
	StartOnFirstUse   bool      `json:"startOnFirstUse"`
	DeviceLimit       int       `json:"deviceLimit"`
	IPLimit           int       `json:"ipLimit"`
	SpeedDownMbps     int       `json:"speedDownMbps"`
	SpeedUpMbps       int       `json:"speedUpMbps"`
	ResetStrategy     string    `json:"resetStrategy"`
	ResetIntervalDays int       `json:"resetIntervalDays,omitempty"`
	GroupIDs          []int64   `json:"groupIds"`
	SortOrder         int       `json:"sortOrder"`
	Available         bool      `json:"available"`
	Note              string    `json:"note"`
	UserCount         int       `json:"userCount"`
	CreatedAt         time.Time `json:"createdAt"`
}

const planSelect = `SELECT p.id, p.name, p.traffic_limit_bytes, p.duration_days, p.start_on_first_use, p.device_limit,
	p.ip_limit, p.speed_down_mbps, p.speed_up_mbps, p.reset_strategy, p.reset_interval_days, p.group_ids,
	p.sort_order, p.available, p.note, p.created_at,
	(SELECT count(*) FROM users u WHERE u.plan_id = p.id) FROM plans p`

func scanPlan(row pgx.Row) (*Plan, error) {
	var p Plan
	err := row.Scan(&p.ID, &p.Name, &p.TrafficLimitBytes, &p.DurationDays, &p.StartOnFirstUse, &p.DeviceLimit,
		&p.IPLimit, &p.SpeedDownMbps, &p.SpeedUpMbps, &p.ResetStrategy, &p.ResetIntervalDays, &p.GroupIDs,
		&p.SortOrder, &p.Available, &p.Note, &p.CreatedAt, &p.UserCount)
	if p.GroupIDs == nil {
		p.GroupIDs = []int64{}
	}
	return &p, err
}

func (s *Service) getPlan(ctx context.Context, q querier, id int64) (*Plan, error) {
	p, err := scanPlan(q.QueryRow(ctx, planSelect+" WHERE p.id = $1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("plan")
	}
	return p, err
}

// ListPlans returns the plans the actor may use: all for managers, and for
// others the available plans their limits allow.
func (s *Service) ListPlans(ctx context.Context, a *Actor) ([]*Plan, error) {
	manage := a.Scope(policy.PlansManage) != policy.ScopeNone
	if !manage && a.Scope(policy.PlansView) == policy.ScopeNone {
		return nil, errForbidden("you may not see plans")
	}
	var allowed *policy.IDSet
	if !manage {
		eff, err := s.effectiveOf(ctx, s.DB, a)
		if err != nil {
			return nil, err
		}
		allowed = eff.Plans
	}
	rows, err := s.DB.Query(ctx, planSelect+" ORDER BY p.sort_order, p.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Plan
	for rows.Next() {
		p, err := scanPlan(rows)
		if err != nil {
			return nil, err
		}
		if manage || (p.Available && (allowed == nil || allowed.Has(p.ID))) {
			out = append(out, p)
		}
	}
	return out, rows.Err()
}

// PlanInput creates or replaces a plan.
type PlanInput struct {
	Name              string  `json:"name"`
	TrafficLimitBytes int64   `json:"trafficLimitBytes"`
	DurationDays      int     `json:"durationDays"`
	StartOnFirstUse   bool    `json:"startOnFirstUse"`
	DeviceLimit       int     `json:"deviceLimit"`
	IPLimit           int     `json:"ipLimit"`
	SpeedDownMbps     int     `json:"speedDownMbps"`
	SpeedUpMbps       int     `json:"speedUpMbps"`
	ResetStrategy     string  `json:"resetStrategy"`
	ResetIntervalDays int     `json:"resetIntervalDays"`
	GroupIDs          []int64 `json:"groupIds"`
	SortOrder         int     `json:"sortOrder"`
	Available         *bool   `json:"available"`
	Note              string  `json:"note"`
}

func (in *PlanInput) validate(ctx context.Context, q querier) error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 64 {
		return errInvalid("name", "invalid", "the name must have 1 to 64 characters")
	}
	if in.ResetStrategy == "" {
		in.ResetStrategy = policy.ResetNever
	}
	if err := policy.ValidateReset(in.ResetStrategy, in.ResetIntervalDays); err != nil {
		return errInvalid("resetStrategy", "invalid", err.Error())
	}
	if in.TrafficLimitBytes < 0 || in.DurationDays < 0 || in.DeviceLimit < 0 || in.IPLimit < 0 || in.SpeedDownMbps < 0 || in.SpeedUpMbps < 0 {
		return errInvalid("", "negative", "values cannot be negative")
	}
	if in.StartOnFirstUse && in.DurationDays == 0 {
		return errInvalid("durationDays", "required", "starting at first connection needs a number of days")
	}
	in.GroupIDs = uniqueIDs(in.GroupIDs)
	if in.GroupIDs == nil {
		in.GroupIDs = []int64{}
	}
	return checkGroupsExist(ctx, q, in.GroupIDs)
}

// CreatePlan adds a plan.
func (s *Service) CreatePlan(ctx context.Context, a *Actor, in PlanInput) (*Plan, error) {
	if a.Scope(policy.PlansManage) == policy.ScopeNone {
		return nil, errForbidden("you may not manage plans")
	}
	if err := in.validate(ctx, s.DB); err != nil {
		return nil, err
	}
	available := in.Available == nil || *in.Available
	var id int64
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO plans (name, traffic_limit_bytes, duration_days, start_on_first_use, device_limit,
			ip_limit, speed_down_mbps, speed_up_mbps, reset_strategy, reset_interval_days, group_ids, sort_order, available, note)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING id`,
			in.Name, in.TrafficLimitBytes, in.DurationDays, in.StartOnFirstUse, in.DeviceLimit, in.IPLimit, in.SpeedDownMbps,
			in.SpeedUpMbps, in.ResetStrategy, in.ResetIntervalDays, in.GroupIDs, in.SortOrder, available, in.Note).Scan(&id); err != nil {
			return uniqueViolation(err, "name", "a plan with this name already exists")
		}
		return audit(ctx, tx, a, "plan.create", "plan", id, in.Name, nil)
	})
	if err != nil {
		return nil, err
	}
	return s.getPlan(ctx, s.DB, id)
}

// UpdatePlan replaces a plan. Users made from it keep their settings.
func (s *Service) UpdatePlan(ctx context.Context, a *Actor, id int64, in PlanInput) (*Plan, error) {
	if a.Scope(policy.PlansManage) == policy.ScopeNone {
		return nil, errForbidden("you may not manage plans")
	}
	if err := in.validate(ctx, s.DB); err != nil {
		return nil, err
	}
	available := in.Available == nil || *in.Available
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE plans SET name = $2, traffic_limit_bytes = $3, duration_days = $4, start_on_first_use = $5,
			device_limit = $6, ip_limit = $7, speed_down_mbps = $8, speed_up_mbps = $9, reset_strategy = $10,
			reset_interval_days = $11, group_ids = $12, sort_order = $13, available = $14, note = $15, updated_at = now() WHERE id = $1`,
			id, in.Name, in.TrafficLimitBytes, in.DurationDays, in.StartOnFirstUse, in.DeviceLimit, in.IPLimit, in.SpeedDownMbps,
			in.SpeedUpMbps, in.ResetStrategy, in.ResetIntervalDays, in.GroupIDs, in.SortOrder, available, in.Note)
		if err != nil {
			return uniqueViolation(err, "name", "a plan with this name already exists")
		}
		if tag.RowsAffected() == 0 {
			return errNotFound("plan")
		}
		return audit(ctx, tx, a, "plan.update", "plan", id, in.Name, nil)
	})
	if err != nil {
		return nil, err
	}
	return s.getPlan(ctx, s.DB, id)
}

// DeletePlan removes a plan. Users made from it keep their settings.
func (s *Service) DeletePlan(ctx context.Context, a *Actor, id int64) error {
	if a.Scope(policy.PlansManage) == policy.ScopeNone {
		return errForbidden("you may not manage plans")
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(ctx, "DELETE FROM plans WHERE id = $1 RETURNING name", id).Scan(&name); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errNotFound("plan")
			}
			return err
		}
		return audit(ctx, tx, a, "plan.delete", "plan", id, name, nil)
	})
}
