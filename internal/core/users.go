package core

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/behzadtaghdisi/asanspart/internal/auth"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// User is a person or device that connects to the VPN.
type User struct {
	ID                int64             `json:"id"`
	Username          string            `json:"username"`
	OwnerID           int64             `json:"ownerId"`
	OwnerName         string            `json:"ownerName"`
	Enabled           bool              `json:"enabled"`
	Status            policy.UserStatus `json:"status"`
	SubToken          string            `json:"subToken"`
	VlessUUID         string            `json:"vlessUuid"`
	TrojanPassword    string            `json:"trojanPassword"`
	SSPassword        string            `json:"ssPassword"`
	TrafficLimitBytes int64             `json:"trafficLimitBytes"`
	TrafficUsedBytes  int64             `json:"trafficUsedBytes"`
	LifetimeUsedBytes int64             `json:"lifetimeUsedBytes"`
	ResetStrategy     string            `json:"resetStrategy"`
	ResetIntervalDays int               `json:"resetIntervalDays,omitempty"`
	LastResetAt       *time.Time        `json:"lastResetAt,omitempty"`
	ExpireAt          *time.Time        `json:"expireAt,omitempty"`
	HoldDays          int               `json:"holdDays,omitempty"`
	FirstUsedAt       *time.Time        `json:"firstUsedAt,omitempty"`
	DeviceLimit       int               `json:"deviceLimit"`
	IPLimit           int               `json:"ipLimit"`
	SpeedDownMbps     int               `json:"speedDownMbps"`
	SpeedUpMbps       int               `json:"speedUpMbps"`
	PlanID            *int64            `json:"planId,omitempty"`
	NextPlanID        *int64            `json:"nextPlanId,omitempty"`
	NextPlan          *CustomPlan       `json:"nextPlan,omitempty"`
	AllocatedBytes    int64             `json:"allocatedBytes"`
	ResetCount        int               `json:"resetCount"`
	Note              string            `json:"note"`
	Tags              []string          `json:"tags"`
	TelegramID        *int64            `json:"telegramId,omitempty"`
	Email             string            `json:"email"`
	NextResetAt       *time.Time        `json:"nextResetAt,omitempty"`
	SubRevokedAt      *time.Time        `json:"subRevokedAt,omitempty"`
	LastOnlineAt      *time.Time        `json:"lastOnlineAt,omitempty"`
	// IPLimitHits counts connections nodes refused because the user was
	// already connected from as many addresses as allowed.
	IPLimitHits  int64      `json:"ipLimitHits"`
	IPLimitHitAt *time.Time `json:"ipLimitHitAt,omitempty"`
	// SubscriptionURL is the user's full subscription link; the API fills
	// it in, since it depends on the address the panel is reached at.
	SubscriptionURL string    `json:"subscriptionUrl,omitempty"`
	CreatedAt       time.Time `json:"createdAt"`
	UpdatedAt       time.Time `json:"updatedAt"`
	GroupIDs        []int64   `json:"groupIds"`

	ownerPath string
}

const userSelect = `SELECT u.id, u.username, u.owner_id, o.username, o.path, u.enabled, u.status, u.sub_token,
	u.vless_uuid::text, u.trojan_password, u.ss_password, u.traffic_limit_bytes, u.traffic_used_bytes,
	u.lifetime_used_bytes, u.reset_strategy, u.reset_interval_days, u.last_reset_at, u.expire_at, u.hold_days,
	u.first_used_at, u.device_limit, u.ip_limit, u.speed_down_mbps, u.speed_up_mbps, u.plan_id, u.next_plan_id,
	u.allocated_bytes, u.reset_count, u.note, u.tags, u.telegram_id, u.email, u.sub_revoked_at, u.last_online_at,
	u.ip_limit_hits, u.ip_limit_hit_at, u.created_at, u.updated_at, u.next_plan,
	array(SELECT ug.group_id FROM user_groups ug WHERE ug.user_id = u.id ORDER BY ug.group_id)
	FROM users u JOIN admins o ON o.id = u.owner_id`

func scanUser(row pgx.Row) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Username, &u.OwnerID, &u.OwnerName, &u.ownerPath, &u.Enabled, &u.Status, &u.SubToken,
		&u.VlessUUID, &u.TrojanPassword, &u.SSPassword, &u.TrafficLimitBytes, &u.TrafficUsedBytes,
		&u.LifetimeUsedBytes, &u.ResetStrategy, &u.ResetIntervalDays, &u.LastResetAt, &u.ExpireAt, &u.HoldDays,
		&u.FirstUsedAt, &u.DeviceLimit, &u.IPLimit, &u.SpeedDownMbps, &u.SpeedUpMbps, &u.PlanID, &u.NextPlanID,
		&u.AllocatedBytes, &u.ResetCount, &u.Note, &u.Tags, &u.TelegramID, &u.Email, &u.SubRevokedAt, &u.LastOnlineAt,
		&u.IPLimitHits, &u.IPLimitHitAt, &u.CreatedAt, &u.UpdatedAt, &u.NextPlan, &u.GroupIDs)
	if u.Tags == nil {
		u.Tags = []string{}
	}
	if u.GroupIDs == nil {
		u.GroupIDs = []int64{}
	}
	return &u, err
}

func (u *User) state() policy.UserState {
	return policy.UserState{Enabled: u.Enabled, HoldDays: u.HoldDays, FirstUsedAt: u.FirstUsedAt, ExpireAt: u.ExpireAt,
		TrafficLimit: u.TrafficLimitBytes, TrafficUsed: u.TrafficUsedBytes}
}

// onHold reports whether the user's days have not started yet.
func (u *User) onHold() bool { return u.HoldDays > 0 && u.FirstUsedAt == nil }

// daysLeft is the user's remaining days for limit checks: the hold days while
// on hold, 0 for no end date, and at least 1 otherwise.
func (u *User) daysLeft(now time.Time) int {
	switch {
	case u.onHold():
		return u.HoldDays
	case u.ExpireAt == nil:
		return 0
	}
	return max(int(math.Ceil(u.ExpireAt.Sub(now).Hours()/24)), 1)
}

func (u *User) params(now time.Time) policy.UserParams {
	p := policy.UserParams{Username: u.Username, TrafficBytes: u.TrafficLimitBytes, Days: u.daysLeft(now), OnHold: u.onHold(),
		Devices: u.DeviceLimit, IPs: u.IPLimit, SpeedDownMbps: u.SpeedDownMbps, SpeedUpMbps: u.SpeedUpMbps, GroupIDs: u.GroupIDs}
	if u.PlanID != nil {
		p.PlanID = *u.PlanID
	}
	return p
}

func (s *Service) getUser(ctx context.Context, q querier, id int64, lock bool) (*User, error) {
	sql := userSelect + " WHERE u.id = $1"
	if lock {
		sql += " FOR UPDATE OF u"
	}
	u, err := scanUser(q.QueryRow(ctx, sql, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("user")
	}
	if err == nil {
		s.decorate(u)
	}
	return u, err
}

// decorate fills in fields computed at read time.
func (s *Service) decorate(u *User) {
	anchor := u.CreatedAt
	if u.FirstUsedAt != nil {
		anchor = *u.FirstUsedAt
	}
	if _, next := s.Calendar.Period(u.ResetStrategy, u.ResetIntervalDays, anchor, s.now()); !next.IsZero() {
		u.NextResetAt = &next
	}
}

// UserInput creates a user. With a plan, the plan's settings replace the
// plan-related fields.
type UserInput struct {
	Username          string  `json:"username"`
	OwnerID           int64   `json:"ownerId"`
	PlanID            int64   `json:"planId"`
	TrafficLimitBytes int64   `json:"trafficLimitBytes"`
	Days              int     `json:"days"`
	OnHold            bool    `json:"onHold"`
	DeviceLimit       int     `json:"deviceLimit"`
	IPLimit           int     `json:"ipLimit"`
	SpeedDownMbps     int     `json:"speedDownMbps"`
	SpeedUpMbps       int     `json:"speedUpMbps"`
	ResetStrategy     string  `json:"resetStrategy"`
	ResetIntervalDays int     `json:"resetIntervalDays"`
	GroupIDs          []int64 `json:"groupIds"`
	NextPlanID        *int64  `json:"nextPlanId"`
	// NextPlan is a next plan given by hand instead of NextPlanID.
	NextPlan   *CustomPlan `json:"nextPlan"`
	Note       string      `json:"note"`
	Tags       []string    `json:"tags"`
	TelegramID *int64      `json:"telegramId"`
	Email      string      `json:"email"`
	Enabled    *bool       `json:"enabled"`

	// Credentials, for imports from other panels. Only accounts that see all
	// users may set them; empty ones are generated.
	SubToken       string `json:"subToken"`
	VlessUUID      string `json:"vlessUuid"`
	TrojanPassword string `json:"trojanPassword"`
	SSPassword     string `json:"ssPassword"`
}

// BatchInput creates several users that share one set of settings.
type BatchInput struct {
	UserInput
	Prefix string `json:"prefix"`
	First  int    `json:"first"`
	Count  int    `json:"count"`
}

// maxBatch is the most users one batch may create.
const maxBatch = 500

// CreateUser creates one user.
func (s *Service) CreateUser(ctx context.Context, a *Actor, in UserInput) (*User, error) {
	ids, err := s.createUsers(ctx, a, []UserInput{in}, "user.create")
	if err != nil {
		return nil, err
	}
	return s.getUser(ctx, s.DB, ids[0], false)
}

// CreateUsers creates users named prefix+number with shared settings, all or
// none.
func (s *Service) CreateUsers(ctx context.Context, a *Actor, in BatchInput) ([]*User, error) {
	if a.Scope(policy.UsersBulk) == policy.ScopeNone && !a.Owner {
		return nil, errForbidden("you may not create users in bulk")
	}
	if in.Count < 1 || in.Count > maxBatch {
		return nil, errInvalid("count", "invalid", fmt.Sprintf("create 1 to %d users at once", maxBatch))
	}
	if in.First < 0 {
		return nil, errInvalid("first", "negative", "cannot be negative")
	}
	if in.SubToken != "" || in.VlessUUID != "" || in.TrojanPassword != "" || in.SSPassword != "" {
		return nil, errInvalid("subToken", "not_allowed", "credentials cannot be shared by several users")
	}
	width := len(strconv.Itoa(in.First + in.Count - 1))
	width = max(width, 2)
	ins := make([]UserInput, in.Count)
	for i := range ins {
		x := in.UserInput
		x.Username = fmt.Sprintf("%s%0*d", in.Prefix, width, in.First+i)
		ins[i] = x
	}
	ids, err := s.createUsers(ctx, a, ins, "user.bulk-create")
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.Query(ctx, userSelect+" WHERE u.id = ANY($1) ORDER BY u.id", ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		s.decorate(u)
		out = append(out, u)
	}
	return out, rows.Err()
}

var subTokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{6,64}$`)

func (s *Service) createUsers(ctx context.Context, a *Actor, ins []UserInput, action string) ([]int64, error) {
	if a.Scope(policy.UsersCreate) == policy.ScopeNone {
		return nil, errForbidden("you may not create users")
	}
	var ids []int64
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		actorCtx, err := s.loadContext(ctx, tx, a.ID, false)
		if err != nil {
			return err
		}
		if err := actorCtx.requireActive(); err != nil {
			return err
		}
		eff := actorCtx.eff
		if a.Owner {
			eff = policy.Unlimited()
		}
		defaultGroup, err := s.defaultGroupID(ctx, tx)
		if err != nil {
			return err
		}
		owners := map[int64]*accountContext{}
		now := s.now()

		for _, in := range ins {
			ownerID := in.OwnerID
			if ownerID == 0 {
				ownerID = a.ID
			}
			oc := owners[ownerID]
			if oc == nil {
				if oc, err = s.loadContext(ctx, tx, ownerID, true); err != nil {
					if KindOf(err) == KindNotFound {
						return errInvalid("ownerId", "not_found", "the owner account does not exist")
					}
					return err
				}
				if !a.reaches(policy.UsersCreate, oc.acct.ID, oc.acct.path) {
					return errForbidden("you may not create users for this account")
				}
				if !a.Owner {
					if err := oc.requireActive(); err != nil {
						return err
					}
				}
				owners[ownerID] = oc
			}

			if in.PlanID != 0 {
				plan, err := s.getPlan(ctx, tx, in.PlanID)
				if err != nil {
					return errInvalid("planId", "not_found", "plan not found")
				}
				if !plan.Available && a.Scope(policy.PlansManage) == policy.ScopeNone {
					return errInvalid("planId", "unavailable", "this plan is not available")
				}
				applyPlan(&in, plan)
			}
			if in.ResetStrategy == "" {
				in.ResetStrategy = policy.ResetNever
			}
			if err := policy.ValidateReset(in.ResetStrategy, in.ResetIntervalDays); err != nil {
				return errInvalid("resetStrategy", "invalid", err.Error())
			}
			in.GroupIDs = uniqueIDs(in.GroupIDs)
			if len(in.GroupIDs) == 0 && eff.Groups == nil && defaultGroup != 0 {
				in.GroupIDs = []int64{defaultGroup}
			}
			if err := checkGroupsExist(ctx, tx, in.GroupIDs); err != nil {
				return err
			}
			if err := s.checkNextPlan(ctx, tx, in.NextPlanID); err != nil {
				return err
			}
			allocation := oc.acct.Pool != nil && oc.eff.Mode() == policy.PoolAllocation
			if err := checkCustomPlan(eff, in.NextPlan, in.NextPlanID, allocation); err != nil {
				return err
			}

			params := policy.UserParams{Username: in.Username, TrafficBytes: in.TrafficLimitBytes, Days: in.Days, OnHold: in.OnHold,
				Devices: in.DeviceLimit, IPs: in.IPLimit, SpeedDownMbps: in.SpeedDownMbps, SpeedUpMbps: in.SpeedUpMbps,
				GroupIDs: in.GroupIDs, PlanID: in.PlanID}
			if errs := policy.CheckUser(eff, params, policy.UserCheck{Username: true, AllocationPool: allocation}); len(errs) > 0 {
				return errFields(errs)
			}
			if err := s.checkCreateCounts(ctx, tx, oc); err != nil {
				return err
			}

			var charge int64
			if oc.acct.Pool != nil {
				if oc.eff.Mode() == policy.PoolUsage && oc.acct.Pool.Remaining() <= 0 {
					return errLimit("pool_exhausted", "the traffic pool is used up")
				}
				charge = policy.CreateCharge(oc.eff.Mode(), in.TrafficLimitBytes)
				if err := policy.CheckCharge(oc.acct.Pool, charge); err != nil {
					return errPool(err)
				}
				if err := s.checkDailyAllocation(ctx, tx, oc, charge); err != nil {
					return err
				}
			}

			creds, err := credentials(a, in)
			if err != nil {
				return err
			}
			enabled := in.Enabled == nil || *in.Enabled
			var expire *time.Time
			holdDays := 0
			switch {
			case in.OnHold:
				holdDays = in.Days
			case in.Days > 0:
				t := now.Add(time.Duration(in.Days) * 24 * time.Hour)
				expire = &t
			}
			status := policy.UserState{Enabled: enabled, HoldDays: holdDays, ExpireAt: expire, TrafficLimit: in.TrafficLimitBytes}.Status(now)
			var planID *int64
			if in.PlanID != 0 {
				planID = &in.PlanID
			}
			tags := in.Tags
			if tags == nil {
				tags = []string{}
			}

			var id int64
			err = tx.QueryRow(ctx, `INSERT INTO users (username, owner_id, enabled, status, sub_token, vless_uuid, trojan_password,
				ss_password, traffic_limit_bytes, reset_strategy, reset_interval_days, expire_at, hold_days, device_limit, ip_limit,
				speed_down_mbps, speed_up_mbps, plan_id, next_plan_id, allocated_bytes, note, tags, telegram_id, email, created_by,
				created_at, updated_at, next_plan)
				VALUES ($1, $2, $3, $4, $5, $6::text::uuid, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21,
				$22, $23, $24, $25, $26, $26, $27) RETURNING id`,
				in.Username, oc.acct.ID, enabled, status, creds.sub, creds.uuid, creds.trojan, creds.ss, in.TrafficLimitBytes,
				in.ResetStrategy, in.ResetIntervalDays, expire, holdDays, in.DeviceLimit, in.IPLimit, in.SpeedDownMbps,
				in.SpeedUpMbps, planID, in.NextPlanID, charge, in.Note, tags, in.TelegramID, in.Email, a.ID, now, in.NextPlan).Scan(&id)
			if err != nil {
				return userUniqueViolation(err)
			}
			if err := setUserGroups(ctx, tx, id, in.GroupIDs); err != nil {
				return err
			}
			if err := chargePool(ctx, tx, oc.acct.ID, "user_create", charge, &id, in.Username, a.ID); err != nil {
				return err
			}
			if oc.acct.Pool != nil {
				oc.acct.Pool.Used += charge
			}
			if err := audit(ctx, tx, a, action, "user", id, in.Username, map[string]any{"ownerId": oc.acct.ID, "planId": in.PlanID, "chargeBytes": charge}); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return nil
	})
	return ids, err
}

func applyPlan(in *UserInput, p *Plan) {
	in.TrafficLimitBytes = p.TrafficLimitBytes
	in.Days = p.DurationDays
	in.OnHold = p.StartOnFirstUse
	in.DeviceLimit = p.DeviceLimit
	in.IPLimit = p.IPLimit
	in.SpeedDownMbps = p.SpeedDownMbps
	in.SpeedUpMbps = p.SpeedUpMbps
	in.ResetStrategy = p.ResetStrategy
	in.ResetIntervalDays = p.ResetIntervalDays
	if len(p.GroupIDs) > 0 {
		in.GroupIDs = append([]int64{}, p.GroupIDs...)
	}
}

// CustomPlan is a next plan given by hand: the user's traffic and days when
// the current plan ends. Other settings (devices, speed, resets) stay.
type CustomPlan struct {
	TrafficLimitBytes int64 `json:"trafficLimitBytes"`
	DurationDays      int   `json:"durationDays"`
	StartOnFirstUse   bool  `json:"startOnFirstUse"`
}

// checkCustomPlan checks a hand-made next plan against the account's limits,
// as if a user were created with it.
func checkCustomPlan(eff policy.Effective, c *CustomPlan, planID *int64, allocation bool) error {
	if c == nil {
		return nil
	}
	if planID != nil {
		return errInvalid("nextPlan", "both", "give a ready plan or a custom one, not both")
	}
	if c.TrafficLimitBytes < 0 || c.DurationDays < 0 || c.DurationDays > 36500 {
		return errInvalid("nextPlan", "invalid", "traffic and days cannot be negative")
	}
	if c.TrafficLimitBytes == 0 && c.DurationDays == 0 {
		return errInvalid("nextPlan", "empty", "give the next plan some traffic or days")
	}
	if c.StartOnFirstUse && c.DurationDays == 0 {
		return errInvalid("nextPlan", "invalid", "starting on first use needs days")
	}
	errs := policy.CheckUser(eff, policy.UserParams{TrafficBytes: c.TrafficLimitBytes, Days: c.DurationDays, OnHold: c.StartOnFirstUse},
		policy.UserCheck{AllocationPool: allocation})
	for _, e := range errs {
		switch e.Field {
		case "trafficLimitBytes", "days", "onHold":
			return errInvalid("nextPlan", e.Code, "next plan: "+e.Message)
		}
	}
	return nil
}

func (s *Service) checkNextPlan(ctx context.Context, q querier, id *int64) error {
	if id == nil {
		return nil
	}
	if _, err := s.getPlan(ctx, q, *id); err != nil {
		return errInvalid("nextPlanId", "not_found", "plan not found")
	}
	return nil
}

func (s *Service) defaultGroupID(ctx context.Context, q querier) (int64, error) {
	var id int64
	err := q.QueryRow(ctx, "SELECT id FROM groups WHERE name = 'default' AND enabled").Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

type userCreds struct{ sub, uuid, trojan, ss string }

// credentials returns the user's secrets: generated, or taken from the input
// for imports by accounts that see every user.
func credentials(a *Actor, in UserInput) (userCreds, error) {
	c := userCreds{sub: in.SubToken, uuid: in.VlessUUID, trojan: in.TrojanPassword, ss: in.SSPassword}
	if (c.sub != "" || c.uuid != "" || c.trojan != "" || c.ss != "") && a.Scope(policy.UsersCreate) != policy.ScopeAll {
		return c, errForbidden("only accounts that manage every user may set credentials")
	}
	if c.sub == "" {
		c.sub = newSubToken()
	} else if !subTokenRe.MatchString(c.sub) {
		return c, errInvalid("subToken", "invalid", "6 to 64 letters, digits, '-' or '_'")
	}
	if c.uuid == "" {
		c.uuid = newUUID()
	} else if !uuidRe.MatchString(c.uuid) {
		return c, errInvalid("vlessUuid", "invalid", "not a UUID")
	}
	if c.trojan == "" {
		c.trojan = auth.RandomPassword(24)
	} else if len(c.trojan) > 128 {
		return c, errInvalid("trojanPassword", "invalid", "at most 128 characters")
	}
	if c.ss == "" {
		c.ss = newSSKey()
	} else if len(c.ss) > 128 {
		return c, errInvalid("ssPassword", "invalid", "at most 128 characters")
	}
	return c, nil
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func newSubToken() string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, 22)
	buf := make([]byte, 64)
	for i := 0; i < len(b); {
		rand.Read(buf) //nolint:errcheck
		for _, c := range buf {
			if int(c) < 248 && i < len(b) { // 248 = 4*62, keeps it uniform
				b[i] = alphabet[int(c)%62]
				i++
			}
		}
	}
	return string(b)
}

func newUUID() string {
	var b [16]byte
	rand.Read(b[:]) //nolint:errcheck
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// newSSKey returns a 32-byte key in base64, which works as a password for
// every Shadowsocks cipher, including the 2022 ones.
func newSSKey() string {
	b := make([]byte, 32)
	rand.Read(b) //nolint:errcheck
	return base64.StdEncoding.EncodeToString(b)
}

func userUniqueViolation(err error) error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return err
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "users_username_key"):
		return errConflict("username", "exists", "a user with this name already exists")
	case strings.Contains(msg, "users_sub_token_key"):
		return errConflict("subToken", "exists", "another user has this subscription token")
	case strings.Contains(msg, "users_vless_uuid_key"):
		return errConflict("vlessUuid", "exists", "another user has this UUID")
	}
	return err
}

func setUserGroups(ctx context.Context, q querier, userID int64, groups []int64) error {
	if _, err := q.Exec(ctx, "DELETE FROM user_groups WHERE user_id = $1", userID); err != nil {
		return err
	}
	if len(groups) == 0 {
		return nil
	}
	_, err := q.Exec(ctx, "INSERT INTO user_groups (user_id, group_id) SELECT $1, unnest($2::bigint[])", userID, groups)
	return err
}

// checkCreateCounts applies the owner's user-count limits.
func (s *Service) checkCreateCounts(ctx context.Context, q querier, oc *accountContext) error {
	e := oc.eff
	id := oc.acct.ID
	if e.MaxUsers != nil {
		var n int
		if err := q.QueryRow(ctx, "SELECT count(*) FROM users WHERE owner_id = $1", id).Scan(&n); err != nil {
			return err
		}
		if n >= *e.MaxUsers {
			return errLimit("max_users", fmt.Sprintf("the account may own at most %d users", *e.MaxUsers))
		}
	}
	if e.MaxActiveUsers != nil {
		var n int
		if err := q.QueryRow(ctx, "SELECT count(*) FROM users WHERE owner_id = $1 AND status IN ('active', 'on_hold')", id).Scan(&n); err != nil {
			return err
		}
		if n >= *e.MaxActiveUsers {
			return errLimit("max_active_users", fmt.Sprintf("the account may have at most %d active users", *e.MaxActiveUsers))
		}
	}
	for _, w := range []struct {
		max    *int
		window time.Duration
		code   string
		what   string
	}{
		{e.MaxUsersPerHour, time.Hour, "max_users_per_hour", "hour"},
		{e.MaxUsersPerDay, 24 * time.Hour, "max_users_per_day", "24 hours"},
	} {
		if w.max == nil {
			continue
		}
		var n int
		if err := q.QueryRow(ctx, "SELECT count(*) FROM admin_ledger WHERE admin_id = $1 AND kind = 'user_create' AND at > $2",
			id, s.now().Add(-w.window)).Scan(&n); err != nil {
			return err
		}
		if n >= *w.max {
			return errLimit(w.code, fmt.Sprintf("the account may create at most %d users per %s", *w.max, w.what))
		}
	}
	return nil
}

// checkDailyAllocation applies the owner's limit on traffic allocated in 24 hours.
func (s *Service) checkDailyAllocation(ctx context.Context, q querier, oc *accountContext, charge int64) error {
	m := oc.eff.MaxAllocPerDayBytes
	if m == nil || charge <= 0 {
		return nil
	}
	var sum int64
	if err := q.QueryRow(ctx, `SELECT coalesce(sum(bytes), 0) FROM admin_ledger WHERE admin_id = $1 AND bytes > 0
		AND kind IN ('user_create', 'user_limit', 'user_extend', 'user_reset') AND at > $2`,
		oc.acct.ID, s.now().Add(-24*time.Hour)).Scan(&sum); err != nil {
		return err
	}
	if sum+charge > *m {
		return errLimit("max_alloc_per_day", fmt.Sprintf("the account may allocate at most %s per 24 hours; %s is left",
			policy.FormatBytes(*m), policy.FormatBytes(max(*m-sum, 0))))
	}
	return nil
}

// userOp is a loaded user with its owner, locked for a change.
type userOp struct {
	user     *User
	owner    *accountContext
	actorEff policy.Effective
}

// beginUserOp loads and locks a user the actor may act on with perm, and its
// owner account.
func (s *Service) beginUserOp(ctx context.Context, tx pgx.Tx, a *Actor, id int64, perm policy.Permission) (*userOp, error) {
	u, err := s.getUser(ctx, tx, id, true)
	if err != nil {
		return nil, err
	}
	if !a.reaches(policy.UsersView, u.OwnerID, u.ownerPath) {
		return nil, errNotFound("user")
	}
	if !a.reaches(perm, u.OwnerID, u.ownerPath) {
		return nil, errForbidden("you may not do this to this user")
	}
	op := &userOp{user: u, actorEff: policy.Unlimited()}
	if !a.Owner {
		ac, err := s.loadContext(ctx, tx, a.ID, false)
		if err != nil {
			return nil, err
		}
		if err := ac.requireUsable(); err != nil {
			return nil, err
		}
		op.actorEff = ac.eff
	}
	if op.owner, err = s.loadContext(ctx, tx, u.OwnerID, true); err != nil {
		return nil, err
	}
	return op, nil
}

// charge applies a pool charge to the user's owner.
func (s *Service) chargeOwner(ctx context.Context, tx pgx.Tx, a *Actor, op *userOp, kind string, charge int64) error {
	if op.owner.acct.Pool == nil || charge == 0 {
		return nil
	}
	if charge > 0 {
		if !a.Owner {
			if err := op.owner.requireActive(); err != nil {
				return err
			}
		}
		if err := policy.CheckCharge(op.owner.acct.Pool, charge); err != nil {
			return errPool(err)
		}
		if err := s.checkDailyAllocation(ctx, tx, op.owner, charge); err != nil {
			return err
		}
	}
	if err := chargePool(ctx, tx, op.owner.acct.ID, kind, charge, &op.user.ID, op.user.Username, a.ID); err != nil {
		return err
	}
	op.owner.acct.Pool.Used += charge
	_, err := tx.Exec(ctx, "UPDATE users SET allocated_bytes = greatest(allocated_bytes + $2, 0) WHERE id = $1", op.user.ID, charge)
	return err
}

// filterErrors keeps the errors on fields that changed.
func filterErrors(errs []policy.FieldError, changed map[string]bool) []policy.FieldError {
	var out []policy.FieldError
	for _, e := range errs {
		if changed[e.Field] {
			out = append(out, e)
		}
	}
	return out
}

// UserPatch changes a user. Absent fields stay as they are.
type UserPatch struct {
	Username          *string              `json:"username"`
	Enabled           *bool                `json:"enabled"`
	TrafficLimitBytes *int64               `json:"trafficLimitBytes"`
	ExpireAt          Nullable[time.Time]  `json:"expireAt"`
	HoldDays          *int                 `json:"holdDays"`
	DeviceLimit       *int                 `json:"deviceLimit"`
	IPLimit           *int                 `json:"ipLimit"`
	SpeedDownMbps     *int                 `json:"speedDownMbps"`
	SpeedUpMbps       *int                 `json:"speedUpMbps"`
	ResetStrategy     *string              `json:"resetStrategy"`
	ResetIntervalDays *int                 `json:"resetIntervalDays"`
	GroupIDs          *[]int64             `json:"groupIds"`
	NextPlanID        Nullable[int64]      `json:"nextPlanId"`
	NextPlan          Nullable[CustomPlan] `json:"nextPlan"`
	Note              *string              `json:"note"`
	Tags              *[]string            `json:"tags"`
	TelegramID        Nullable[int64]      `json:"telegramId"`
	Email             *string              `json:"email"`
}

// UpdateUser changes a user. Limits are checked only on the fields that
// change, so a reseller can edit a note on a user an owner made bigger than
// the reseller's limits.
func (s *Service) UpdateUser(ctx context.Context, a *Actor, id int64, p UserPatch) (*User, error) {
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		op, err := s.beginUserOp(ctx, tx, a, id, policy.UsersEdit)
		if err != nil {
			return err
		}
		u := op.user
		old := *u
		now := s.now()
		changed := map[string]bool{}

		if p.Username != nil && *p.Username != u.Username {
			u.Username, changed["username"] = *p.Username, true
		}
		if p.Enabled != nil && *p.Enabled != u.Enabled {
			u.Enabled, changed["enabled"] = *p.Enabled, true
		}
		if p.TrafficLimitBytes != nil && *p.TrafficLimitBytes != u.TrafficLimitBytes {
			u.TrafficLimitBytes, changed["trafficLimitBytes"] = *p.TrafficLimitBytes, true
		}
		if p.ExpireAt.Set {
			if u.onHold() {
				return errInvalid("expireAt", "on_hold", "the user has not connected yet; change holdDays instead")
			}
			u.ExpireAt, changed["days"] = p.ExpireAt.Value, true
		}
		if p.HoldDays != nil && *p.HoldDays != u.HoldDays {
			if !u.onHold() {
				return errInvalid("holdDays", "not_on_hold", "the user has already started; change expireAt instead")
			}
			if *p.HoldDays < 1 {
				return errInvalid("holdDays", "invalid", "at least 1 day")
			}
			u.HoldDays, changed["days"] = *p.HoldDays, true
		}
		for _, f := range []struct {
			in    *int
			field *int
			name  string
		}{
			{p.DeviceLimit, &u.DeviceLimit, "deviceLimit"},
			{p.IPLimit, &u.IPLimit, "ipLimit"},
			{p.SpeedDownMbps, &u.SpeedDownMbps, "speedDownMbps"},
			{p.SpeedUpMbps, &u.SpeedUpMbps, "speedUpMbps"},
		} {
			if f.in != nil && *f.in != *f.field {
				*f.field, changed[f.name] = *f.in, true
			}
		}
		if p.ResetStrategy != nil || p.ResetIntervalDays != nil {
			strategy, interval := u.ResetStrategy, u.ResetIntervalDays
			if p.ResetStrategy != nil {
				strategy = *p.ResetStrategy
			}
			if p.ResetIntervalDays != nil {
				interval = *p.ResetIntervalDays
			}
			if strategy != policy.ResetEveryNDays && p.ResetIntervalDays == nil {
				interval = 0
			}
			if err := policy.ValidateReset(strategy, interval); err != nil {
				return errInvalid("resetStrategy", "invalid", err.Error())
			}
			u.ResetStrategy, u.ResetIntervalDays, changed["resetStrategy"] = strategy, interval, true
		}
		if p.GroupIDs != nil {
			groups := uniqueIDs(*p.GroupIDs)
			if groups == nil {
				groups = []int64{}
			}
			if err := checkGroupsExist(ctx, tx, groups); err != nil {
				return err
			}
			u.GroupIDs, changed["groupIds"] = groups, true
		}
		if p.NextPlanID.Set {
			if err := s.checkNextPlan(ctx, tx, p.NextPlanID.Value); err != nil {
				return err
			}
			u.NextPlanID, changed["nextPlanId"] = p.NextPlanID.Value, true
			if u.NextPlanID != nil {
				u.NextPlan = nil // a ready plan replaces a custom one
			}
		}
		if p.NextPlan.Set {
			if p.NextPlan.Value != nil && p.NextPlanID.Set && p.NextPlanID.Value != nil {
				return errInvalid("nextPlan", "both", "give a ready plan or a custom one, not both")
			}
			allocation := op.owner.acct.Pool != nil && op.owner.eff.Mode() == policy.PoolAllocation
			if err := checkCustomPlan(op.actorEff, p.NextPlan.Value, nil, allocation); err != nil {
				return err
			}
			u.NextPlan, changed["nextPlan"] = p.NextPlan.Value, true
			if u.NextPlan != nil {
				u.NextPlanID = nil
			}
		}
		if p.Note != nil {
			u.Note, changed["note"] = *p.Note, true
		}
		if p.Tags != nil {
			u.Tags, changed["tags"] = *p.Tags, true
			if u.Tags == nil {
				u.Tags = []string{}
			}
		}
		if p.TelegramID.Set {
			u.TelegramID, changed["telegramId"] = p.TelegramID.Value, true
		}
		if p.Email != nil {
			u.Email, changed["email"] = *p.Email, true
		}
		if len(changed) == 0 {
			return nil
		}

		allocation := op.owner.acct.Pool != nil && op.owner.eff.Mode() == policy.PoolAllocation
		errs := policy.CheckUser(op.actorEff, u.params(now), policy.UserCheck{Username: changed["username"], AllocationPool: allocation})
		if errs = filterErrors(errs, changed); len(errs) > 0 {
			return errFields(errs)
		}
		if changed["trafficLimitBytes"] {
			charge := policy.LimitChangeCharge(op.owner.eff.Mode(), op.owner.eff.RefundsEnabled(), old.TrafficLimitBytes, u.TrafficLimitBytes, u.TrafficUsedBytes)
			if err := s.chargeOwner(ctx, tx, a, op, "user_limit", charge); err != nil {
				return err
			}
		}
		if err := s.saveUser(ctx, tx, u, now); err != nil {
			return err
		}
		if changed["groupIds"] {
			if err := setUserGroups(ctx, tx, u.ID, u.GroupIDs); err != nil {
				return err
			}
		}
		fields := make([]string, 0, len(changed))
		for f := range changed {
			fields = append(fields, f)
		}
		return audit(ctx, tx, a, "user.update", "user", u.ID, u.Username, map[string]any{"changed": fields})
	})
	if err != nil {
		return nil, err
	}
	return s.getUser(ctx, s.DB, id, false)
}

// saveUser writes the editable columns and the recomputed status.
func (s *Service) saveUser(ctx context.Context, q querier, u *User, now time.Time) error {
	u.Status = u.state().Status(now)
	_, err := q.Exec(ctx, `UPDATE users SET username = $2, enabled = $3, status = $4, traffic_limit_bytes = $5, expire_at = $6,
		hold_days = $7, device_limit = $8, ip_limit = $9, speed_down_mbps = $10, speed_up_mbps = $11, reset_strategy = $12,
		reset_interval_days = $13, next_plan_id = $14, note = $15, tags = $16, telegram_id = $17, email = $18,
		traffic_used_bytes = $19, reset_count = $20, last_reset_at = $21, updated_at = $22, next_plan = $23 WHERE id = $1`,
		u.ID, u.Username, u.Enabled, u.Status, u.TrafficLimitBytes, u.ExpireAt, u.HoldDays, u.DeviceLimit, u.IPLimit,
		u.SpeedDownMbps, u.SpeedUpMbps, u.ResetStrategy, u.ResetIntervalDays, u.NextPlanID, u.Note, u.Tags, u.TelegramID,
		u.Email, u.TrafficUsedBytes, u.ResetCount, u.LastResetAt, now, u.NextPlan)
	return userUniqueViolation(err)
}

// Extend adds days or traffic to a user and can reset its used traffic.
type Extend struct {
	Days         int   `json:"days"`
	TrafficBytes int64 `json:"trafficBytes"`
	ResetUsed    bool  `json:"resetUsed"`
}

// ExtendUser applies an Extend.
func (s *Service) ExtendUser(ctx context.Context, a *Actor, id int64, in Extend) (*User, error) {
	if in.Days < 0 || in.TrafficBytes < 0 {
		return nil, errInvalid("days", "negative", "cannot be negative")
	}
	if in.Days == 0 && in.TrafficBytes == 0 && !in.ResetUsed {
		return nil, errInvalid("days", "empty", "nothing to add")
	}
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		op, err := s.beginUserOp(ctx, tx, a, id, policy.UsersEdit)
		if err != nil {
			return err
		}
		if in.ResetUsed && !a.reaches(policy.UsersReset, op.user.OwnerID, op.user.ownerPath) {
			return errForbidden("you may not reset traffic")
		}
		u := op.user
		now := s.now()
		changed := map[string]bool{}
		if in.Days > 0 {
			switch {
			case u.onHold():
				u.HoldDays += in.Days
			case u.ExpireAt == nil:
				return errInvalid("days", "no_end_date", "the user has no end date to extend")
			default:
				base := now
				if u.ExpireAt.After(now) {
					base = *u.ExpireAt
				}
				t := base.Add(time.Duration(in.Days) * 24 * time.Hour)
				u.ExpireAt = &t
			}
			changed["days"] = true
		}
		if in.TrafficBytes > 0 {
			if u.TrafficLimitBytes == 0 {
				return errInvalid("trafficBytes", "unlimited", "the user already has unlimited traffic")
			}
			u.TrafficLimitBytes += in.TrafficBytes
			changed["trafficLimitBytes"] = true
		}
		allocation := op.owner.acct.Pool != nil && op.owner.eff.Mode() == policy.PoolAllocation
		if errs := filterErrors(policy.CheckUser(op.actorEff, u.params(now), policy.UserCheck{AllocationPool: allocation}), changed); len(errs) > 0 {
			return errFields(errs)
		}
		if in.TrafficBytes > 0 {
			if err := s.chargeOwner(ctx, tx, a, op, "user_extend", policy.CreateCharge(op.owner.eff.Mode(), in.TrafficBytes)); err != nil {
				return err
			}
		}
		if in.ResetUsed {
			if err := s.resetUsed(ctx, tx, a, op, now); err != nil {
				return err
			}
		}
		if err := s.saveUser(ctx, tx, u, now); err != nil {
			return err
		}
		return audit(ctx, tx, a, "user.extend", "user", u.ID, u.Username, in)
	})
	if err != nil {
		return nil, err
	}
	return s.getUser(ctx, s.DB, id, false)
}

// resetUsed zeroes the user's used traffic, charging the owner's pool for
// the traffic the user gets back.
func (s *Service) resetUsed(ctx context.Context, tx pgx.Tx, a *Actor, op *userOp, now time.Time) error {
	u := op.user
	if m := op.actorEff.MaxResetsPerUser; m != nil && u.ResetCount >= *m {
		return errLimit("max_resets", fmt.Sprintf("a user can be reset at most %d times", *m))
	}
	if err := s.chargeOwner(ctx, tx, a, op, "user_reset", policy.ResetCharge(op.owner.eff.Mode(), u.TrafficUsedBytes)); err != nil {
		return err
	}
	u.TrafficUsedBytes = 0
	u.ResetCount++
	u.LastResetAt = &now
	return nil
}

// ResetUserTraffic sets a user's used traffic back to zero.
func (s *Service) ResetUserTraffic(ctx context.Context, a *Actor, id int64) (*User, error) {
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		op, err := s.beginUserOp(ctx, tx, a, id, policy.UsersReset)
		if err != nil {
			return err
		}
		now := s.now()
		used := op.user.TrafficUsedBytes
		if err := s.resetUsed(ctx, tx, a, op, now); err != nil {
			return err
		}
		if err := s.saveUser(ctx, tx, op.user, now); err != nil {
			return err
		}
		return audit(ctx, tx, a, "user.reset", "user", op.user.ID, op.user.Username, map[string]any{"usedBytes": used})
	})
	if err != nil {
		return nil, err
	}
	return s.getUser(ctx, s.DB, id, false)
}

// RevokeUser gives a user a new subscription link and new credentials, so
// every copy of the old ones stops working.
func (s *Service) RevokeUser(ctx context.Context, a *Actor, id int64) (*User, error) {
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		op, err := s.beginUserOp(ctx, tx, a, id, policy.UsersRevoke)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET sub_token = $2, vless_uuid = $3::text::uuid, trojan_password = $4,
			ss_password = $5, sub_revoked_at = $6, updated_at = $6 WHERE id = $1`,
			id, newSubToken(), newUUID(), auth.RandomPassword(24), newSSKey(), s.now()); err != nil {
			return err
		}
		return audit(ctx, tx, a, "user.revoke", "user", id, op.user.Username, nil)
	})
	if err != nil {
		return nil, err
	}
	return s.getUser(ctx, s.DB, id, false)
}

// DeleteUser deletes a user. With refunds on, the allowance it did not use
// goes back to its owner's pool.
func (s *Service) DeleteUser(ctx context.Context, a *Actor, id int64) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		op, err := s.beginUserOp(ctx, tx, a, id, policy.UsersDelete)
		if err != nil {
			return err
		}
		u := op.user
		refund := policy.DeleteRefund(op.owner.eff.Mode(), op.owner.eff.RefundsEnabled(), u.TrafficLimitBytes, u.TrafficUsedBytes)
		if refund != 0 && op.owner.acct.Pool != nil {
			if err := chargePool(ctx, tx, op.owner.acct.ID, "user_delete", refund, &u.ID, u.Username, a.ID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "DELETE FROM users WHERE id = $1", id); err != nil {
			return err
		}
		return audit(ctx, tx, a, "user.delete", "user", id, u.Username, map[string]any{"refundBytes": -refund})
	})
}

// GetUser returns a user the actor may see.
func (s *Service) GetUser(ctx context.Context, a *Actor, id int64) (*User, error) {
	u, err := s.getUser(ctx, s.DB, id, false)
	if err != nil {
		return nil, err
	}
	if !a.reaches(policy.UsersView, u.OwnerID, u.ownerPath) {
		return nil, errNotFound("user")
	}
	return u, nil
}

// UserFilter narrows ListUsers.
type UserFilter struct {
	Status  string `json:"status"`
	OwnerID int64  `json:"ownerId"`
	GroupID int64  `json:"groupId"`
	PlanID  int64  `json:"planId"`
	Search  string `json:"search"`
	// Tag keeps users with this tag.
	Tag string `json:"tag"`
	// Sort is newest (default), username, traffic, expire or online.
	Sort string `json:"sort"`
	Page
}

// ListUsers returns the users the actor may see that match the filter, and
// how many match in total.
func (s *Service) ListUsers(ctx context.Context, a *Actor, f UserFilter) ([]*User, int, error) {
	var conds []string
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	switch a.Scope(policy.UsersView) {
	case policy.ScopeAll:
	case policy.ScopeSubtree:
		conds = append(conds, "o.path LIKE "+arg(a.Path+"%"))
	case policy.ScopeOwn:
		conds = append(conds, "u.owner_id = "+arg(a.ID))
	default:
		return nil, 0, errForbidden("you may not see users")
	}
	if f.Status != "" {
		conds = append(conds, "u.status = "+arg(f.Status))
	}
	if f.OwnerID != 0 {
		conds = append(conds, "u.owner_id = "+arg(f.OwnerID))
	}
	if f.GroupID != 0 {
		conds = append(conds, "EXISTS (SELECT 1 FROM user_groups ug WHERE ug.user_id = u.id AND ug.group_id = "+arg(f.GroupID)+")")
	}
	if f.PlanID != 0 {
		conds = append(conds, "u.plan_id = "+arg(f.PlanID))
	}
	if f.Tag != "" {
		conds = append(conds, arg(f.Tag)+" = ANY(u.tags)")
	}
	if q := strings.TrimSpace(f.Search); q != "" {
		like := arg("%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(q) + "%")
		// A pasted subscription link or config finds its user too.
		token, secret := searchKeys(q)
		conds = append(conds, "(u.username ILIKE "+like+" OR u.note ILIKE "+like+" OR u.email ILIKE "+like+
			" OR u.telegram_id::text = "+arg(q)+" OR u.sub_token = "+arg(token)+" OR u.vless_uuid::text = "+arg(secret)+
			" OR u.trojan_password = "+arg(secret)+" OR "+arg(q)+" = ANY(u.tags))")
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	var total int
	if err := s.DB.QueryRow(ctx, "SELECT count(*) FROM users u JOIN admins o ON o.id = u.owner_id"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	order := map[string]string{
		"":         "u.id DESC",
		"newest":   "u.id DESC",
		"username": "lower(u.username), u.id",
		"traffic":  "u.traffic_used_bytes DESC, u.id",
		"expire":   "u.expire_at ASC NULLS LAST, u.id",
		"online":   "u.last_online_at DESC NULLS LAST, u.id",
	}[f.Sort]
	if order == "" {
		return nil, 0, errInvalid("sort", "invalid", "sort by newest, username, traffic, expire or online")
	}
	page := f.Page.norm(50, 500)
	sql := userSelect + where + " ORDER BY " + order + " LIMIT " + arg(page.Limit) + " OFFSET " + arg(page.Offset)
	rows, err := s.DB.Query(ctx, sql, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, 0, err
		}
		s.decorate(u)
		out = append(out, u)
	}
	return out, total, rows.Err()
}

// searchKeys reads what a search for a pasted link may mean: the
// subscription token at the end of a subscription link, and the id or
// password in a config link (vless://ID@…, trojan://PASSWORD@…).
func searchKeys(q string) (token, secret string) {
	token, secret = q, q
	if i := strings.IndexAny(q, "?#"); i >= 0 {
		token = q[:i]
	}
	token = strings.TrimRight(token, "/")
	if i := strings.LastIndex(token, "/"); i >= 0 {
		token = token[i+1:]
	}
	if _, rest, ok := strings.Cut(q, "://"); ok {
		if at := strings.Index(rest, "@"); at > 0 {
			secret, _ = url.PathUnescape(rest[:at])
		}
	}
	return token, secret
}

// UserTags returns the tags in use on the users the actor may see, most used
// first.
func (s *Service) UserTags(ctx context.Context, a *Actor) ([]string, error) {
	if _, _, err := s.ListUsers(ctx, a, UserFilter{Page: Page{Limit: 1}}); err != nil {
		return nil, err // the same access as listing users
	}
	scope := a.Scope(policy.UsersView)
	cond, args := "", []any{}
	switch {
	case a.Owner || scope == policy.ScopeAll:
	case scope == policy.ScopeSubtree:
		cond, args = " WHERE o.path LIKE $1", []any{a.Path + "%"}
	default:
		cond, args = " WHERE u.owner_id = $1", []any{a.ID}
	}
	rows, err := s.DB.Query(ctx, `SELECT t, count(*) FROM users u JOIN admins o ON o.id = u.owner_id, unnest(u.tags) t`+cond+
		` GROUP BY t ORDER BY count(*) DESC, t LIMIT 200`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var t string
		var n int
		if err := rows.Scan(&t, &n); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
