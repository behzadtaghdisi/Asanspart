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

	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// RemnawaveExport is what the export script run on a Remnawave server
// writes (see RemnawaveExportScript): rows of Remnawave's own tables, as
// PostgreSQL's JSON of each row, so the import works with old and new
// Remnawave databases alike.
type RemnawaveExport struct {
	Source string `json:"source"`
	// SubPublicDomain is Remnawave's SUB_PUBLIC_DOMAIN, such as
	// "sub.example.com/api/sub": links are https://<it>/<short_uuid>.
	SubPublicDomain string                       `json:"subPublicDomain"`
	Users           []map[string]json.RawMessage `json:"users"`
	Traffic         []map[string]json.RawMessage `json:"traffic"`
	Squads          []map[string]json.RawMessage `json:"squads"`
	Members         []map[string]json.RawMessage `json:"members"`
	Devices         []map[string]json.RawMessage `json:"devices"`
}

// ImportOptions control a migration.
type ImportOptions struct {
	// OwnerID is the account the users go to; 0 is the importing account.
	OwnerID int64 `json:"ownerId"`
	// Existing is what happens to a user whose name is already here:
	// "skip" (default) or "update" (overwrite with Remnawave's data).
	Existing string `json:"existing"`
	// GroupID puts every imported user in this group as well; 0 adds none.
	// Remnawave squads always become groups of the same name.
	GroupID int64 `json:"groupId"`
	// SetPath makes the panel serve (and build new links on) Remnawave's
	// subscription path, so users' links keep working.
	SetPath bool `json:"setPath"`
	// DryRun checks everything and reports, but saves nothing.
	DryRun bool `json:"dryRun"`
}

// ImportReport says what a migration did.
type ImportReport struct {
	Created  int      `json:"created"`
	Updated  int      `json:"updated"`
	Skipped  int      `json:"skipped"`
	Groups   []string `json:"groups"`
	Devices  int      `json:"devices"`
	SubPath  string   `json:"subPath,omitempty"`
	Problems []string `json:"problems"`
	DryRun   bool     `json:"dryRun"`
}

// rwUser is one Remnawave user, read from either schema: older versions
// key users by uuid and keep traffic on the user, newer ones by id with a
// user_traffic row.
type rwUser struct {
	key                    string // id or uuid, to join traffic, squads and devices
	username, shortUUID    string
	status                 string
	limit, used, lifetime  int64
	strategy               string
	expireAt, resetAt      *time.Time
	revokedAt, onlineAt    *time.Time
	firstUsedAt, createdAt *time.Time
	vless, trojan, ss      string
	note, tag, email       string
	telegramID             *int64
	deviceLimit            int
}

func rwString(r map[string]json.RawMessage, keys ...string) string {
	for _, k := range keys {
		if v, ok := r[k]; ok {
			var s string
			if json.Unmarshal(v, &s) == nil {
				return s
			}
			var n json.Number
			if json.Unmarshal(v, &n) == nil {
				return n.String()
			}
		}
	}
	return ""
}

func rwInt(r map[string]json.RawMessage, keys ...string) int64 {
	s := rwString(r, keys...)
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

func rwTime(r map[string]json.RawMessage, keys ...string) *time.Time {
	s := rwString(r, keys...)
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999", "2006-01-02T15:04:05.999999Z07:00", "2006-01-02 15:04:05.999999-07"} {
		if t, err := time.Parse(layout, s); err == nil {
			return &t
		}
	}
	return nil
}

// rwKey is how other tables point at a user.
func rwKey(r map[string]json.RawMessage, keys ...string) string { return rwString(r, keys...) }

var rwStrategies = map[string]string{
	"NO_RESET": policy.ResetNever, "DAY": policy.ResetDay, "WEEK": policy.ResetWeek, "MONTH": policy.ResetMonth,
	"MONTH_ROLLING": policy.ResetMonthRolling, "YEAR": policy.ResetYear,
}

func parseRWUsers(ex *RemnawaveExport) ([]*rwUser, []string) {
	traffic := map[string]map[string]json.RawMessage{}
	for _, t := range ex.Traffic {
		traffic[rwKey(t, "id", "user_id", "user_uuid")] = t
	}
	var out []*rwUser
	var problems []string
	for _, r := range ex.Users {
		u := &rwUser{
			key:       rwKey(r, "id", "uuid"),
			username:  strings.TrimSpace(rwString(r, "username")),
			shortUUID: rwString(r, "short_uuid", "shortUuid"),
			status:    strings.ToUpper(rwString(r, "status")),
			limit:     rwInt(r, "traffic_limit_bytes", "trafficLimitBytes"),
			used:      rwInt(r, "used_traffic_bytes", "usedTrafficBytes"),
			lifetime:  rwInt(r, "lifetime_used_traffic_bytes", "lifetimeUsedTrafficBytes"),
			strategy:  strings.ToUpper(rwString(r, "traffic_limit_strategy", "trafficLimitStrategy")),
			expireAt:  rwTime(r, "expire_at", "expireAt"),
			resetAt:   rwTime(r, "last_traffic_reset_at", "lastTrafficResetAt"),
			revokedAt: rwTime(r, "sub_revoked_at", "subRevokedAt"),
			onlineAt:  rwTime(r, "online_at", "onlineAt"),
			createdAt: rwTime(r, "created_at", "createdAt"),
			vless:     strings.ToLower(rwString(r, "vless_uuid", "vlessUuid")),
			trojan:    rwString(r, "trojan_password", "trojanPassword"),
			ss:        rwString(r, "ss_password", "ssPassword"),
			note:      rwString(r, "description"),
			tag:       rwString(r, "tag"),
			email:     rwString(r, "email"),
		}
		if v := rwInt(r, "telegram_id", "telegramId"); v != 0 {
			u.telegramID = &v
		}
		u.deviceLimit = int(rwInt(r, "hwid_device_limit", "hwidDeviceLimit"))
		u.firstUsedAt = rwTime(r, "first_connected_at", "firstConnectedAt")
		if t, ok := traffic[u.key]; ok {
			u.used = rwInt(t, "used_traffic_bytes", "usedTrafficBytes")
			u.lifetime = rwInt(t, "lifetime_used_traffic_bytes", "lifetimeUsedTrafficBytes")
			if x := rwTime(t, "online_at", "onlineAt"); x != nil {
				u.onlineAt = x
			}
			if x := rwTime(t, "first_connected_at", "firstConnectedAt"); x != nil {
				u.firstUsedAt = x
			}
		}
		u.lifetime = max(u.lifetime, u.used)
		switch {
		case u.username == "":
			problems = append(problems, fmt.Sprintf("a user without a name (key %s) was skipped", u.key))
			continue
		case !subTokenRe.MatchString(u.shortUUID):
			problems = append(problems, fmt.Sprintf("%s: subscription token %q cannot be kept; skipped", u.username, u.shortUUID))
			continue
		case !uuidRe.MatchString(u.vless):
			problems = append(problems, fmt.Sprintf("%s: VLESS UUID %q is not valid; skipped", u.username, u.vless))
			continue
		}
		if u.trojan == "" {
			u.trojan = newSSKey()
		}
		if u.ss == "" {
			u.ss = newSSKey()
		}
		if _, ok := rwStrategies[u.strategy]; !ok {
			if u.strategy != "" {
				problems = append(problems, fmt.Sprintf("%s: reset %q is not known here; set to never", u.username, u.strategy))
			}
			u.strategy = "NO_RESET"
		}
		out = append(out, u)
	}
	return out, problems
}

// subPathOf returns the path part of Remnawave's SUB_PUBLIC_DOMAIN: "/" for
// "sub.example.com", "/api/sub" for "sub.example.com/api/sub".
func subPathOf(domain string) string {
	d := strings.TrimSpace(domain)
	d = strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "http://")
	i := strings.Index(d, "/")
	if i < 0 {
		return "/"
	}
	p := "/" + strings.Trim(d[i:], "/")
	if p == "/" {
		return "/"
	}
	return p
}

// ImportRemnawave moves Remnawave users here, keeping what their apps hold:
// subscription token (short_uuid), VLESS UUID and Trojan and Shadowsocks
// passwords, so with the same subscription domain and path nothing changes
// for them. Squads become groups of the same name (give each group its
// inbounds afterwards), HWID devices are kept, and usage, end dates and
// reset rules come along. Only the owner may run it.
func (s *Service) ImportRemnawave(ctx context.Context, a *Actor, ex *RemnawaveExport, opt ImportOptions) (*ImportReport, error) {
	if !a.Owner {
		return nil, errForbidden("only the owner may migrate users")
	}
	if ex.Source != "" && ex.Source != "remnawave" {
		return nil, errInvalid("file", "not_remnawave", "this file is not a Remnawave export")
	}
	if len(ex.Users) == 0 {
		return nil, errInvalid("file", "empty", "the export has no users")
	}
	switch opt.Existing {
	case "", "skip":
		opt.Existing = "skip"
	case "update":
	default:
		return nil, errInvalid("existing", "invalid", "existing must be skip or update")
	}
	users, problems := parseRWUsers(ex)
	rep := &ImportReport{Problems: problems, DryRun: opt.DryRun, Groups: []string{}}
	if ex.SubPublicDomain != "" {
		rep.SubPath = subPathOf(ex.SubPublicDomain)
	}
	owner := opt.OwnerID
	if owner == 0 {
		owner = a.ID
	}

	errDry := errors.New("dry run")
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(ctx, "SELECT true FROM admins WHERE id = $1", owner).Scan(&ok); err != nil {
			return errInvalid("ownerId", "not_found", "the owner account does not exist")
		}
		if opt.GroupID != 0 {
			if err := checkGroupsExist(ctx, tx, []int64{opt.GroupID}); err != nil {
				return err
			}
		}

		// Squads become groups (an existing group of the same name is used).
		squadGroup := map[string]int64{}
		for _, sq := range ex.Squads {
			uuid, name := rwString(sq, "uuid"), strings.TrimSpace(rwString(sq, "name"))
			if uuid == "" || name == "" {
				continue
			}
			var id int64
			err := tx.QueryRow(ctx, "SELECT id FROM groups WHERE lower(name) = lower($1)", name).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				if err := tx.QueryRow(ctx, `INSERT INTO groups (name, note) VALUES ($1, 'Remnawave squad') RETURNING id`, name).Scan(&id); err != nil {
					return err
				}
				rep.Groups = append(rep.Groups, name)
			} else if err != nil {
				return err
			}
			squadGroup[uuid] = id
		}
		userSquads := map[string][]int64{}
		for _, m := range ex.Members {
			if g, ok := squadGroup[rwString(m, "internal_squad_uuid", "internalSquadUuid")]; ok {
				k := rwKey(m, "user_id", "userId", "user_uuid", "userUuid")
				userSquads[k] = append(userSquads[k], g)
			}
		}
		defaultGroup, err := s.defaultGroupID(ctx, tx)
		if err != nil {
			return err
		}

		now := s.now()
		idOf := map[string]int64{}
		for _, u := range users {
			enabled := u.status != "DISABLED"
			groups := append([]int64{}, userSquads[u.key]...)
			if opt.GroupID != 0 {
				groups = append(groups, opt.GroupID)
			}
			if len(groups) == 0 && defaultGroup != 0 {
				groups = []int64{defaultGroup}
			}
			groups = uniqueIDs(groups)
			st := policy.UserState{Enabled: enabled, ExpireAt: u.expireAt, TrafficLimit: u.limit, TrafficUsed: u.used, FirstUsedAt: u.firstUsedAt}
			status := st.Status(now)
			tags := []string{}
			if u.tag != "" {
				tags = []string{u.tag}
			}

			var existing int64
			err := tx.QueryRow(ctx, "SELECT id FROM users WHERE lower(username) = lower($1)", u.username).Scan(&existing)
			switch {
			case err == nil && opt.Existing == "skip":
				rep.Skipped++
				continue
			case err != nil && !errors.Is(err, pgx.ErrNoRows):
				return err
			}
			// The token and UUID must not belong to someone else here.
			var clash string
			cerr := tx.QueryRow(ctx, `SELECT username FROM users WHERE (sub_token = $1 OR vless_uuid = $2::text::uuid) AND id <> $3 LIMIT 1`,
				u.shortUUID, u.vless, existing).Scan(&clash)
			if cerr == nil {
				rep.Problems = append(rep.Problems, fmt.Sprintf("%s: its token or UUID is already used by %s here; skipped", u.username, clash))
				rep.Skipped++
				continue
			} else if !errors.Is(cerr, pgx.ErrNoRows) {
				return cerr
			}
			created := now
			if u.createdAt != nil {
				created = *u.createdAt
			}
			strategy := rwStrategies[u.strategy]

			var id int64
			if existing != 0 {
				id = existing
				if _, err := tx.Exec(ctx, `UPDATE users SET owner_id = $2, enabled = $3, status = $4, sub_token = $5,
					vless_uuid = $6::text::uuid, trojan_password = $7, ss_password = $8, traffic_limit_bytes = $9,
					traffic_used_bytes = $10, lifetime_used_bytes = $11, reset_strategy = $12, last_reset_at = $13, expire_at = $14,
					first_used_at = $15, device_limit = $16, note = $17, tags = $18, telegram_id = $19, email = $20,
					sub_revoked_at = $21, last_online_at = $22, hold_days = 0, updated_at = $23 WHERE id = $1`,
					id, owner, enabled, status, u.shortUUID, u.vless, u.trojan, u.ss, u.limit, u.used, u.lifetime, strategy,
					u.resetAt, u.expireAt, u.firstUsedAt, u.deviceLimit, u.note, tags, u.telegramID, u.email, u.revokedAt,
					u.onlineAt, now); err != nil {
					return userUniqueViolation(err)
				}
				rep.Updated++
			} else {
				if err := tx.QueryRow(ctx, `INSERT INTO users (username, owner_id, enabled, status, sub_token, vless_uuid,
					trojan_password, ss_password, traffic_limit_bytes, traffic_used_bytes, lifetime_used_bytes, reset_strategy,
					last_reset_at, expire_at, first_used_at, device_limit, note, tags, telegram_id, email, sub_revoked_at,
					last_online_at, created_by, created_at, updated_at)
					VALUES ($1, $2, $3, $4, $5, $6::text::uuid, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20,
					$21, $22, $23, $24, $25) RETURNING id`,
					u.username, owner, enabled, status, u.shortUUID, u.vless, u.trojan, u.ss, u.limit, u.used, u.lifetime, strategy,
					u.resetAt, u.expireAt, u.firstUsedAt, u.deviceLimit, u.note, tags, u.telegramID, u.email, u.revokedAt,
					u.onlineAt, a.ID, created, now).Scan(&id); err != nil {
					return userUniqueViolation(err)
				}
				rep.Created++
			}
			if err := setUserGroups(ctx, tx, id, groups); err != nil {
				return err
			}
			idOf[u.key] = id
		}

		for _, d := range ex.Devices {
			id, ok := idOf[rwKey(d, "user_id", "userId", "user_uuid", "userUuid")]
			hwid := rwString(d, "hwid")
			if !ok || hwid == "" {
				continue
			}
			first := rwTime(d, "created_at", "createdAt")
			last := rwTime(d, "updated_at", "updatedAt")
			if first == nil {
				first = &now
			}
			if last == nil {
				last = first
			}
			tag, err := tx.Exec(ctx, `INSERT INTO user_devices (user_id, hwid, platform, os_version, model, user_agent, ip, first_seen, last_seen)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (user_id, hwid) DO NOTHING`,
				id, hwid, rwString(d, "platform"), rwString(d, "os_version", "osVersion"), rwString(d, "device_model", "deviceModel"),
				rwString(d, "user_agent", "userAgent"), rwString(d, "request_ip", "requestIp"), *first, *last)
			if err != nil {
				return err
			}
			rep.Devices += int(tag.RowsAffected())
		}

		if err := audit(ctx, tx, a, "migrate.remnawave", "users", nil, "", map[string]any{
			"created": rep.Created, "updated": rep.Updated, "skipped": rep.Skipped, "groups": rep.Groups, "dryRun": opt.DryRun}); err != nil {
			return err
		}
		if opt.DryRun {
			return errDry
		}
		return nil
	})
	if err != nil && !errors.Is(err, errDry) {
		return nil, err
	}
	if !opt.DryRun && opt.SetPath && rep.SubPath != "" {
		if err := s.addSubPath(ctx, a, rep.SubPath); err != nil {
			rep.Problems = append(rep.Problems, "the subscription path could not be set: "+err.Error())
		}
	}
	return rep, nil
}

// addSubPath makes the panel serve p and build new links on it.
func (s *Service) addSubPath(ctx context.Context, a *Actor, p string) error {
	if err := CheckSubPath(p); err != nil {
		return err
	}
	st, err := s.SubscriptionSettings(ctx)
	if err != nil {
		return err
	}
	st.LinkPath = p
	_, err = s.SaveSubscriptionSettings(ctx, a, st)
	return err
}
