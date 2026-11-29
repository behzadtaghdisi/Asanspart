package core

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/behzadtaghdisi/asanspart/internal/node/nodeapi"
)

// LimitSettings controls how nodes enforce users' limits.
type LimitSettings struct {
	// Exact keeps the traffic of users with a traffic limit counted as it
	// moves. Xray's splice (XTLS Vision) moves data inside the kernel and
	// counts it only when a connection closes, so one long download could go
	// past the limit unseen. Exact turns splice off for those users only.
	Exact bool `json:"exact"`
}

const limitSettingsKey = "limits"

// DefaultLimitSettings are used until the settings are saved.
func DefaultLimitSettings() LimitSettings { return LimitSettings{Exact: true} }

// LimitSettings returns the saved limit settings.
func (s *Service) LimitSettings(ctx context.Context) (LimitSettings, error) {
	v := DefaultLimitSettings()
	return v, s.loadSetting(ctx, limitSettingsKey, &v)
}

// GetLimitSettings is LimitSettings for the settings page.
func (s *Service) GetLimitSettings(ctx context.Context, a *Actor) (LimitSettings, error) {
	if err := s.canManageInbounds(a); err != nil {
		return LimitSettings{}, err
	}
	return s.LimitSettings(ctx)
}

// SaveLimitSettings stores the limit settings.
func (s *Service) SaveLimitSettings(ctx context.Context, a *Actor, in LimitSettings) (LimitSettings, error) {
	if err := s.canManageInbounds(a); err != nil {
		return in, err
	}
	return in, s.storeSetting(ctx, a, limitSettingsKey, "settings.limits", in)
}

// loadSetting reads a JSON setting into v; v keeps its value when the
// setting was never saved.
func (s *Service) loadSetting(ctx context.Context, key string, v any) error {
	var raw []byte
	err := s.DB.QueryRow(ctx, "SELECT value FROM settings WHERE key = $1", key).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// storeSetting saves a JSON setting and audits it.
func (s *Service) storeSetting(ctx context.Context, a *Actor, key, action string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, b); err != nil {
			return err
		}
		return audit(ctx, tx, a, action, "settings", key, key, v)
	})
}

// NodeLimits returns the limits a node enforces on its own for the users it
// serves: speed, addresses, end date and the traffic they have left. The
// traffic left is in the node's real bytes (before its multiplier) and is
// counted from the traffic the panel has saved, which is what the node's
// acknowledged batch covers.
func (s *Service) NodeLimits(ctx context.Context, nodeID int64) (map[int64]nodeapi.UserLimit, error) {
	var mult float64
	if err := s.DB.QueryRow(ctx, "SELECT traffic_multiplier FROM nodes WHERE id = $1", nodeID).Scan(&mult); err != nil {
		return nil, err
	}
	rows, err := s.DB.Query(ctx, `SELECT DISTINCT u.id, u.traffic_limit_bytes, u.traffic_used_bytes, u.expire_at, u.ip_limit,
			u.speed_down_mbps, u.speed_up_mbps
		FROM users u
		JOIN user_groups ug ON ug.user_id = u.id
		JOIN groups g ON g.id = ug.group_id AND g.enabled
		JOIN node_inbounds ni ON ni.node_id = $1
		WHERE u.status IN ('active', 'on_hold')
		  AND (u.traffic_limit_bytes > 0 OR u.expire_at IS NOT NULL OR u.ip_limit > 0 OR u.speed_down_mbps > 0 OR u.speed_up_mbps > 0)
		  AND (g.all_inbounds OR EXISTS (SELECT 1 FROM group_inbounds gi WHERE gi.group_id = g.id AND gi.inbound_id = ni.inbound_id))`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]nodeapi.UserLimit{}
	for rows.Next() {
		var id, limit, used int64
		var expire *time.Time
		var ips, down, up int
		if err := rows.Scan(&id, &limit, &used, &expire, &ips, &down, &up); err != nil {
			return nil, err
		}
		l := nodeapi.UserLimit{IPs: ips, SpeedDown: int64(down) * 125_000, SpeedUp: int64(up) * 125_000}
		if expire != nil {
			l.Expire = expire.Unix()
		}
		if limit > 0 && mult > 0 {
			q := int64(math.Ceil(float64(max(limit-used, 0)) / mult))
			l.Quota = &q
		}
		out[id] = l
	}
	return out, rows.Err()
}

// UserConnection is where a user is connected from on one node.
type UserConnection struct {
	NodeID   int64    `json:"nodeId"`
	NodeName string   `json:"nodeName,omitempty"`
	IPs      []string `json:"ips"`
}

// ListenerSettings override the subscription listener of the config file;
// they take effect when the panel starts. Nil keeps the config file's value.
type ListenerSettings struct {
	// SubListen is the address of the separate subscription listener, such
	// as ":2096"; empty turns it off.
	SubListen *string `json:"subListen,omitempty"`
	// SubBaseURL is the public address links are built from, such as
	// "https://sub.example.com:2096"; empty builds them from the request.
	SubBaseURL *string `json:"subBaseUrl,omitempty"`
}

const listenerSettingsKey = "listeners"

// ListenerSettings returns the saved listener settings.
func (s *Service) ListenerSettings(ctx context.Context) (ListenerSettings, error) {
	var v ListenerSettings
	return v, s.loadSetting(ctx, listenerSettingsKey, &v)
}

// SaveListenerSettings checks and stores the listener settings; panelListen
// is the panel's own address, which the subscription listener must not use.
func (s *Service) SaveListenerSettings(ctx context.Context, a *Actor, in ListenerSettings, panelListen string) (ListenerSettings, error) {
	if !a.Owner {
		return in, errForbidden("only the owner may change the panel's addresses")
	}
	if in.SubListen != nil {
		v := strings.TrimSpace(*in.SubListen)
		if v != "" {
			if !strings.Contains(v, ":") {
				v = ":" + v
			}
			host, port, err := net.SplitHostPort(v)
			p, perr := strconv.Atoi(port)
			if err != nil || perr != nil || p < 1 || p > 65535 {
				return in, errInvalid("subListen", "invalid", "use a port such as 2096, or an address such as 0.0.0.0:2096")
			}
			if _, pp, err := net.SplitHostPort(panelListen); err == nil && pp == port {
				return in, errInvalid("subListen", "taken", "the panel itself uses this port")
			}
			v = net.JoinHostPort(host, port)
		}
		in.SubListen = &v
	}
	if in.SubBaseURL != nil {
		v := strings.TrimRight(strings.TrimSpace(*in.SubBaseURL), "/")
		if v != "" && !strings.HasPrefix(v, "http://") && !strings.HasPrefix(v, "https://") {
			return in, errInvalid("subBaseUrl", "invalid", "the address must start with https:// or http://")
		}
		in.SubBaseURL = &v
	}
	return in, s.storeSetting(ctx, a, listenerSettingsKey, "settings.listeners", in)
}
