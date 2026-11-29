package core

import (
	"context"
	"sort"
	"strconv"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/policy"
	"github.com/behzadtaghdisi/asanspart/internal/sysinfo"
)

// Dashboard is the summary on the panel's first page. It counts only the
// users the account may see.
type Dashboard struct {
	Users struct {
		Total    int `json:"total"`
		Active   int `json:"active"`
		Disabled int `json:"disabled"`
		Limited  int `json:"limited"`
		Expired  int `json:"expired"`
		OnHold   int `json:"onHold"`
		Online   int `json:"online"`
		// ExpiringSoon counts active users that expire within three days.
		ExpiringSoon int `json:"expiringSoon"`
		// LowTraffic counts active users with less than a tenth of their
		// traffic left.
		LowTraffic int `json:"lowTraffic"`
	} `json:"users"`
	TrafficUsedBytes  int64      `json:"trafficUsedBytes"`
	LifetimeUsedBytes int64      `json:"lifetimeUsedBytes"`
	Daily             []DayUsage `json:"daily"`
	Nodes             *NodeStats `json:"nodes,omitempty"`
	// Server is the panel's own server, for accounts that may see nodes.
	Server               *sysinfo.Info `json:"server,omitempty"`
	OnlineWindowSeconds  int           `json:"onlineWindowSeconds"`
	ExpiringSoonDays     int           `json:"expiringSoonDays"`
	LowTrafficPercentage int           `json:"lowTrafficPercentage"`
}

// DayUsage is one day of traffic, in the panel's time zone.
type DayUsage struct {
	Day       string `json:"day"` // 2006-01-02
	UpBytes   int64  `json:"upBytes"`
	DownBytes int64  `json:"downBytes"`
}

// NodeStats summarizes the nodes, for accounts that may see them.
type NodeStats struct {
	Total       int   `json:"total"`
	Connected   int   `json:"connected"`
	Disabled    int   `json:"disabled"`
	OnlineUsers int   `json:"onlineUsers"`
	UpBytes     int64 `json:"upBytes"`
	DownBytes   int64 `json:"downBytes"`
}

const (
	onlineWindow     = 90 * time.Second
	expiringSoonDays = 3
	dashboardDays    = 14
)

// Dashboard returns the summary for an account.
func (s *Service) Dashboard(ctx context.Context, a *Actor) (*Dashboard, error) {
	var where string
	var args []any
	switch a.Scope(policy.UsersView) {
	case policy.ScopeAll:
		where = "TRUE"
	case policy.ScopeSubtree:
		where, args = "o.path LIKE $1", []any{a.Path + "%"}
	case policy.ScopeOwn:
		where, args = "u.owner_id = $1", []any{a.ID}
	default:
		return nil, errForbidden("you may not see users")
	}
	now := s.now()
	d := &Dashboard{Daily: []DayUsage{}, OnlineWindowSeconds: int(onlineWindow.Seconds()),
		ExpiringSoonDays: expiringSoonDays, LowTrafficPercentage: 10}
	n := strconv.Itoa(len(args) + 1)
	q := `SELECT count(*),
		count(*) FILTER (WHERE u.status = 'active'),
		count(*) FILTER (WHERE u.status = 'disabled'),
		count(*) FILTER (WHERE u.status = 'limited'),
		count(*) FILTER (WHERE u.status = 'expired'),
		count(*) FILTER (WHERE u.status = 'on_hold'),
		count(*) FILTER (WHERE u.last_online_at > $` + n + `),
		count(*) FILTER (WHERE u.status = 'active' AND u.expire_at IS NOT NULL AND u.expire_at < $` + strconv.Itoa(len(args)+2) + `),
		count(*) FILTER (WHERE u.status = 'active' AND u.traffic_limit_bytes > 0 AND u.traffic_used_bytes * 10 > u.traffic_limit_bytes * 9),
		coalesce(sum(u.traffic_used_bytes), 0), coalesce(sum(u.lifetime_used_bytes), 0)
		FROM users u JOIN admins o ON o.id = u.owner_id WHERE ` + where
	qa := append(append([]any{}, args...), now.Add(-onlineWindow), now.Add(expiringSoonDays*24*time.Hour))
	if err := s.DB.QueryRow(ctx, q, qa...).Scan(&d.Users.Total, &d.Users.Active, &d.Users.Disabled, &d.Users.Limited,
		&d.Users.Expired, &d.Users.OnHold, &d.Users.Online, &d.Users.ExpiringSoon, &d.Users.LowTraffic,
		&d.TrafficUsedBytes, &d.LifetimeUsedBytes); err != nil {
		return nil, err
	}

	// Daily traffic: hourly rows bucketed into days in the panel's zone.
	loc := s.Calendar.Loc
	if loc == nil {
		loc = time.Local
	}
	y, m, day := now.In(loc).Date()
	first := time.Date(y, m, day, 0, 0, 0, 0, loc).AddDate(0, 0, -(dashboardDays - 1))
	byDay := map[string]*DayUsage{}
	for i := 0; i < dashboardDays; i++ {
		k := first.AddDate(0, 0, i).Format("2006-01-02")
		d.Daily = append(d.Daily, DayUsage{Day: k})
	}
	for i := range d.Daily {
		byDay[d.Daily[i].Day] = &d.Daily[i]
	}
	rows, err := s.DB.Query(ctx, `SELECT uu.hour, sum(uu.up_bytes), sum(uu.down_bytes)
		FROM user_usage uu JOIN users u ON u.id = uu.user_id JOIN admins o ON o.id = u.owner_id
		WHERE `+where+` AND uu.hour >= $`+n+` GROUP BY uu.hour`, append(append([]any{}, args...), first.Add(-time.Hour))...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var h time.Time
		var up, down int64
		if err := rows.Scan(&h, &up, &down); err != nil {
			rows.Close()
			return nil, err
		}
		if b := byDay[h.In(loc).Format("2006-01-02")]; b != nil {
			b.UpBytes += up
			b.DownBytes += down
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if a.Scope(policy.NodesView) != policy.ScopeNone {
		var ns NodeStats
		if err := s.DB.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE connected AND enabled),
			count(*) FILTER (WHERE NOT enabled), coalesce(sum(online_users), 0),
			coalesce(sum(traffic_up_bytes), 0), coalesce(sum(traffic_down_bytes), 0) FROM nodes`).Scan(
			&ns.Total, &ns.Connected, &ns.Disabled, &ns.OnlineUsers, &ns.UpBytes, &ns.DownBytes); err != nil {
			return nil, err
		}
		d.Nodes = &ns
		info := sysinfo.Default.Read()
		d.Server = &info
	}
	return d, nil
}

// NodeUsage is a user's traffic through one node over a period.
type NodeUsage struct {
	NodeID    int64  `json:"nodeId"`
	NodeName  string `json:"nodeName"`
	UpBytes   int64  `json:"upBytes"`
	DownBytes int64  `json:"downBytes"`
}

// UserUsage is a user's traffic per day, and per node, over the last days.
type UserUsage struct {
	Daily []DayUsage  `json:"daily"`
	Nodes []NodeUsage `json:"nodes"`
}

// UserUsageFor returns a user's usage for the panel (checking access).
func (s *Service) UserUsageFor(ctx context.Context, a *Actor, id int64, days int) (*UserUsage, error) {
	if _, err := s.GetUser(ctx, a, id); err != nil {
		return nil, err
	}
	return s.UserUsageOf(ctx, id, days)
}

// UserUsageOf returns a user's usage over the last days (1 to 90), in the
// panel's time zone.
func (s *Service) UserUsageOf(ctx context.Context, id int64, days int) (*UserUsage, error) {
	days = min(max(days, 1), 90)
	loc := s.Calendar.Loc
	if loc == nil {
		loc = time.Local
	}
	y, m, d := s.now().In(loc).Date()
	first := time.Date(y, m, d, 0, 0, 0, 0, loc).AddDate(0, 0, -(days - 1))
	out := &UserUsage{Daily: make([]DayUsage, days), Nodes: []NodeUsage{}}
	byDay := map[string]*DayUsage{}
	for i := range out.Daily {
		out.Daily[i].Day = first.AddDate(0, 0, i).Format("2006-01-02")
		byDay[out.Daily[i].Day] = &out.Daily[i]
	}
	rows, err := s.DB.Query(ctx, `SELECT uu.hour, uu.node_id, coalesce(n.name, ''), uu.up_bytes, uu.down_bytes
		FROM user_usage uu LEFT JOIN nodes n ON n.id = uu.node_id WHERE uu.user_id = $1 AND uu.hour >= $2`, id, first.Add(-time.Hour))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	nodes := map[int64]*NodeUsage{}
	for rows.Next() {
		var h time.Time
		var nodeID int64
		var name string
		var up, down int64
		if err := rows.Scan(&h, &nodeID, &name, &up, &down); err != nil {
			return nil, err
		}
		if b := byDay[h.In(loc).Format("2006-01-02")]; b != nil {
			b.UpBytes += up
			b.DownBytes += down
			n := nodes[nodeID]
			if n == nil {
				n = &NodeUsage{NodeID: nodeID, NodeName: name}
				nodes[nodeID] = n
			}
			n.UpBytes += up
			n.DownBytes += down
		}
	}
	for _, n := range nodes {
		out.Nodes = append(out.Nodes, *n)
	}
	sort.Slice(out.Nodes, func(i, j int) bool {
		return out.Nodes[i].UpBytes+out.Nodes[i].DownBytes > out.Nodes[j].UpBytes+out.Nodes[j].DownBytes
	})
	return out, rows.Err()
}
