package core

import (
	"context"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// BulkAction changes many users at once: the ones listed in IDs, or every
// user matching Filter. Each user goes through the same checks as a single
// change, so limits and pools hold; users that cannot be changed are
// reported and the rest are changed.
type BulkAction struct {
	IDs    []int64     `json:"ids"`
	Filter *UserFilter `json:"filter"`
	// Action is add_days, add_traffic, enable, disable, reset, revoke,
	// delete, add_group, remove_group, ip_limit, device_limit or speed.
	Action string `json:"action"`
	// Days and TrafficBytes may be negative to take away.
	Days         int   `json:"days"`
	TrafficBytes int64 `json:"trafficBytes"`
	GroupID      int64 `json:"groupId"`
	// Value is the new limit for ip_limit and device_limit, and the download
	// speed in Mbps for speed (with UpValue the upload speed).
	Value   int `json:"value"`
	UpValue int `json:"upValue"`
}

// BulkFailure is a user a bulk action could not change.
type BulkFailure struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Error    string `json:"error"`
}

// BulkResult says what a bulk action did.
type BulkResult struct {
	Done    int           `json:"done"`
	Skipped int           `json:"skipped"`
	Failed  []BulkFailure `json:"failed"`
}

// maxBulk bounds one bulk action.
const maxBulk = 20000

// BulkUsers applies a bulk action.
func (s *Service) BulkUsers(ctx context.Context, a *Actor, in BulkAction) (*BulkResult, error) {
	if !a.Owner && a.Scope(policy.UsersBulk) == policy.ScopeNone {
		return nil, errForbidden("you may not change users in bulk")
	}
	switch in.Action {
	case "add_days":
		if in.Days == 0 {
			return nil, errInvalid("days", "empty", "give a number of days")
		}
	case "add_traffic":
		if in.TrafficBytes == 0 {
			return nil, errInvalid("trafficBytes", "empty", "give an amount of traffic")
		}
	case "add_group", "remove_group":
		if in.GroupID == 0 {
			return nil, errInvalid("groupId", "required", "choose a group")
		}
	case "ip_limit", "device_limit", "speed":
		if in.Value < 0 || in.UpValue < 0 {
			return nil, errInvalid("value", "negative", "cannot be negative")
		}
	case "enable", "disable", "reset", "revoke", "delete":
	default:
		return nil, errInvalid("action", "invalid", "unknown action")
	}
	ids := in.IDs
	if in.Filter != nil {
		f := *in.Filter
		f.Sort = "newest"
		ids = nil
		for off := 0; ; off += 500 {
			f.Page = Page{Limit: 500, Offset: off}
			users, total, err := s.ListUsers(ctx, a, f)
			if err != nil {
				return nil, err
			}
			for _, u := range users {
				ids = append(ids, u.ID)
			}
			if len(users) == 0 || off+500 >= total || len(ids) >= maxBulk {
				break
			}
		}
	}
	if len(ids) == 0 {
		return nil, errInvalid("ids", "empty", "choose at least one user")
	}
	if len(ids) > maxBulk {
		return nil, errInvalid("ids", "too_many", "at most 20000 users at once")
	}
	res := &BulkResult{Failed: []BulkFailure{}}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		skipped, err := s.bulkOne(ctx, a, id, in)
		switch {
		case err != nil:
			name := ""
			if u, gerr := s.getUser(ctx, s.DB, id, false); gerr == nil {
				name = u.Username
			}
			res.Failed = append(res.Failed, BulkFailure{ID: id, Username: name, Error: err.Error()})
		case skipped:
			res.Skipped++
		default:
			res.Done++
		}
	}
	return res, nil
}

func (s *Service) bulkOne(ctx context.Context, a *Actor, id int64, in BulkAction) (skipped bool, err error) {
	switch in.Action {
	case "enable", "disable":
		on := in.Action == "enable"
		_, err = s.UpdateUser(ctx, a, id, UserPatch{Enabled: &on})
		return false, err
	case "reset":
		_, err = s.ResetUserTraffic(ctx, a, id)
		return false, err
	case "revoke":
		_, err = s.RevokeUser(ctx, a, id)
		return false, err
	case "delete":
		return false, s.DeleteUser(ctx, a, id)
	case "ip_limit":
		_, err = s.UpdateUser(ctx, a, id, UserPatch{IPLimit: &in.Value})
		return false, err
	case "device_limit":
		_, err = s.UpdateUser(ctx, a, id, UserPatch{DeviceLimit: &in.Value})
		return false, err
	case "speed":
		_, err = s.UpdateUser(ctx, a, id, UserPatch{SpeedDownMbps: &in.Value, SpeedUpMbps: &in.UpValue})
		return false, err
	}

	u, err := s.GetUser(ctx, a, id)
	if err != nil {
		return false, err
	}
	switch in.Action {
	case "add_group", "remove_group":
		groups := []int64{}
		has := false
		for _, g := range u.GroupIDs {
			if g == in.GroupID {
				has = true
				if in.Action == "remove_group" {
					continue
				}
			}
			groups = append(groups, g)
		}
		if in.Action == "add_group" {
			if has {
				return true, nil
			}
			groups = append(groups, in.GroupID)
		} else if !has {
			return true, nil
		}
		_, err = s.UpdateUser(ctx, a, id, UserPatch{GroupIDs: &groups})
		return false, err
	case "add_days":
		if u.onHold() {
			days := max(u.HoldDays+in.Days, 1)
			_, err = s.UpdateUser(ctx, a, id, UserPatch{HoldDays: &days})
			return false, err
		}
		if u.ExpireAt == nil {
			return true, nil // no end date: nothing to add or take
		}
		if in.Days > 0 {
			_, err = s.ExtendUser(ctx, a, id, Extend{Days: in.Days})
			return false, err
		}
		t := u.ExpireAt.Add(time.Duration(in.Days) * 24 * time.Hour)
		_, err = s.UpdateUser(ctx, a, id, UserPatch{ExpireAt: Nullable[time.Time]{Set: true, Value: &t}})
		return false, err
	case "add_traffic":
		if u.TrafficLimitBytes == 0 {
			return true, nil // unlimited
		}
		if in.TrafficBytes > 0 {
			_, err = s.ExtendUser(ctx, a, id, Extend{TrafficBytes: in.TrafficBytes})
			return false, err
		}
		limit := max(u.TrafficLimitBytes+in.TrafficBytes, 1)
		_, err = s.UpdateUser(ctx, a, id, UserPatch{TrafficLimitBytes: &limit})
		return false, err
	}
	return false, errInvalid("action", "invalid", "unknown action")
}
