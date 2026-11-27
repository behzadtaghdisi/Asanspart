package policy

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// UserParams are the settings of a user that limits apply to.
type UserParams struct {
	Username string
	// TrafficBytes is the allowance; 0 is unlimited.
	TrafficBytes int64
	// Days is how long the user lasts; 0 is no end date.
	Days int
	// OnHold starts the days at the first connection.
	OnHold        bool
	Devices       int
	IPs           int
	SpeedDownMbps int
	SpeedUpMbps   int
	GroupIDs      []int64
	// PlanID is the plan the user was made from; 0 is none.
	PlanID int64
}

var usernameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,35}$`)

// ValidateUsername applies the panel-wide username rule: 3 to 36 letters,
// digits, dots, dashes or underscores, starting with a letter or digit. The
// same name works as a VPN login on every protocol.
func ValidateUsername(name string) error {
	if !usernameRe.MatchString(name) {
		return fmt.Errorf("use 3 to 36 letters, digits, '.', '-' or '_', starting with a letter or digit")
	}
	return nil
}

// UserCheck says which parts of CheckUser to run.
type UserCheck struct {
	// Username checks the name against the account's prefix and patterns.
	Username bool
	// AllocationPool is true when the user's owner has a pool charged by
	// allocation, which cannot pay for unlimited traffic.
	AllocationPool bool
}

// CheckUser checks user settings against effective limits.
func CheckUser(e Effective, p UserParams, c UserCheck) []FieldError {
	var errs fieldErrors
	l := e.Limits

	if c.Username {
		if err := ValidateUsername(p.Username); err != nil {
			errs.add("username", "invalid", err.Error())
		}
		if l.UsernamePrefix != nil && *l.UsernamePrefix != "" && !strings.HasPrefix(p.Username, *l.UsernamePrefix) {
			errs.add("username", "prefix", "the username must start with "+*l.UsernamePrefix)
		}
		for _, pat := range e.Patterns {
			if re, err := regexp.Compile(pat); err == nil && !re.MatchString(p.Username) {
				errs.add("username", "pattern", "the username does not match the required pattern "+pat)
				break
			}
		}
	}

	switch {
	case p.TrafficBytes < 0:
		errs.add("trafficLimitBytes", "negative", "cannot be negative")
	case p.TrafficBytes == 0:
		switch {
		case c.AllocationPool:
			errs.add("trafficLimitBytes", "unlimited_with_pool", "unlimited traffic cannot be paid from a traffic pool; set an allowance")
		case isFalse(l.AllowUnlimitedTraffic) || l.MaxTrafficBytes != nil:
			errs.add("trafficLimitBytes", "unlimited_not_allowed", "unlimited traffic is not allowed for you")
		}
	default:
		if l.MinTrafficBytes != nil && p.TrafficBytes < *l.MinTrafficBytes {
			errs.add("trafficLimitBytes", "below_min", fmt.Sprintf("at least %s", FormatBytes(*l.MinTrafficBytes)))
		}
		if l.MaxTrafficBytes != nil && p.TrafficBytes > *l.MaxTrafficBytes {
			errs.add("trafficLimitBytes", "above_max", fmt.Sprintf("at most %s", FormatBytes(*l.MaxTrafficBytes)))
		}
	}

	switch {
	case p.Days < 0:
		errs.add("days", "negative", "cannot be negative")
	case p.Days == 0:
		if p.OnHold {
			errs.add("days", "required", "starting at first connection needs a number of days")
		} else if isFalse(l.AllowUnlimitedDays) || l.MaxDays != nil {
			errs.add("days", "unlimited_not_allowed", "users without an end date are not allowed for you")
		}
	default:
		if l.MinDays != nil && p.Days < *l.MinDays {
			errs.add("days", "below_min", fmt.Sprintf("at least %d days", *l.MinDays))
		}
		if l.MaxDays != nil && p.Days > *l.MaxDays {
			errs.add("days", "above_max", fmt.Sprintf("at most %d days", *l.MaxDays))
		}
	}
	if p.OnHold && isFalse(l.AllowOnHold) {
		errs.add("onHold", "not_allowed", "starting at first connection is not allowed for you")
	}

	checkCap := func(field string, v int, maxv *int, what string) {
		switch {
		case v < 0:
			errs.add(field, "negative", "cannot be negative")
		case maxv != nil && v == 0:
			errs.add(field, "unlimited_not_allowed", fmt.Sprintf("set %s; at most %d", what, *maxv))
		case maxv != nil && v > *maxv:
			errs.add(field, "above_max", fmt.Sprintf("at most %d", *maxv))
		}
	}
	checkCap("deviceLimit", p.Devices, l.MaxDevices, "a device limit")
	checkCap("ipLimit", p.IPs, l.MaxIPs, "an IP limit")
	checkCap("speedDownMbps", p.SpeedDownMbps, l.MaxSpeedMbps, "a download speed")
	checkCap("speedUpMbps", p.SpeedUpMbps, l.MaxSpeedMbps, "an upload speed")

	if l.Groups != nil {
		for _, g := range p.GroupIDs {
			if !l.Groups.Has(g) {
				errs.add("groupIds", "not_allowed", fmt.Sprintf("group %d is not allowed for you", g))
				break
			}
		}
	}
	if isTrue(l.RequireGroup) && len(p.GroupIDs) == 0 {
		errs.add("groupIds", "required", "choose at least one group")
	}

	if p.PlanID == 0 {
		if isTrue(l.PlansOnly) {
			errs.add("planId", "required", "you can only create users from a plan")
		}
	} else if l.Plans != nil && !l.Plans.Has(p.PlanID) {
		errs.add("planId", "not_allowed", "this plan is not allowed for you")
	}
	return errs
}

func isTrue(b *bool) bool  { return b != nil && *b }
func isFalse(b *bool) bool { return b != nil && !*b }

// UserStatus is the state of a user as the nodes see it.
type UserStatus string

const (
	StatusActive   UserStatus = "active"
	StatusDisabled UserStatus = "disabled"
	StatusLimited  UserStatus = "limited"
	StatusExpired  UserStatus = "expired"
	StatusOnHold   UserStatus = "on_hold"
)

// UserState holds what decides a user's status.
type UserState struct {
	Enabled      bool
	HoldDays     int
	FirstUsedAt  *time.Time
	ExpireAt     *time.Time
	TrafficLimit int64
	TrafficUsed  int64
}

// Status returns the user's status at time now.
func (u UserState) Status(now time.Time) UserStatus {
	switch {
	case !u.Enabled:
		return StatusDisabled
	case u.HoldDays > 0 && u.FirstUsedAt == nil:
		return StatusOnHold
	case u.ExpireAt != nil && !now.Before(*u.ExpireAt):
		return StatusExpired
	case u.TrafficLimit > 0 && u.TrafficUsed >= u.TrafficLimit:
		return StatusLimited
	}
	return StatusActive
}

// Reset strategies for a user's used traffic.
const (
	ResetNever        = "never"
	ResetDay          = "day"
	ResetWeek         = "week"
	ResetMonth        = "month"
	ResetMonthRolling = "month_rolling"
	ResetYear         = "year"
	ResetEveryNDays   = "every_n_days"
	ResetJalaliMonth  = "jalali_month"
	ResetJalaliYear   = "jalali_year"
)

// ValidateReset checks a reset strategy and its interval.
func ValidateReset(strategy string, intervalDays int) error {
	switch strategy {
	case ResetNever, ResetDay, ResetWeek, ResetMonth, ResetMonthRolling, ResetYear, ResetJalaliMonth, ResetJalaliYear:
		if intervalDays != 0 {
			return fmt.Errorf("an interval only goes with %s", ResetEveryNDays)
		}
		return nil
	case ResetEveryNDays:
		if intervalDays < 1 || intervalDays > 365 {
			return fmt.Errorf("the interval must be 1 to 365 days")
		}
		return nil
	}
	return fmt.Errorf("unknown reset strategy %q", strategy)
}

// FormatBytes writes a byte count in binary units, such as "50 GiB".
func FormatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	v := float64(b) / float64(div)
	s := fmt.Sprintf("%.2f", v)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	return s + " " + []string{"KiB", "MiB", "GiB", "TiB", "PiB"}[exp]
}
