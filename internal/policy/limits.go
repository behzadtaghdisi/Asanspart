package policy

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// PoolMode is how a reseller's traffic pool is charged.
type PoolMode string

const (
	// PoolAllocation charges the pool with a user's whole allowance when the
	// user is created or extended.
	PoolAllocation PoolMode = "allocation"
	// PoolUsage charges the pool with the traffic users actually move.
	PoolUsage PoolMode = "usage"
)

// ExhaustAction is what happens when a reseller's pool or end date runs out.
type ExhaustAction string

const (
	// ExhaustBlockNew stops the reseller from creating or extending users;
	// existing users keep working.
	ExhaustBlockNew ExhaustAction = "block_new"
	// ExhaustSuspendUsers also stops every user of the reseller.
	ExhaustSuspendUsers ExhaustAction = "suspend_users"
)

// IDSet is a list of allowed IDs. A nil *IDSet means "any"; an empty one
// means "none".
type IDSet []int64

// Has reports whether id is in the set.
func (s IDSet) Has(id int64) bool { return slices.Contains(s, id) }

// Limits are the rules a panel account works within. Every field is optional:
// a role holds defaults, an account overrides them, and nil means no rule.
type Limits struct {
	// Pool behaviour.
	PoolMode     *PoolMode      `json:"poolMode,omitempty"`
	OnExhaustion *ExhaustAction `json:"onExhaustion,omitempty"`
	// Refunds returns unused allocated traffic to the pool when a user is
	// deleted or its allowance is lowered.
	Refunds *bool `json:"refunds,omitempty"`
	// TrafficMultiplier scales the traffic of this account's users when it is
	// charged to the pool in usage mode.
	TrafficMultiplier *float64 `json:"trafficMultiplier,omitempty"`

	// Counts.
	MaxUsers            *int   `json:"maxUsers,omitempty"`
	MaxActiveUsers      *int   `json:"maxActiveUsers,omitempty"`
	MaxOnlineUsers      *int   `json:"maxOnlineUsers,omitempty"`
	MaxUsersPerHour     *int   `json:"maxUsersPerHour,omitempty"`
	MaxUsersPerDay      *int   `json:"maxUsersPerDay,omitempty"`
	MaxAllocPerDayBytes *int64 `json:"maxAllocPerDayBytes,omitempty"`
	// MaxSubAccounts caps every account below this one, at all levels, not
	// only its direct children.
	MaxSubAccounts *int `json:"maxSubAccounts,omitempty"`
	// MaxSubLevels is how many levels of accounts may exist below this one:
	// 0 means it cannot create sub-accounts, 1 means its sub-accounts cannot
	// create their own, and so on. Each level down has one less.
	MaxSubLevels *int `json:"maxSubLevels,omitempty"`

	// Bounds for each user.
	MinTrafficBytes       *int64 `json:"minTrafficBytes,omitempty"`
	MaxTrafficBytes       *int64 `json:"maxTrafficBytes,omitempty"`
	MinDays               *int   `json:"minDays,omitempty"`
	MaxDays               *int   `json:"maxDays,omitempty"`
	MaxDevices            *int   `json:"maxDevices,omitempty"`
	MaxIPs                *int   `json:"maxIps,omitempty"`
	MaxSpeedMbps          *int   `json:"maxSpeedMbps,omitempty"`
	MaxResetsPerUser      *int   `json:"maxResetsPerUser,omitempty"`
	AllowUnlimitedTraffic *bool  `json:"allowUnlimitedTraffic,omitempty"`
	AllowUnlimitedDays    *bool  `json:"allowUnlimitedDays,omitempty"`
	AllowOnHold           *bool  `json:"allowOnHold,omitempty"`

	// Access.
	Groups          *IDSet  `json:"groups,omitempty"`
	RequireGroup    *bool   `json:"requireGroup,omitempty"`
	Plans           *IDSet  `json:"plans,omitempty"`
	PlansOnly       *bool   `json:"plansOnly,omitempty"`
	UsernamePrefix  *string `json:"usernamePrefix,omitempty"`
	UsernamePattern *string `json:"usernamePattern,omitempty"`
}

// Validate checks that the limits make sense on their own.
func (l *Limits) Validate() []FieldError {
	var errs fieldErrors
	if l.PoolMode != nil && *l.PoolMode != PoolAllocation && *l.PoolMode != PoolUsage {
		errs.add("poolMode", "invalid", "pool mode must be allocation or usage")
	}
	if l.OnExhaustion != nil && *l.OnExhaustion != ExhaustBlockNew && *l.OnExhaustion != ExhaustSuspendUsers {
		errs.add("onExhaustion", "invalid", "must be block_new or suspend_users")
	}
	if m := l.TrafficMultiplier; m != nil && (*m < 0 || *m > 100) {
		errs.add("trafficMultiplier", "invalid", "must be between 0 and 100")
	}
	for name, v := range map[string]*int{
		"maxUsers": l.MaxUsers, "maxActiveUsers": l.MaxActiveUsers, "maxOnlineUsers": l.MaxOnlineUsers,
		"maxUsersPerHour": l.MaxUsersPerHour, "maxUsersPerDay": l.MaxUsersPerDay, "maxSubAccounts": l.MaxSubAccounts, "maxSubLevels": l.MaxSubLevels,
		"minDays": l.MinDays, "maxDays": l.MaxDays, "maxDevices": l.MaxDevices, "maxIps": l.MaxIPs,
		"maxSpeedMbps": l.MaxSpeedMbps, "maxResetsPerUser": l.MaxResetsPerUser,
	} {
		if v != nil && *v < 0 {
			errs.add(name, "negative", "cannot be negative")
		}
	}
	for name, v := range map[string]*int64{
		"maxAllocPerDayBytes": l.MaxAllocPerDayBytes, "minTrafficBytes": l.MinTrafficBytes, "maxTrafficBytes": l.MaxTrafficBytes,
	} {
		if v != nil && *v < 0 {
			errs.add(name, "negative", "cannot be negative")
		}
	}
	if l.MinTrafficBytes != nil && l.MaxTrafficBytes != nil && *l.MinTrafficBytes > *l.MaxTrafficBytes {
		errs.add("minTrafficBytes", "min_above_max", "the minimum traffic is above the maximum")
	}
	if l.MinDays != nil && l.MaxDays != nil && *l.MinDays > *l.MaxDays {
		errs.add("minDays", "min_above_max", "the minimum days are above the maximum")
	}
	if l.UsernamePattern != nil && *l.UsernamePattern != "" {
		if _, err := regexp.Compile(*l.UsernamePattern); err != nil {
			errs.add("usernamePattern", "invalid", "invalid regular expression: "+err.Error())
		}
	}
	return errs
}

// Merge returns base with every field that over sets replaced.
func Merge(base, over Limits) Limits {
	out := base
	mergePtr(&out.PoolMode, over.PoolMode)
	mergePtr(&out.OnExhaustion, over.OnExhaustion)
	mergePtr(&out.Refunds, over.Refunds)
	mergePtr(&out.TrafficMultiplier, over.TrafficMultiplier)
	mergePtr(&out.MaxUsers, over.MaxUsers)
	mergePtr(&out.MaxActiveUsers, over.MaxActiveUsers)
	mergePtr(&out.MaxOnlineUsers, over.MaxOnlineUsers)
	mergePtr(&out.MaxUsersPerHour, over.MaxUsersPerHour)
	mergePtr(&out.MaxUsersPerDay, over.MaxUsersPerDay)
	mergePtr(&out.MaxAllocPerDayBytes, over.MaxAllocPerDayBytes)
	mergePtr(&out.MaxSubAccounts, over.MaxSubAccounts)
	mergePtr(&out.MaxSubLevels, over.MaxSubLevels)
	mergePtr(&out.MinTrafficBytes, over.MinTrafficBytes)
	mergePtr(&out.MaxTrafficBytes, over.MaxTrafficBytes)
	mergePtr(&out.MinDays, over.MinDays)
	mergePtr(&out.MaxDays, over.MaxDays)
	mergePtr(&out.MaxDevices, over.MaxDevices)
	mergePtr(&out.MaxIPs, over.MaxIPs)
	mergePtr(&out.MaxSpeedMbps, over.MaxSpeedMbps)
	mergePtr(&out.MaxResetsPerUser, over.MaxResetsPerUser)
	mergePtr(&out.AllowUnlimitedTraffic, over.AllowUnlimitedTraffic)
	mergePtr(&out.AllowUnlimitedDays, over.AllowUnlimitedDays)
	mergePtr(&out.AllowOnHold, over.AllowOnHold)
	mergePtr(&out.Groups, over.Groups)
	mergePtr(&out.RequireGroup, over.RequireGroup)
	mergePtr(&out.Plans, over.Plans)
	mergePtr(&out.PlansOnly, over.PlansOnly)
	mergePtr(&out.UsernamePrefix, over.UsernamePrefix)
	mergePtr(&out.UsernamePattern, over.UsernamePattern)
	return out
}

func mergePtr[T any](dst **T, src *T) {
	if src != nil {
		*dst = src
	}
}

// Effective are the limits that apply to one account once its role, its own
// overrides and every ancestor's limits are combined.
type Effective struct {
	Limits
	// Patterns holds the username patterns of the account and every ancestor;
	// a username must match all of them.
	Patterns []string `json:"patterns,omitempty"`
}

// Unlimited are the effective limits of an owner: no rules at all.
func Unlimited() Effective { return Effective{} }

// Chain computes effective limits from the root of the account tree down.
// Each level gives its role's limits and its own overrides; levels without
// limits (owners) pass nil for both.
func Chain(levels ...[2]*Limits) Effective {
	eff := Unlimited()
	for _, lv := range levels {
		var own Limits
		if lv[0] != nil {
			own = *lv[0]
		}
		if lv[1] != nil {
			own = Merge(own, *lv[1])
		}
		eff = Clamp(own, eff)
	}
	return eff
}

// Clamp tightens an account's own limits by its parent's effective limits, so
// a sub-account can never do more than the account above it.
func Clamp(own Limits, parent Effective) Effective {
	out := Effective{Limits: own}
	p := parent.Limits

	out.MaxUsers = minPtr(own.MaxUsers, p.MaxUsers)
	out.MaxActiveUsers = minPtr(own.MaxActiveUsers, p.MaxActiveUsers)
	out.MaxOnlineUsers = minPtr(own.MaxOnlineUsers, p.MaxOnlineUsers)
	out.MaxUsersPerHour = minPtr(own.MaxUsersPerHour, p.MaxUsersPerHour)
	out.MaxUsersPerDay = minPtr(own.MaxUsersPerDay, p.MaxUsersPerDay)
	out.MaxAllocPerDayBytes = minPtr(own.MaxAllocPerDayBytes, p.MaxAllocPerDayBytes)
	out.MaxSubAccounts = minPtr(own.MaxSubAccounts, p.MaxSubAccounts)
	// One level is used up by this account itself.
	out.MaxSubLevels = minPtr(own.MaxSubLevels, childLevels(p.MaxSubLevels))
	out.MaxTrafficBytes = minPtr(own.MaxTrafficBytes, p.MaxTrafficBytes)
	out.MaxDays = minPtr(own.MaxDays, p.MaxDays)
	out.MaxDevices = minPtr(own.MaxDevices, p.MaxDevices)
	out.MaxIPs = minPtr(own.MaxIPs, p.MaxIPs)
	out.MaxSpeedMbps = minPtr(own.MaxSpeedMbps, p.MaxSpeedMbps)
	out.MaxResetsPerUser = minPtr(own.MaxResetsPerUser, p.MaxResetsPerUser)
	out.MinTrafficBytes = maxPtr(own.MinTrafficBytes, p.MinTrafficBytes)
	out.MinDays = maxPtr(own.MinDays, p.MinDays)

	out.AllowUnlimitedTraffic = andPtr(own.AllowUnlimitedTraffic, p.AllowUnlimitedTraffic)
	out.AllowUnlimitedDays = andPtr(own.AllowUnlimitedDays, p.AllowUnlimitedDays)
	out.AllowOnHold = andPtr(own.AllowOnHold, p.AllowOnHold)
	out.RequireGroup = orPtr(own.RequireGroup, p.RequireGroup)
	out.PlansOnly = orPtr(own.PlansOnly, p.PlansOnly)

	// A parent that stops its users when it runs out makes every account
	// below it do the same: a sub-reseller cannot keep users running that
	// its parent's rule would stop.
	if p.OnExhaustion != nil && *p.OnExhaustion == ExhaustSuspendUsers {
		out.OnExhaustion = p.OnExhaustion
	}

	out.Groups = intersect(own.Groups, p.Groups)
	out.Plans = intersect(own.Plans, p.Plans)

	// A prefix must extend the parent's prefix.
	if p.UsernamePrefix != nil && *p.UsernamePrefix != "" {
		if own.UsernamePrefix == nil || !strings.HasPrefix(*own.UsernamePrefix, *p.UsernamePrefix) {
			out.UsernamePrefix = p.UsernamePrefix
		}
	}
	out.Patterns = append([]string{}, parent.Patterns...)
	if own.UsernamePattern != nil && *own.UsernamePattern != "" {
		out.Patterns = append(out.Patterns, *own.UsernamePattern)
	}
	out.UsernamePattern = nil
	return out
}

// childLevels is how many levels an account directly below one with the
// given limit may still have.
func childLevels(p *int) *int {
	if p == nil {
		return nil
	}
	return ptr(max(*p-1, 0))
}

func minPtr[T int | int64](a, b *T) *T {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	case *b < *a:
		return b
	}
	return a
}

func maxPtr[T int | int64](a, b *T) *T {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	case *b > *a:
		return b
	}
	return a
}

// andPtr: allowed only if neither forbids it.
func andPtr(a, b *bool) *bool {
	if (a != nil && !*a) || (b != nil && !*b) {
		return ptr(false)
	}
	if a != nil {
		return a
	}
	return b
}

// orPtr: required if either requires it.
func orPtr(a, b *bool) *bool {
	if (a != nil && *a) || (b != nil && *b) {
		return ptr(true)
	}
	if a != nil {
		return a
	}
	return b
}

func intersect(a, b *IDSet) *IDSet {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	}
	out := IDSet{}
	for _, id := range *a {
		if b.Has(id) {
			out = append(out, id)
		}
	}
	return &out
}

// ExceedsParent lists the limits set in own that are more generous than the
// parent allows. It is used to reject such edits instead of silently
// clamping them. Fields left unset inherit the parent's value and are fine.
func ExceedsParent(own Limits, parent Effective) []FieldError {
	var errs fieldErrors
	p := parent.Limits
	checkMax := func(field string, o, pp *int64) {
		if pp != nil && o != nil && *o > *pp {
			errs.add(field, "above_parent", fmt.Sprintf("cannot be more than your own limit (%d)", *pp))
		}
	}
	i64 := func(v *int) *int64 {
		if v == nil {
			return nil
		}
		x := int64(*v)
		return &x
	}
	checkMax("maxUsers", i64(own.MaxUsers), i64(p.MaxUsers))
	checkMax("maxActiveUsers", i64(own.MaxActiveUsers), i64(p.MaxActiveUsers))
	checkMax("maxOnlineUsers", i64(own.MaxOnlineUsers), i64(p.MaxOnlineUsers))
	checkMax("maxUsersPerHour", i64(own.MaxUsersPerHour), i64(p.MaxUsersPerHour))
	checkMax("maxUsersPerDay", i64(own.MaxUsersPerDay), i64(p.MaxUsersPerDay))
	checkMax("maxAllocPerDayBytes", own.MaxAllocPerDayBytes, p.MaxAllocPerDayBytes)
	checkMax("maxSubAccounts", i64(own.MaxSubAccounts), i64(p.MaxSubAccounts))
	if c := childLevels(p.MaxSubLevels); c != nil && own.MaxSubLevels != nil && *own.MaxSubLevels > *c {
		errs.add("maxSubLevels", "above_parent", fmt.Sprintf("cannot be more than %d: one level less than yours", *c))
	}
	checkMax("maxTrafficBytes", own.MaxTrafficBytes, p.MaxTrafficBytes)
	checkMax("maxDays", i64(own.MaxDays), i64(p.MaxDays))
	checkMax("maxDevices", i64(own.MaxDevices), i64(p.MaxDevices))
	checkMax("maxIps", i64(own.MaxIPs), i64(p.MaxIPs))
	checkMax("maxSpeedMbps", i64(own.MaxSpeedMbps), i64(p.MaxSpeedMbps))
	checkMax("maxResetsPerUser", i64(own.MaxResetsPerUser), i64(p.MaxResetsPerUser))
	if p.MinTrafficBytes != nil && own.MinTrafficBytes != nil && *own.MinTrafficBytes < *p.MinTrafficBytes {
		errs.add("minTrafficBytes", "below_parent", "cannot be less than your own minimum")
	}
	if p.MinDays != nil && own.MinDays != nil && *own.MinDays < *p.MinDays {
		errs.add("minDays", "below_parent", "cannot be less than your own minimum")
	}
	for field, pair := range map[string][2]*bool{
		"allowUnlimitedTraffic": {own.AllowUnlimitedTraffic, p.AllowUnlimitedTraffic},
		"allowUnlimitedDays":    {own.AllowUnlimitedDays, p.AllowUnlimitedDays},
		"allowOnHold":           {own.AllowOnHold, p.AllowOnHold},
	} {
		if pair[1] != nil && !*pair[1] && pair[0] != nil && *pair[0] {
			errs.add(field, "above_parent", "you are not allowed this yourself")
		}
	}
	for field, pair := range map[string][2]*IDSet{"groups": {own.Groups, p.Groups}, "plans": {own.Plans, p.Plans}} {
		if pair[1] == nil || pair[0] == nil {
			continue
		}
		for _, id := range *pair[0] {
			if !pair[1].Has(id) {
				errs.add(field, "above_parent", fmt.Sprintf("%s %d is not allowed for you", strings.TrimSuffix(field, "s"), id))
				break
			}
		}
	}
	if p.UsernamePrefix != nil && *p.UsernamePrefix != "" &&
		own.UsernamePrefix != nil && !strings.HasPrefix(*own.UsernamePrefix, *p.UsernamePrefix) {
		errs.add("usernamePrefix", "above_parent", "the prefix must start with your own prefix "+*p.UsernamePrefix)
	}
	return errs
}

// FieldError is a validation failure on one field.
type FieldError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e FieldError) Error() string { return e.Field + ": " + e.Message }

type fieldErrors []FieldError

func (fe *fieldErrors) add(field, code, msg string) {
	*fe = append(*fe, FieldError{Field: field, Code: code, Message: msg})
}
