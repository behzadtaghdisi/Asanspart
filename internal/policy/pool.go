package policy

import (
	"fmt"
	"time"
)

// Pool is a reseller's shared traffic allowance.
type Pool struct {
	Total int64 `json:"totalBytes"`
	Used  int64 `json:"usedBytes"`
}

// Remaining returns the traffic left, never below zero.
func (p Pool) Remaining() int64 { return max(p.Total-p.Used, 0) }

// AccountState is the state of a panel account.
type AccountState string

const (
	AccountActive    AccountState = "active"
	AccountDisabled  AccountState = "disabled"
	AccountExpired   AccountState = "expired"
	AccountExhausted AccountState = "exhausted"
)

// StateOf returns an account's own state. pool is nil for accounts without one.
func StateOf(enabled bool, expireAt *time.Time, pool *Pool, now time.Time) AccountState {
	switch {
	case !enabled:
		return AccountDisabled
	case expireAt != nil && !now.Before(*expireAt):
		return AccountExpired
	case pool != nil && pool.Used >= pool.Total:
		return AccountExhausted
	}
	return AccountActive
}

// SuspendsUsers reports whether an account in this state stops its users.
// A switched-off account always does; an expired or exhausted one does when
// its limits say so.
func SuspendsUsers(state AccountState, action ExhaustAction) bool {
	switch state {
	case AccountDisabled:
		return true
	case AccountExpired, AccountExhausted:
		return action == ExhaustSuspendUsers
	}
	return false
}

// Mode returns the pool mode of effective limits; allocation by default.
func (e Effective) Mode() PoolMode {
	if e.PoolMode != nil {
		return *e.PoolMode
	}
	return PoolAllocation
}

// Exhaustion returns what happens when the account runs out.
func (e Effective) Exhaustion() ExhaustAction {
	if e.OnExhaustion != nil {
		return *e.OnExhaustion
	}
	return ExhaustBlockNew
}

// RefundsEnabled reports whether unused allocations go back to the pool.
func (e Effective) RefundsEnabled() bool { return isTrue(e.Refunds) }

// Charges in bytes against a pool. Positive takes from the pool, negative
// gives back. In usage mode nothing is charged up front: the traffic users
// move is charged as it is counted.

// CreateCharge is the charge for a new user with this allowance.
func CreateCharge(mode PoolMode, trafficBytes int64) int64 {
	if mode == PoolAllocation {
		return trafficBytes
	}
	return 0
}

// LimitChangeCharge is the charge for changing a user's allowance. Lowering
// it refunds only traffic the user has not used, and only if refunds are on.
func LimitChangeCharge(mode PoolMode, refunds bool, oldLimit, newLimit, used int64) int64 {
	if mode != PoolAllocation || newLimit == oldLimit {
		return 0
	}
	if newLimit > oldLimit {
		return newLimit - oldLimit
	}
	if !refunds {
		return 0
	}
	floor := max(newLimit, used)
	if floor >= oldLimit {
		return 0
	}
	return -(oldLimit - floor)
}

// ResetCharge is the charge for setting a user's used traffic back to zero:
// the user gets that much traffic again.
func ResetCharge(mode PoolMode, used int64) int64 {
	if mode == PoolAllocation {
		return used
	}
	return 0
}

// DeleteRefund is the (negative) charge when a user is deleted.
func DeleteRefund(mode PoolMode, refunds bool, limit, used int64) int64 {
	if mode != PoolAllocation || !refunds || limit <= used {
		return 0
	}
	return -(limit - used)
}

// InsufficientPool is returned when a charge does not fit in a pool.
type InsufficientPool struct {
	Need, Left int64
}

func (e *InsufficientPool) Error() string {
	return fmt.Sprintf("the traffic pool has %s left, %s is needed", FormatBytes(e.Left), FormatBytes(e.Need))
}

// CheckCharge fails when a positive charge is more than the pool has left.
// Accounts without a pool (nil) can pay anything.
func CheckCharge(pool *Pool, charge int64) error {
	if pool == nil || charge <= 0 {
		return nil
	}
	if charge > pool.Remaining() {
		return &InsufficientPool{Need: charge, Left: pool.Remaining()}
	}
	return nil
}
