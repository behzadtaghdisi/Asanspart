package policy

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

const gib = int64(1) << 30

func codes(errs []FieldError) []string {
	var out []string
	for _, e := range errs {
		out = append(out, e.Field+":"+e.Code)
	}
	return out
}

func hasCode(errs []FieldError, fieldCode string) bool {
	for _, c := range codes(errs) {
		if c == fieldCode {
			return true
		}
	}
	return false
}

func TestPermissions(t *testing.T) {
	if err := (Permissions{UsersView: ScopeOwn}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (Permissions{"users.fly": ScopeAll}).Validate(); err == nil {
		t.Fatal("unknown permission accepted")
	}
	if err := (Permissions{NodesManage: ScopeOwn}).Validate(); err == nil {
		t.Fatal("nodes cannot be owned by an account")
	}

	roles := BuiltinRoles()
	for _, r := range roles {
		if err := r.Permissions.Validate(); err != nil {
			t.Fatalf("role %s: %v", r.Name, err)
		}
		if errs := r.Limits.Validate(); len(errs) > 0 {
			t.Fatalf("role %s limits: %v", r.Name, errs)
		}
		if err := r.Permissions.WithinOf(OwnerPermissions()); err != nil {
			t.Fatalf("role %s exceeds the owner: %v", r.Name, err)
		}
	}
	admin, reseller := roles[0].Permissions, roles[1].Permissions
	if err := reseller.WithinOf(admin); err != nil {
		t.Fatalf("reseller should fit inside admin: %v", err)
	}
	if err := admin.WithinOf(reseller); err == nil {
		t.Fatal("admin must not fit inside reseller")
	}
	got := admin.Intersect(Permissions{UsersView: ScopeOwn, NodesView: ScopeAll})
	want := Permissions{UsersView: ScopeOwn, NodesView: ScopeAll}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Intersect = %v", got)
	}

	b, _ := json.Marshal(Permissions{UsersView: ScopeSubtree})
	if string(b) != `{"users.view":"subtree"}` {
		t.Fatalf("JSON %s", b)
	}
	var back Permissions
	if err := json.Unmarshal(b, &back); err != nil || back[UsersView] != ScopeSubtree {
		t.Fatalf("unmarshal: %v %v", back, err)
	}
	if err := json.Unmarshal([]byte(`{"users.view":"everything"}`), &back); err == nil {
		t.Fatal("bad scope accepted")
	}
}

func TestChainClampsSubAccounts(t *testing.T) {
	reseller := Limits{
		MaxTrafficBytes:       ptr(100 * gib),
		MinDays:               ptr(7),
		Groups:                &IDSet{1, 2},
		UsernamePrefix:        ptr("rs_"),
		UsernamePattern:       ptr(`^rs_[a-z0-9_]+$`),
		AllowUnlimitedTraffic: ptr(false),
		MaxSubAccounts:        ptr(5),
		RequireGroup:          ptr(true),
	}
	sub := Limits{
		MaxTrafficBytes:       ptr(200 * gib),
		MinDays:               ptr(3),
		Groups:                &IDSet{2, 3},
		UsernamePrefix:        ptr("x_"),
		AllowUnlimitedTraffic: ptr(true),
		MaxSubAccounts:        ptr(50),
		MaxUsers:              ptr(10),
		UsernamePattern:       ptr(`^rs_sub`),
	}
	eff := Chain([2]*Limits{nil, nil}, [2]*Limits{&reseller, nil}, [2]*Limits{nil, &sub})

	if *eff.MaxTrafficBytes != 100*gib {
		t.Errorf("max traffic %d", *eff.MaxTrafficBytes)
	}
	if *eff.MinDays != 7 {
		t.Errorf("min days %d", *eff.MinDays)
	}
	if !reflect.DeepEqual(*eff.Groups, IDSet{2}) {
		t.Errorf("groups %v", *eff.Groups)
	}
	if *eff.UsernamePrefix != "rs_" {
		t.Errorf("prefix %q", *eff.UsernamePrefix)
	}
	if *eff.AllowUnlimitedTraffic {
		t.Error("unlimited traffic must stay forbidden")
	}
	if *eff.MaxSubAccounts != 5 || *eff.MaxUsers != 10 || !*eff.RequireGroup {
		t.Errorf("counts %d %d %v", *eff.MaxSubAccounts, *eff.MaxUsers, *eff.RequireGroup)
	}
	if len(eff.Patterns) != 2 {
		t.Errorf("patterns %v", eff.Patterns)
	}

	// A prefix that extends the parent's is kept.
	ok := Limits{UsernamePrefix: ptr("rs_team1_")}
	if eff := Chain([2]*Limits{&reseller, nil}, [2]*Limits{&ok, nil}); *eff.UsernamePrefix != "rs_team1_" {
		t.Errorf("extended prefix %q", *eff.UsernamePrefix)
	}
	// Role defaults are overridden by the account.
	role := Limits{MaxUsers: ptr(100), MaxDays: ptr(30)}
	acct := Limits{MaxUsers: ptr(20)}
	if eff := Chain([2]*Limits{&role, &acct}); *eff.MaxUsers != 20 || *eff.MaxDays != 30 {
		t.Errorf("merge %d %d", *eff.MaxUsers, *eff.MaxDays)
	}
}

func TestExceedsParent(t *testing.T) {
	parent := Chain([2]*Limits{&Limits{
		MaxTrafficBytes:       ptr(100 * gib),
		Groups:                &IDSet{1, 2},
		UsernamePrefix:        ptr("rs_"),
		AllowUnlimitedTraffic: ptr(false),
		MinDays:               ptr(7),
	}, nil})

	bad := Limits{
		MaxTrafficBytes:       ptr(200 * gib),
		Groups:                &IDSet{1, 3},
		UsernamePrefix:        ptr("x_"),
		AllowUnlimitedTraffic: ptr(true),
		MinDays:               ptr(1),
	}
	errs := ExceedsParent(bad, parent)
	for _, want := range []string{"maxTrafficBytes:above_parent", "groups:above_parent", "usernamePrefix:above_parent", "allowUnlimitedTraffic:above_parent", "minDays:below_parent"} {
		if !hasCode(errs, want) {
			t.Errorf("missing %s in %v", want, codes(errs))
		}
	}
	// Unset fields inherit and are fine; tighter ones too.
	good := Limits{MaxTrafficBytes: ptr(50 * gib), Groups: &IDSet{2}, UsernamePrefix: ptr("rs_a_")}
	if errs := ExceedsParent(good, parent); len(errs) > 0 {
		t.Fatalf("unexpected %v", codes(errs))
	}
	if errs := ExceedsParent(Limits{}, parent); len(errs) > 0 {
		t.Fatalf("empty limits should pass: %v", codes(errs))
	}
}

func TestLimitsValidate(t *testing.T) {
	bad := PoolMode("credit")
	l := Limits{PoolMode: &bad, MaxUsers: ptr(-1), MinDays: ptr(30), MaxDays: ptr(7), UsernamePattern: ptr("([")}
	errs := l.Validate()
	for _, want := range []string{"poolMode:invalid", "maxUsers:negative", "minDays:min_above_max", "usernamePattern:invalid"} {
		if !hasCode(errs, want) {
			t.Errorf("missing %s in %v", want, codes(errs))
		}
	}
}

func TestCheckUser(t *testing.T) {
	reseller := Chain([2]*Limits{&Limits{
		MinTrafficBytes:       ptr(1 * gib),
		MaxTrafficBytes:       ptr(100 * gib),
		MinDays:               ptr(1),
		MaxDays:               ptr(90),
		MaxDevices:            ptr(3),
		MaxIPs:                ptr(3),
		MaxSpeedMbps:          ptr(50),
		AllowOnHold:           ptr(false),
		Groups:                &IDSet{1, 2},
		RequireGroup:          ptr(true),
		Plans:                 &IDSet{7},
		UsernamePrefix:        ptr("rs_"),
		UsernamePattern:       ptr(`^rs_[a-z0-9]+$`),
		AllowUnlimitedTraffic: ptr(false),
	}, nil})
	ok := UserParams{Username: "rs_ali", TrafficBytes: 50 * gib, Days: 30, Devices: 2, IPs: 2,
		SpeedDownMbps: 20, SpeedUpMbps: 10, GroupIDs: []int64{1}}

	if errs := CheckUser(reseller, ok, UserCheck{Username: true, AllocationPool: true}); len(errs) > 0 {
		t.Fatalf("valid user rejected: %v", codes(errs))
	}

	cases := []struct {
		name   string
		change func(p *UserParams)
		check  UserCheck
		want   string
	}{
		{"prefix", func(p *UserParams) { p.Username = "ali" }, UserCheck{Username: true}, "username:prefix"},
		{"pattern", func(p *UserParams) { p.Username = "rs_Ali" }, UserCheck{Username: true}, "username:pattern"},
		{"bad characters", func(p *UserParams) { p.Username = "rs ali" }, UserCheck{Username: true}, "username:invalid"},
		{"unlimited traffic", func(p *UserParams) { p.TrafficBytes = 0 }, UserCheck{}, "trafficLimitBytes:unlimited_not_allowed"},
		{"unlimited from pool", func(p *UserParams) { p.TrafficBytes = 0 }, UserCheck{AllocationPool: true}, "trafficLimitBytes:unlimited_with_pool"},
		{"too little traffic", func(p *UserParams) { p.TrafficBytes = gib / 2 }, UserCheck{}, "trafficLimitBytes:below_min"},
		{"too much traffic", func(p *UserParams) { p.TrafficBytes = 101 * gib }, UserCheck{}, "trafficLimitBytes:above_max"},
		{"no end date", func(p *UserParams) { p.Days = 0 }, UserCheck{}, "days:unlimited_not_allowed"},
		{"too long", func(p *UserParams) { p.Days = 91 }, UserCheck{}, "days:above_max"},
		{"on hold not allowed", func(p *UserParams) { p.OnHold = true }, UserCheck{}, "onHold:not_allowed"},
		{"unlimited devices", func(p *UserParams) { p.Devices = 0 }, UserCheck{}, "deviceLimit:unlimited_not_allowed"},
		{"too many devices", func(p *UserParams) { p.Devices = 4 }, UserCheck{}, "deviceLimit:above_max"},
		{"too many ips", func(p *UserParams) { p.IPs = 9 }, UserCheck{}, "ipLimit:above_max"},
		{"too fast", func(p *UserParams) { p.SpeedDownMbps = 100 }, UserCheck{}, "speedDownMbps:above_max"},
		{"no upload cap", func(p *UserParams) { p.SpeedUpMbps = 0 }, UserCheck{}, "speedUpMbps:unlimited_not_allowed"},
		{"foreign group", func(p *UserParams) { p.GroupIDs = []int64{3} }, UserCheck{}, "groupIds:not_allowed"},
		{"no group", func(p *UserParams) { p.GroupIDs = nil }, UserCheck{}, "groupIds:required"},
		{"foreign plan", func(p *UserParams) { p.PlanID = 8 }, UserCheck{}, "planId:not_allowed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := ok
			tc.change(&p)
			if errs := CheckUser(reseller, p, tc.check); !hasCode(errs, tc.want) {
				t.Fatalf("want %s, got %v", tc.want, codes(errs))
			}
		})
	}

	t.Run("plans only", func(t *testing.T) {
		e := Chain([2]*Limits{&Limits{PlansOnly: ptr(true)}, nil})
		if !hasCode(CheckUser(e, UserParams{TrafficBytes: gib, Days: 30}, UserCheck{}), "planId:required") {
			t.Fatal("plan should be required")
		}
		if errs := CheckUser(e, UserParams{TrafficBytes: gib, Days: 30, PlanID: 3}, UserCheck{}); len(errs) > 0 {
			t.Fatalf("plan user rejected: %v", codes(errs))
		}
	})

	t.Run("owner has no limits", func(t *testing.T) {
		p := UserParams{Username: "anyone", OnHold: true, Days: 30}
		if errs := CheckUser(Unlimited(), p, UserCheck{Username: true}); len(errs) > 0 {
			t.Fatalf("owner limited: %v", codes(errs))
		}
		if !hasCode(CheckUser(Unlimited(), UserParams{OnHold: true}, UserCheck{}), "days:required") {
			t.Fatal("on hold needs days even for owners")
		}
	})
}

func TestUserStatus(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	cases := []struct {
		state UserState
		want  UserStatus
	}{
		{UserState{Enabled: true}, StatusActive},
		{UserState{Enabled: false, ExpireAt: &past}, StatusDisabled},
		{UserState{Enabled: true, HoldDays: 30}, StatusOnHold},
		{UserState{Enabled: true, HoldDays: 30, FirstUsedAt: &past, ExpireAt: &future}, StatusActive},
		{UserState{Enabled: true, ExpireAt: &past, TrafficLimit: 10, TrafficUsed: 20}, StatusExpired},
		{UserState{Enabled: true, ExpireAt: &now}, StatusExpired},
		{UserState{Enabled: true, TrafficLimit: 10, TrafficUsed: 10}, StatusLimited},
		{UserState{Enabled: true, TrafficLimit: 0, TrafficUsed: 1 << 40}, StatusActive},
	}
	for i, tc := range cases {
		if got := tc.state.Status(now); got != tc.want {
			t.Errorf("case %d: %s, want %s", i, got, tc.want)
		}
	}
}

func TestValidateReset(t *testing.T) {
	for _, s := range []string{ResetNever, ResetDay, ResetWeek, ResetMonth, ResetMonthRolling, ResetYear, ResetJalaliMonth, ResetJalaliYear} {
		if err := ValidateReset(s, 0); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	if err := ValidateReset(ResetEveryNDays, 10); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct {
		s string
		n int
	}{{ResetEveryNDays, 0}, {ResetEveryNDays, 400}, {ResetMonth, 3}, {"hourly", 0}} {
		if ValidateReset(bad.s, bad.n) == nil {
			t.Errorf("%s/%d accepted", bad.s, bad.n)
		}
	}
}

func TestPoolCharges(t *testing.T) {
	if CreateCharge(PoolAllocation, 50*gib) != 50*gib || CreateCharge(PoolUsage, 50*gib) != 0 {
		t.Fatal("create charge")
	}
	cases := []struct {
		name             string
		mode             PoolMode
		refunds          bool
		oldL, newL, used int64
		want             int64
	}{
		{"raise", PoolAllocation, false, 50, 80, 10, 30},
		{"lower without refunds", PoolAllocation, false, 50, 20, 10, 0},
		{"lower with refunds", PoolAllocation, true, 50, 20, 10, -30},
		{"lower below used", PoolAllocation, true, 50, 20, 40, -10},
		{"lower when all used", PoolAllocation, true, 50, 20, 60, 0},
		{"usage mode", PoolUsage, true, 50, 80, 10, 0},
	}
	for _, tc := range cases {
		if got := LimitChangeCharge(tc.mode, tc.refunds, tc.oldL, tc.newL, tc.used); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
	if ResetCharge(PoolAllocation, 7) != 7 || ResetCharge(PoolUsage, 7) != 0 {
		t.Fatal("reset charge")
	}
	if DeleteRefund(PoolAllocation, true, 50, 10) != -40 || DeleteRefund(PoolAllocation, false, 50, 10) != 0 ||
		DeleteRefund(PoolAllocation, true, 50, 70) != 0 || DeleteRefund(PoolUsage, true, 50, 10) != 0 {
		t.Fatal("delete refund")
	}

	pool := &Pool{Total: 100, Used: 90}
	if err := CheckCharge(pool, 10); err != nil {
		t.Fatal(err)
	}
	var ip *InsufficientPool
	if err := CheckCharge(pool, 11); !errors.As(err, &ip) || ip.Left != 10 || ip.Need != 11 {
		t.Fatalf("expected InsufficientPool, got %v", err)
	}
	if CheckCharge(nil, 1<<60) != nil || CheckCharge(pool, -50) != nil {
		t.Fatal("no pool and refunds always fit")
	}
	if (Pool{Total: 10, Used: 30}).Remaining() != 0 {
		t.Fatal("remaining below zero")
	}
}

func TestAccountState(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Minute)
	if StateOf(true, nil, nil, now) != AccountActive ||
		StateOf(false, nil, nil, now) != AccountDisabled ||
		StateOf(true, &past, nil, now) != AccountExpired ||
		StateOf(true, nil, &Pool{Total: 5, Used: 5}, now) != AccountExhausted {
		t.Fatal("StateOf")
	}
	if !SuspendsUsers(AccountDisabled, ExhaustBlockNew) || SuspendsUsers(AccountExpired, ExhaustBlockNew) ||
		!SuspendsUsers(AccountExhausted, ExhaustSuspendUsers) || SuspendsUsers(AccountActive, ExhaustSuspendUsers) {
		t.Fatal("SuspendsUsers")
	}
	var e Effective
	if e.Mode() != PoolAllocation || e.Exhaustion() != ExhaustBlockNew || e.RefundsEnabled() {
		t.Fatal("defaults")
	}
}

func TestFormatBytes(t *testing.T) {
	cases := map[int64]string{500: "500 B", 1024: "1 KiB", 1536: "1.5 KiB", 50 * gib: "50 GiB", 1 << 40: "1 TiB"}
	for in, want := range cases {
		if got := FormatBytes(in); got != want {
			t.Errorf("FormatBytes(%d) = %q, want %q", in, got, want)
		}
	}
	if !strings.HasSuffix(FormatBytes(5*(1<<50)), "PiB") {
		t.Error("PiB")
	}
}

// A reseller set to stop its users when it runs out passes that rule down:
// a sub-reseller it creates with "block new only" still stops its users,
// and so does everything below it.
func TestSuspendOnExhaustionIsInherited(t *testing.T) {
	suspend, block := ExhaustSuspendUsers, ExhaustBlockNew
	parent := Limits{OnExhaustion: &suspend}
	child := Limits{OnExhaustion: &block}
	grandchild := Limits{OnExhaustion: &block}

	eff := Chain([2]*Limits{nil, nil}, [2]*Limits{nil, &parent}, [2]*Limits{nil, &child})
	if eff.Exhaustion() != ExhaustSuspendUsers {
		t.Fatalf("sub-reseller: %s, want suspend_users", eff.Exhaustion())
	}
	eff = Chain([2]*Limits{nil, nil}, [2]*Limits{nil, &parent}, [2]*Limits{nil, &child}, [2]*Limits{nil, &grandchild})
	if eff.Exhaustion() != ExhaustSuspendUsers {
		t.Fatalf("sub-sub-reseller: %s, want suspend_users", eff.Exhaustion())
	}
	// The other way round is free: a parent that only blocks new work may
	// have a child that stops its users.
	eff = Chain([2]*Limits{nil, nil}, [2]*Limits{nil, &child}, [2]*Limits{nil, &parent})
	if eff.Exhaustion() != ExhaustSuspendUsers {
		t.Fatalf("stricter child: %s", eff.Exhaustion())
	}
	eff = Chain([2]*Limits{nil, nil}, [2]*Limits{nil, &child}, [2]*Limits{nil, &grandchild})
	if eff.Exhaustion() != ExhaustBlockNew {
		t.Fatalf("both block: %s", eff.Exhaustion())
	}
	if !SuspendsUsers(AccountExhausted, ExhaustSuspendUsers) || SuspendsUsers(AccountExhausted, ExhaustBlockNew) {
		t.Fatal("SuspendsUsers")
	}
}

func TestSubLevels(t *testing.T) {
	// The owner lets a reseller have two levels below it.
	top := Chain([2]*Limits{nil, nil}, [2]*Limits{{MaxSubLevels: ptr(1)}, {MaxSubLevels: ptr(2)}})
	if *top.MaxSubLevels != 2 {
		t.Fatalf("top %d", *top.MaxSubLevels)
	}
	// Its sub-reseller asks for 5 and gets 1; the next one gets 0.
	mid := Clamp(Limits{MaxSubLevels: ptr(5)}, top)
	low := Clamp(Limits{}, mid)
	if *mid.MaxSubLevels != 1 || *low.MaxSubLevels != 0 {
		t.Fatalf("mid %d low %d", *mid.MaxSubLevels, *low.MaxSubLevels)
	}
	if errs := ExceedsParent(Limits{MaxSubLevels: ptr(2)}, top); len(errs) != 1 || errs[0].Field != "maxSubLevels" {
		t.Fatalf("exceeds %v", errs)
	}
	if errs := ExceedsParent(Limits{MaxSubLevels: ptr(1)}, top); len(errs) != 0 {
		t.Fatalf("exceeds %v", errs)
	}
	// Without a rule there is no limit.
	if Clamp(Limits{}, Unlimited()).MaxSubLevels != nil {
		t.Fatal("no rule")
	}
}
