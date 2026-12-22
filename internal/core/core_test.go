package core

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/auth"
	"github.com/behzadtaghdisi/asanspart/internal/db/dbtest"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

const gib = int64(1) << 30

func TestMain(m *testing.M) {
	auth.PasswordParams = auth.Argon2Params{Memory: 1024, Time: 1, Threads: 1}
	os.Exit(m.Run())
}

type env struct {
	t     *testing.T
	s     *Service
	ctx   context.Context
	owner *Actor
}

func setup(t *testing.T) *env {
	t.Helper()
	pool := dbtest.New(t)
	box, err := auth.NewSecretBox(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	s := New(pool, box)
	ctx := context.Background()
	if err := s.EnsureBuiltinRoles(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateOwner(ctx, "owner", "owner-password-1"); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, s: s, ctx: ctx}
	e.owner = e.actor(e.adminID("owner"))
	return e
}

func (e *env) adminID(name string) int64 {
	e.t.Helper()
	var id int64
	if err := e.s.DB.QueryRow(e.ctx, "SELECT id FROM admins WHERE username = $1", name).Scan(&id); err != nil {
		e.t.Fatalf("admin %s: %v", name, err)
	}
	return id
}

func (e *env) roleID(name string) int64 {
	e.t.Helper()
	var id int64
	if err := e.s.DB.QueryRow(e.ctx, "SELECT id FROM roles WHERE name = $1", name).Scan(&id); err != nil {
		e.t.Fatalf("role %s: %v", name, err)
	}
	return id
}

func (e *env) actor(id int64) *Actor {
	e.t.Helper()
	a, err := e.s.ActorFor(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return a
}

func (e *env) group(name string) int64 {
	e.t.Helper()
	g, err := e.s.CreateGroup(e.ctx, e.owner, GroupInput{Name: name})
	if err != nil {
		e.t.Fatal(err)
	}
	return g.ID
}

// reseller creates a reseller under parent and returns its actor.
func (e *env) reseller(parent *Actor, name string, pool *int64, limits policy.Limits) *Actor {
	e.t.Helper()
	_, err := e.s.CreateAdmin(e.ctx, parent, AdminInput{Username: name, Password: "reseller-password", RoleID: e.roleID("reseller"),
		PoolBytes: pool, Limits: limits})
	if err != nil {
		e.t.Fatalf("create reseller %s: %v", name, err)
	}
	return e.actor(e.adminID(name))
}

func (e *env) pool(id int64) policy.Pool {
	e.t.Helper()
	a, err := e.s.getAdmin(e.ctx, e.s.DB, id, false)
	if err != nil {
		e.t.Fatal(err)
	}
	if a.Pool == nil {
		e.t.Fatalf("account %d has no pool", id)
	}
	return *a.Pool
}

func ptr[T any](v T) *T { return &v }

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("want error %s, got %v", code, err)
	}
	if e.Code == code || e.Field+":"+e.Code == code {
		return
	}
	for _, f := range e.Fields {
		if f.Field+":"+f.Code == code || f.Code == code {
			return
		}
	}
	t.Fatalf("want error %s, got %s (%v) fields %v", code, e.Code, e.Message, e.Fields)
}

func TestResellerPoolAndLimits(t *testing.T) {
	e := setup(t)
	eu := e.group("eu")
	r := e.reseller(e.owner, "res1", ptr(100*gib), policy.Limits{
		Groups:          &policy.IDSet{eu},
		MaxTrafficBytes: ptr(60 * gib),
		MaxUsers:        ptr(4),
		Refunds:         ptr(true),
		UsernamePrefix:  ptr("r1_"),
	})

	mk := func(name string, traffic int64, groups ...int64) (*User, error) {
		return e.s.CreateUser(e.ctx, r, UserInput{Username: name, TrafficLimitBytes: traffic, Days: 30, GroupIDs: groups})
	}
	u1, err := mk("r1_a", 20*gib, eu)
	if err != nil {
		t.Fatal(err)
	}
	if u1.Status != policy.StatusActive || u1.AllocatedBytes != 20*gib || u1.ExpireAt == nil {
		t.Fatalf("bad user %+v", u1)
	}
	if p := e.pool(r.ID); p.Used != 20*gib {
		t.Fatalf("pool used %d", p.Used)
	}

	_, err = mk("r1_big", 61*gib, eu)
	wantCode(t, err, "trafficLimitBytes:above_max")
	_, err = mk("r1_nogroup", gib)
	wantCode(t, err, "groupIds:required")
	_, err = mk("r1_default", gib, 1) // the default group is not granted
	wantCode(t, err, "groupIds:not_allowed")
	_, err = mk("other", gib, eu)
	wantCode(t, err, "username:prefix")
	_, err = mk("r1_unlimited", 0, eu)
	wantCode(t, err, "trafficLimitBytes:unlimited_with_pool")

	if _, err := mk("r1_b", 50*gib, eu); err != nil {
		t.Fatal(err)
	}
	_, err = mk("r1_c", 40*gib, eu)
	wantCode(t, err, "pool_insufficient")
	if _, err := mk("r1_c", 30*gib, eu); err != nil {
		t.Fatal(err)
	}
	// 100 of 100 GiB allocated: the account is out of traffic.
	_, err = mk("r1_d", gib, eu)
	wantCode(t, err, "account_exhausted")

	// Deleting a user refunds what it did not use.
	if err := e.s.DeleteUser(e.ctx, r, u1.ID); err != nil {
		t.Fatal(err)
	}
	if p := e.pool(r.ID); p.Used != 80*gib {
		t.Fatalf("pool used after refund %d", p.Used)
	}
	if _, err := mk("r1_d", 10*gib, eu); err != nil {
		t.Fatal(err)
	}
	if _, err := mk("r1_e", gib, eu); err != nil {
		t.Fatal(err)
	}
	_, err = mk("r1_f", gib, eu) // a fifth user is one too many
	wantCode(t, err, "max_users")

	// Lowering an allowance refunds; raising it charges.
	users, total, err := e.s.ListUsers(e.ctx, r, UserFilter{})
	if err != nil || total != 4 || len(users) != 4 {
		t.Fatalf("list %d %d %v", total, len(users), err)
	}
	var b *User
	for _, u := range users {
		if u.Username == "r1_b" {
			b = u
		}
	}
	if _, err := e.s.UpdateUser(e.ctx, r, b.ID, UserPatch{TrafficLimitBytes: ptr(20 * gib)}); err != nil {
		t.Fatal(err)
	}
	if p := e.pool(r.ID); p.Used != 61*gib { // 91 GiB allocated, 30 refunded
		t.Fatalf("pool used after lowering %d", p.Used)
	}
	_, err = e.s.ExtendUser(e.ctx, r, b.ID, Extend{TrafficBytes: 50 * gib})
	wantCode(t, err, "trafficLimitBytes:above_max") // 70 GiB is above the 60 GiB cap
	if _, err := e.s.ExtendUser(e.ctx, r, b.ID, Extend{TrafficBytes: 30 * gib, Days: 10}); err != nil {
		t.Fatal(err)
	}
	if p := e.pool(r.ID); p.Used != 91*gib {
		t.Fatalf("pool used after extend %d", p.Used)
	}

	// The ledger tells the story.
	entries, err := e.s.Ledger(e.ctx, r, r.ID, Page{})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, x := range entries {
		kinds[x.Kind]++
	}
	if kinds["user_create"] != 5 || kinds["user_delete"] != 1 || kinds["user_limit"] != 1 || kinds["user_extend"] != 1 || kinds["pool_add"] != 1 {
		t.Fatalf("ledger kinds %v", kinds)
	}
}

func TestResellersAreIsolated(t *testing.T) {
	e := setup(t)
	eu := e.group("eu")
	limits := policy.Limits{Groups: &policy.IDSet{eu}, AllowUnlimitedDays: ptr(true)}
	a := e.reseller(e.owner, "resa", ptr(10*gib), limits)
	b := e.reseller(e.owner, "resb", ptr(10*gib), limits)
	ua, err := e.s.CreateUser(e.ctx, a, UserInput{Username: "alpha", TrafficLimitBytes: gib, Days: 7, GroupIDs: []int64{eu}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.GetUser(e.ctx, b, ua.ID); KindOf(err) != KindNotFound {
		t.Fatalf("rb sees ra's user: %v", err)
	}
	if err := e.s.DeleteUser(e.ctx, b, ua.ID); KindOf(err) != KindNotFound {
		t.Fatalf("rb deletes ra's user: %v", err)
	}
	if _, n, _ := e.s.ListUsers(e.ctx, b, UserFilter{}); n != 0 {
		t.Fatalf("rb lists %d users", n)
	}
	if _, n, _ := e.s.ListUsers(e.ctx, e.owner, UserFilter{}); n != 1 {
		t.Fatalf("owner lists %d users", n)
	}
	if _, err := e.s.GetAdmin(e.ctx, b, a.ID); KindOf(err) != KindNotFound {
		t.Fatalf("rb sees ra: %v", err)
	}
	if _, err := e.s.CreateGroup(e.ctx, a, GroupInput{Name: "mine"}); KindOf(err) != KindForbidden {
		t.Fatalf("reseller created a group: %v", err)
	}
	groups, err := e.s.ListGroups(e.ctx, a)
	if err != nil || len(groups) != 1 || groups[0].ID != eu {
		t.Fatalf("reseller groups %v %v", groups, err)
	}
	if _, err := e.s.CreateRole(e.ctx, a, RoleInput{Name: "x"}); KindOf(err) != KindForbidden {
		t.Fatalf("reseller created a role: %v", err)
	}
}

func TestSubResellers(t *testing.T) {
	e := setup(t)
	eu, us := e.group("eu"), e.group("us")
	r := e.reseller(e.owner, "parent", ptr(100*gib), policy.Limits{
		MaxSubAccounts:  ptr(1),
		Groups:          &policy.IDSet{eu, us},
		MaxTrafficBytes: ptr(50 * gib),
		Refunds:         ptr(true),
	})

	_, err := e.s.CreateAdmin(e.ctx, r, AdminInput{Username: "child", Password: "child-password", RoleID: e.roleID("reseller"),
		PoolBytes: ptr(40 * gib), Limits: policy.Limits{MaxTrafficBytes: ptr(80 * gib)}})
	wantCode(t, err, "maxTrafficBytes:above_parent")
	_, err = e.s.CreateAdmin(e.ctx, r, AdminInput{Username: "child", Password: "child-password", RoleID: e.roleID("reseller")})
	wantCode(t, err, "poolBytes:required")
	_, err = e.s.CreateAdmin(e.ctx, r, AdminInput{Username: "child", Password: "child-password", RoleID: e.roleID("admin"), PoolBytes: ptr(gib)})
	wantCode(t, err, "role_above_yours")

	child := e.reseller(r, "child", ptr(40*gib), policy.Limits{Groups: &policy.IDSet{eu}})
	if p := e.pool(r.ID); p.Used != 40*gib {
		t.Fatalf("parent pool used %d", p.Used)
	}
	_, err = e.s.CreateAdmin(e.ctx, r, AdminInput{Username: "child2", Password: "child-password", RoleID: e.roleID("reseller"), PoolBytes: ptr(gib)})
	wantCode(t, err, "max_sub_accounts")

	// The child's users are paid from the child's pool and follow both limits.
	_, err = e.s.CreateUser(e.ctx, child, UserInput{Username: "kid1", TrafficLimitBytes: 60 * gib, Days: 30, GroupIDs: []int64{eu}})
	wantCode(t, err, "trafficLimitBytes:above_max")
	_, err = e.s.CreateUser(e.ctx, child, UserInput{Username: "kid1", TrafficLimitBytes: 10 * gib, Days: 30, GroupIDs: []int64{us}})
	wantCode(t, err, "groupIds:not_allowed")
	kid, err := e.s.CreateUser(e.ctx, child, UserInput{Username: "kid1", TrafficLimitBytes: 10 * gib, Days: 30, GroupIDs: []int64{eu}})
	if err != nil {
		t.Fatal(err)
	}
	if p := e.pool(child.ID); p.Used != 10*gib {
		t.Fatalf("child pool used %d", p.Used)
	}
	// The parent sees and manages its subtree.
	if _, err := e.s.GetUser(e.ctx, r, kid.ID); err != nil {
		t.Fatalf("parent cannot see child's user: %v", err)
	}
	// Switching the parent off stops the child.
	if _, err := e.s.UpdateAdmin(e.ctx, e.owner, r.ID, AdminPatch{Enabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	_, err = e.s.CreateUser(e.ctx, child, UserInput{Username: "kid2", TrafficLimitBytes: gib, Days: 30, GroupIDs: []int64{eu}})
	wantCode(t, err, "account_disabled")
	if _, err := e.s.UpdateAdmin(e.ctx, e.owner, r.ID, AdminPatch{Enabled: ptr(true)}); err != nil {
		t.Fatal(err)
	}

	// Top-ups of the child come from the parent.
	if _, err := e.s.TopUpAdmin(e.ctx, r, child.ID, TopUp{AddBytes: 10 * gib}); err != nil {
		t.Fatal(err)
	}
	if p := e.pool(r.ID); p.Used != 50*gib {
		t.Fatalf("parent pool after top-up %d", p.Used)
	}
	if p := e.pool(child.ID); p.Total != 50*gib {
		t.Fatalf("child pool total %d", p.Total)
	}

	// Deleting the child needs its users handled; unused pool goes back.
	err = e.s.DeleteAdmin(e.ctx, r, child.ID, DeleteAdminOptions{})
	wantCode(t, err, "has_users")
	if err := e.s.DeleteAdmin(e.ctx, r, child.ID, DeleteAdminOptions{MoveUsersTo: r.ID}); err != nil {
		t.Fatal(err)
	}
	if p := e.pool(r.ID); p.Used != 10*gib { // 50 charged, 40 unused refunded
		t.Fatalf("parent pool after delete %d", p.Used)
	}
	if u, err := e.s.GetUser(e.ctx, r, kid.ID); err != nil || u.OwnerID != r.ID {
		t.Fatalf("moved user %v %v", u, err)
	}
}

func TestUserLifecycle(t *testing.T) {
	e := setup(t)
	plan, err := e.s.CreatePlan(e.ctx, e.owner, PlanInput{Name: "Gold", TrafficLimitBytes: 50 * gib, DurationDays: 30,
		StartOnFirstUse: true, DeviceLimit: 2, ResetStrategy: policy.ResetJalaliMonth})
	if err != nil {
		t.Fatal(err)
	}
	u, err := e.s.CreateUser(e.ctx, e.owner, UserInput{Username: "gold1", PlanID: plan.ID, TrafficLimitBytes: 1})
	if err != nil {
		t.Fatal(err)
	}
	if u.TrafficLimitBytes != 50*gib || u.HoldDays != 30 || u.ExpireAt != nil || u.Status != policy.StatusOnHold ||
		u.DeviceLimit != 2 || u.ResetStrategy != policy.ResetJalaliMonth || len(u.GroupIDs) != 1 {
		t.Fatalf("plan not applied: %+v", u)
	}
	if len(u.SubToken) != 22 || len(u.VlessUUID) != 36 || u.TrojanPassword == "" || u.SSPassword == "" {
		t.Fatalf("credentials %+v", u)
	}
	u, err = e.s.ExtendUser(e.ctx, e.owner, u.ID, Extend{Days: 5})
	if err != nil || u.HoldDays != 35 {
		t.Fatalf("on-hold extend %v %v", u, err)
	}

	_, err = e.s.UpdateUser(e.ctx, e.owner, u.ID, UserPatch{ExpireAt: Nullable[time.Time]{Set: true, Value: ptr(time.Now().Add(time.Hour))}})
	wantCode(t, err, "on_hold")

	// Simulate the first connection, then traffic.
	if _, err := e.s.DB.Exec(e.ctx, "UPDATE users SET first_used_at = now(), expire_at = now() + interval '35 days', traffic_used_bytes = $2 WHERE id = $1",
		u.ID, 50*gib); err != nil {
		t.Fatal(err)
	}
	u, _ = e.s.UpdateUser(e.ctx, e.owner, u.ID, UserPatch{Note: ptr("vip")})
	if u.Status != policy.StatusLimited {
		t.Fatalf("status %s", u.Status)
	}
	u, err = e.s.ResetUserTraffic(e.ctx, e.owner, u.ID)
	if err != nil || u.Status != policy.StatusActive || u.TrafficUsedBytes != 0 || u.ResetCount != 1 || u.LastResetAt == nil {
		t.Fatalf("reset %+v %v", u, err)
	}
	before := u.SubToken
	u, err = e.s.RevokeUser(e.ctx, e.owner, u.ID)
	if err != nil || u.SubToken == before || u.SubRevokedAt == nil {
		t.Fatalf("revoke %+v %v", u, err)
	}
	u, err = e.s.UpdateUser(e.ctx, e.owner, u.ID, UserPatch{Enabled: ptr(false)})
	if err != nil || u.Status != policy.StatusDisabled {
		t.Fatalf("disable %v %v", u, err)
	}
	if _, err := e.s.CreateUser(e.ctx, e.owner, UserInput{Username: "GOLD1"}); KindOf(err) != KindConflict {
		t.Fatalf("duplicate name (case-insensitive) accepted: %v", err)
	}

	// Import with existing credentials, as a migration would.
	imp, err := e.s.CreateUser(e.ctx, e.owner, UserInput{Username: "imported", SubToken: "AbCdEf123456",
		VlessUUID: "d342d11e-d424-4583-b36e-524ab1f0afa4", TrojanPassword: "tp", SSPassword: "sp"})
	if err != nil || imp.SubToken != "AbCdEf123456" || imp.VlessUUID != "d342d11e-d424-4583-b36e-524ab1f0afa4" {
		t.Fatalf("import %+v %v", imp, err)
	}

	// Search and filters.
	list, n, err := e.s.ListUsers(e.ctx, e.owner, UserFilter{Search: "gold", Sort: "username"})
	if err != nil || n != 1 || list[0].Username != "gold1" {
		t.Fatalf("search %v %d %v", list, n, err)
	}
	if _, n, _ := e.s.ListUsers(e.ctx, e.owner, UserFilter{Status: "disabled"}); n != 1 {
		t.Fatalf("status filter %d", n)
	}
	if _, _, err := e.s.ListUsers(e.ctx, e.owner, UserFilter{Sort: "random"}); KindOf(err) != KindInvalid {
		t.Fatal("bad sort accepted")
	}
}

func TestResetLimitAndUsageMode(t *testing.T) {
	e := setup(t)
	eu := e.group("eu")
	usage := policy.PoolUsage
	r := e.reseller(e.owner, "usage", ptr(10*gib), policy.Limits{
		PoolMode:              &usage,
		Groups:                &policy.IDSet{eu},
		AllowUnlimitedTraffic: ptr(true),
		MaxResetsPerUser:      ptr(1),
	})
	u, err := e.s.CreateUser(e.ctx, r, UserInput{Username: "unl", Days: 30, GroupIDs: []int64{eu}})
	if err != nil {
		t.Fatalf("usage mode should allow unlimited traffic: %v", err)
	}
	if p := e.pool(r.ID); p.Used != 0 {
		t.Fatalf("usage mode charged %d up front", p.Used)
	}
	if _, err := e.s.ResetUserTraffic(e.ctx, r, u.ID); err != nil {
		t.Fatal(err)
	}
	_, err = e.s.ResetUserTraffic(e.ctx, r, u.ID)
	wantCode(t, err, "max_resets")

	if _, err := e.s.DB.Exec(e.ctx, "UPDATE admins SET pool_used_bytes = pool_bytes WHERE id = $1", r.ID); err != nil {
		t.Fatal(err)
	}
	_, err = e.s.CreateUser(e.ctx, r, UserInput{Username: "late", Days: 30, GroupIDs: []int64{eu}})
	wantCode(t, err, "account_exhausted")
}

func TestBatchIsAllOrNothing(t *testing.T) {
	e := setup(t)
	eu := e.group("eu")
	r := e.reseller(e.owner, "batcher", ptr(100*gib), policy.Limits{Groups: &policy.IDSet{eu}, MaxUsersPerHour: ptr(3)})

	_, err := e.s.CreateUsers(e.ctx, r, BatchInput{Prefix: "b", Count: 5, UserInput: UserInput{TrafficLimitBytes: gib, Days: 30, GroupIDs: []int64{eu}}})
	wantCode(t, err, "max_users_per_hour")
	if _, n, _ := e.s.ListUsers(e.ctx, r, UserFilter{}); n != 0 {
		t.Fatalf("a failed batch left %d users", n)
	}
	users, err := e.s.CreateUsers(e.ctx, r, BatchInput{Prefix: "b", First: 1, Count: 3, UserInput: UserInput{TrafficLimitBytes: gib, Days: 30, GroupIDs: []int64{eu}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 3 || users[0].Username != "b01" || users[2].Username != "b03" {
		t.Fatalf("batch names %v", users)
	}
	if p := e.pool(r.ID); p.Used != 3*gib {
		t.Fatalf("batch charged %d", p.Used)
	}
}

func TestLoginTwoFactorAndLockout(t *testing.T) {
	e := setup(t)
	ip := "198.51.100.7"
	res, err := e.s.Login(e.ctx, "OWNER", "owner-password-1", ip, "test")
	if err != nil || res.MFARequired {
		t.Fatalf("login %v %v", res, err)
	}
	a, err := e.s.Authenticate(e.ctx, res.Token, ip)
	if err != nil || !a.Owner || a.SessionID == 0 {
		t.Fatalf("authenticate %v %v", a, err)
	}

	// Two-factor sign-in.
	setupTOTP, err := e.s.BeginTOTP(e.ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e.s.Now = func() time.Time { return now }
	code, _ := auth.TOTPCode(setupTOTP.Secret, now)
	recovery, err := e.s.EnableTOTP(e.ctx, a, code)
	if err != nil || len(recovery) != 10 {
		t.Fatalf("enable 2FA %v %v", recovery, err)
	}

	res, err = e.s.Login(e.ctx, "owner", "owner-password-1", ip, "test")
	if err != nil || !res.MFARequired {
		t.Fatalf("login with 2FA %v %v", res, err)
	}
	if _, err := e.s.Authenticate(e.ctx, res.Token, ip); KindOf(err) != KindUnauthorized {
		t.Fatal("session usable before the second factor")
	}
	// The code used to enable 2FA cannot be replayed.
	wantCode(t, e.s.VerifyMFA(e.ctx, res.Token, code, ip), "bad_code")
	later := now.Add(30 * time.Second)
	e.s.Now = func() time.Time { return later }
	next, _ := auth.TOTPCode(setupTOTP.Secret, later)
	if err := e.s.VerifyMFA(e.ctx, res.Token, next, ip); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Authenticate(e.ctx, res.Token, ip); err != nil {
		t.Fatal(err)
	}
	// A recovery code works once.
	res, _ = e.s.Login(e.ctx, "owner", "owner-password-1", ip, "test")
	if err := e.s.VerifyMFA(e.ctx, res.Token, strings.ToUpper(recovery[0]), ip); err != nil {
		t.Fatalf("recovery code: %v", err)
	}
	res, _ = e.s.Login(e.ctx, "owner", "owner-password-1", ip, "test")
	wantCode(t, e.s.VerifyMFA(e.ctx, res.Token, recovery[0], ip), "bad_code")

	// Idle sessions end.
	e.s.Now = func() time.Time { return later.Add(13 * time.Hour) }
	if _, err := e.s.Authenticate(e.ctx, res.Token, ip); KindOf(err) != KindUnauthorized {
		t.Fatalf("idle session still valid: %v", err)
	}
	e.s.Now = time.Now

	// Five wrong passwords lock the account name.
	for i := 0; i < 5; i++ {
		_, err := e.s.Login(e.ctx, "owner", "wrong-password", ip, "test")
		wantCode(t, err, "bad_credentials")
	}
	_, err = e.s.Login(e.ctx, "owner", "owner-password-1", ip, "test")
	wantCode(t, err, "locked")
	_, err = e.s.Login(e.ctx, "nobody", "whatever-password", "203.0.113.1", "test")
	wantCode(t, err, "bad_credentials")
}

func TestAPITokens(t *testing.T) {
	e := setup(t)
	r := e.reseller(e.owner, "bot", ptr(10*gib), policy.Limits{Groups: &policy.IDSet{}})
	_, _, err := e.s.CreateAPIToken(e.ctx, r, APITokenInput{Name: "too much", Scopes: policy.Permissions{policy.NodesManage: policy.ScopeAll}})
	wantCode(t, err, "above_yours")

	tok, info, err := e.s.CreateAPIToken(e.ctx, r, APITokenInput{Name: "shop", Scopes: policy.Permissions{policy.UsersView: policy.ScopeOwn},
		AllowedIPs: []string{"10.0.0.0/8"}})
	if err != nil || !strings.HasPrefix(tok, "asp_") || info.Prefix != tok[:12] {
		t.Fatalf("token %q %v %v", tok, info, err)
	}
	a, err := e.s.AuthenticateToken(e.ctx, tok, "10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if a.Scope(policy.UsersView) != policy.ScopeOwn || a.Scope(policy.UsersCreate) != policy.ScopeNone || a.Via != "token" {
		t.Fatalf("token permissions %v", a.Perms)
	}
	if _, err := e.s.AuthenticateToken(e.ctx, tok, "192.0.2.1"); KindOf(err) != KindForbidden {
		t.Fatalf("token from a foreign address: %v", err)
	}
	if err := e.s.ChangePassword(e.ctx, a, "reseller-password", "another-password"); KindOf(err) != KindForbidden {
		t.Fatalf("token changed the password: %v", err)
	}
	if err := e.s.DeleteAPIToken(e.ctx, a, info.ID); KindOf(err) != KindForbidden {
		t.Fatalf("token deleted a token: %v", err)
	}
	list, _ := e.s.APITokens(e.ctx, r)
	if len(list) != 1 {
		t.Fatalf("tokens %v", list)
	}
	if err := e.s.DeleteAPIToken(e.ctx, r, info.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.AuthenticateToken(e.ctx, tok, "10.1.2.3"); KindOf(err) != KindUnauthorized {
		t.Fatal("revoked token still works")
	}
}

func TestRolesAndAudit(t *testing.T) {
	e := setup(t)
	role, err := e.s.CreateRole(e.ctx, e.owner, RoleInput{Name: "support", Permissions: policy.Permissions{policy.UsersView: policy.ScopeAll}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.CreateRole(e.ctx, e.owner, RoleInput{Name: "SUPPORT"}); KindOf(err) != KindConflict {
		t.Fatal("duplicate role name accepted")
	}
	if _, err := e.s.UpdateRole(e.ctx, e.owner, e.roleID("reseller"), RoleInput{Name: "reseller"}); KindOf(err) != KindConflict {
		t.Fatal("built-in role changed")
	}
	if _, err := e.s.CreateAdmin(e.ctx, e.owner, AdminInput{Username: "helper", Password: "helper-password", RoleID: role.ID}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.DeleteRole(e.ctx, e.owner, role.ID); KindOf(err) != KindConflict {
		t.Fatal("role in use deleted")
	}
	helper := e.actor(e.adminID("helper"))
	if _, err := e.s.CreateUser(e.ctx, helper, UserInput{Username: "x1"}); KindOf(err) != KindForbidden {
		t.Fatalf("view-only role created a user: %v", err)
	}
	if err := e.s.DeleteAdmin(e.ctx, e.owner, e.owner.ID, DeleteAdminOptions{}); KindOf(err) != KindForbidden {
		t.Fatalf("owner deleted itself: %v", err)
	}

	log, err := e.s.ListAudit(e.ctx, e.owner, AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, x := range log {
		seen[x.Action] = true
	}
	for _, want := range []string{"admin.create-owner", "role.create", "admin.create"} {
		if !seen[want] {
			t.Errorf("audit lacks %s: %v", want, seen)
		}
	}
	if _, err := e.s.ListAudit(e.ctx, helper, AuditFilter{}); KindOf(err) != KindForbidden {
		t.Fatalf("role without audit.view read the log: %v", err)
	}
}

// TestSubResellerDepth checks that resellers cannot build an endless chain
// of sub-resellers: levels are limited, and a sub-account limit covers every
// level below.
func TestSubResellerDepth(t *testing.T) {
	e := setup(t)
	create := func(parent *Actor, name string, l policy.Limits) error {
		_, err := e.s.CreateAdmin(e.ctx, parent, AdminInput{Username: name, Password: "reseller-password", RoleID: e.roleID("reseller"), Limits: l})
		return err
	}

	// The built-in reseller role allows one level: sub-resellers of a
	// reseller cannot create their own.
	r := e.reseller(e.owner, "r1", nil, policy.Limits{MaxSubAccounts: ptr(5)})
	c := e.reseller(r, "r1-c", nil, policy.Limits{MaxSubAccounts: ptr(5)})
	wantCode(t, create(c, "r1-g", policy.Limits{}), "max_sub_levels")
	wantCode(t, create(r, "r1-c2", policy.Limits{MaxSubLevels: ptr(1)}), "maxSubLevels:above_parent")

	// Two levels, but four sub-accounts in all.
	r2 := e.reseller(e.owner, "r2", nil, policy.Limits{MaxSubAccounts: ptr(2), MaxSubLevels: ptr(2)})
	c2 := e.reseller(r2, "r2-c", nil, policy.Limits{MaxSubAccounts: ptr(2), MaxSubLevels: ptr(1)})
	g2 := e.reseller(c2, "r2-g", nil, policy.Limits{})
	wantCode(t, create(g2, "r2-gg", policy.Limits{}), "max_sub_levels")
	wantCode(t, create(c2, "r2-g2", policy.Limits{}), "max_sub_accounts")
	wantCode(t, create(r2, "r2-c2", policy.Limits{}), "max_sub_accounts")
}
