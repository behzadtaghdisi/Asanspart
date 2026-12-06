package core

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

func TestSubPathOf(t *testing.T) {
	for in, want := range map[string]string{
		"sub.example.com":               "/",
		"sub.example.com/":              "/",
		"sub.example.com/api/sub":       "/api/sub",
		"https://sub.example.com/s/":    "/s",
		"sub.example.com:8443/api/sub/": "/api/sub",
	} {
		if got := subPathOf(in); got != want {
			t.Errorf("subPathOf(%q) = %q, want %q", in, got, want)
		}
	}
}

// The fixture was exported with scripts/remnawave-export.sh from a database
// built by Remnawave's own migrations.
func loadRemnawaveFixture(t *testing.T) *RemnawaveExport {
	t.Helper()
	b, err := os.ReadFile("testdata/remnawave-export.json")
	if err != nil {
		t.Fatal(err)
	}
	var ex RemnawaveExport
	if err := json.Unmarshal(b, &ex); err != nil {
		t.Fatal(err)
	}
	return &ex
}

func TestParseRemnawaveUsers(t *testing.T) {
	users, problems := parseRWUsers(loadRemnawaveFixture(t))
	if len(problems) != 0 || len(users) != 4 {
		t.Fatalf("users %d problems %v", len(users), problems)
	}
	var ali *rwUser
	for _, u := range users {
		if u.username == "ali" {
			ali = u
		}
	}
	if ali == nil || ali.shortUUID != "Ab3dEf6hIj9kLm2n" || ali.used != 5368709120 || ali.lifetime != 99999999999 ||
		ali.strategy != "MONTH" || ali.deviceLimit != 3 || ali.telegramID == nil || *ali.telegramID != 123456789 ||
		ali.expireAt == nil || ali.firstUsedAt == nil || ali.tag != "VIP" {
		t.Fatalf("ali %+v", ali)
	}
}

func TestImportRemnawave(t *testing.T) {
	e := setup(t)
	ex := loadRemnawaveFixture(t)

	dry, err := e.s.ImportRemnawave(e.ctx, e.owner, ex, ImportOptions{DryRun: true})
	if err != nil || dry.Created != 4 {
		t.Fatalf("dry run %+v %v", dry, err)
	}
	if _, total, _ := e.s.ListUsers(e.ctx, e.owner, UserFilter{}); total != 0 {
		t.Fatalf("a dry run saved %d users", total)
	}

	rep, err := e.s.ImportRemnawave(e.ctx, e.owner, ex, ImportOptions{SetPath: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Created != 4 || rep.Devices != 1 || rep.SubPath != "/api/sub" || len(rep.Problems) != 0 {
		t.Fatalf("report %+v", rep)
	}
	// Squads became groups.
	groups, _ := e.s.ListGroups(e.ctx, e.owner)
	names := []string{}
	for _, g := range groups {
		names = append(names, g.Name)
	}
	if !strings.Contains(strings.Join(names, ","), "Germany") || !strings.Contains(strings.Join(names, ","), "Default-Squad") {
		t.Fatalf("groups %v", names)
	}
	// What the apps hold is kept, and the link uses Remnawave's path.
	list, _, err := e.s.ListUsers(e.ctx, e.owner, UserFilter{Search: "ali"})
	if err != nil || len(list) != 1 {
		t.Fatalf("find ali: %v %+v", err, list)
	}
	ali := list[0]
	if ali.SubToken != "Ab3dEf6hIj9kLm2n" || ali.VlessUUID != "d2b3a6c0-1111-4a2b-8c3d-000000000001" || ali.TrojanPassword != "trojanAli" ||
		ali.SSPassword != "ssAliPass" || ali.TrafficUsedBytes != 5368709120 || ali.ResetStrategy != policy.ResetMonth ||
		ali.DeviceLimit != 3 || len(ali.GroupIDs) != 2 || ali.Status != policy.StatusActive {
		t.Fatalf("ali %+v", ali)
	}
	if sub, err := e.s.Subscription(e.ctx, "Ab3dEf6hIj9kLm2n"); err != nil || sub == nil {
		t.Fatalf("ali's old token does not open her subscription: %v", err)
	}
	st, _ := e.s.SubscriptionSettings(e.ctx)
	if st.LinkPath != "/api/sub" {
		t.Fatalf("link path %q", st.LinkPath)
	}
	for name, want := range map[string]policy.UserStatus{"reza": policy.StatusDisabled, "sara": policy.StatusExpired, "mina": policy.StatusLimited} {
		l, _, _ := e.s.ListUsers(e.ctx, e.owner, UserFilter{Search: name})
		if len(l) != 1 || l[0].Status != want {
			t.Fatalf("%s: %+v", name, l)
		}
	}

	// Again: everyone exists, so all are skipped; with update they are updated.
	if rep, _ := e.s.ImportRemnawave(e.ctx, e.owner, ex, ImportOptions{}); rep.Skipped != 4 || rep.Created != 0 {
		t.Fatalf("second run %+v", rep)
	}
	if rep, _ := e.s.ImportRemnawave(e.ctx, e.owner, ex, ImportOptions{Existing: "update"}); rep.Updated != 4 {
		t.Fatalf("update run %+v", rep)
	}

	// And back: the script for Remnawave has every user.
	script, err := e.s.RemnawaveScript(e.ctx, e.owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"BEGIN;", "COMMIT;", "'Ab3dEf6hIj9kLm2n'", "'Germany'", "INSERT INTO user_traffic", "'HWID-ALI-PHONE'"} {
		if !strings.Contains(script, want) {
			t.Fatalf("the Remnawave script lacks %s", want)
		}
	}
}
