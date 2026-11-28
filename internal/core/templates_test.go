package core

import (
	"testing"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

func TestTemplates(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	s := &Service{Now: func() time.Time { return now }}
	exp := now.Add(23*24*time.Hour + time.Hour)
	tg := int64(77)
	u := &User{ID: 9, Username: "ali", Status: policy.StatusActive, TrafficLimitBytes: 50 << 30, TrafficUsedBytes: 12<<30 + 512<<20,
		ExpireAt: &exp, TelegramID: &tg, SubToken: "tok123", CreatedAt: now}
	v := s.TemplateValues(u, "https://x/sub/tok123")
	got := ExpandTemplate("{{FLAG}} {{USERNAME}} | {{ days_left }} روز | {{TRAFFIC_LEFT}} از {{TOTAL_TRAFFIC}} | {{UNKNOWN}} | {{TELEGRAM_ID}}",
		map[string]string{"FLAG": Flag("de")}, v)
	want := "🇩🇪 ali | 23 روز | 37.5 GB از 50 GB | {{UNKNOWN}} | 77"
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if v["EXPIRE_DATE"] != "1405/01/04" || v["SUBSCRIPTION_URL"] != "https://x/sub/tok123" || v["STATUS_FA"] != "فعال" {
		t.Fatalf("values %v %v %v", v["EXPIRE_DATE"], v["SUBSCRIPTION_URL"], v["STATUS_FA"])
	}
	u.TrafficLimitBytes, u.ExpireAt = 0, nil
	v = s.TemplateValues(u, "")
	if v["TRAFFIC_LEFT"] != "∞" || v["DAYS_LEFT"] != "∞" {
		t.Fatalf("unlimited %v %v", v["TRAFFIC_LEFT"], v["DAYS_LEFT"])
	}
	if ExpandTemplate("{{broken", v) != "{{broken" || Flag("x1") != "" {
		t.Fatal("edge cases")
	}
	for _, x := range TemplateVariables {
		if x.PerLink {
			continue
		}
		if _, ok := s.TemplateValues(&User{Status: policy.StatusActive, TrafficLimitBytes: 1, ExpireAt: &exp, TelegramID: &tg, NextResetAt: &exp, LastResetAt: &exp}, "u")[x.Name]; !ok {
			t.Errorf("documented variable %s has no value", x.Name)
		}
	}
}
