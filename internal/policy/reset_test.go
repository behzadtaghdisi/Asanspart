package policy

import (
	"testing"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/jalali"
)

func TestResetPeriods(t *testing.T) {
	tehran, err := time.LoadLocation("Asia/Tehran")
	if err != nil {
		t.Skip("no time zone data")
	}
	cal := Calendar{Loc: tehran, WeekStart: time.Saturday}
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, tehran)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	now := at("2026-11-27 12:00") // Friday, 6 Azar 1405
	anchor := at("2026-10-31 09:30")

	cases := []struct {
		strategy    string
		interval    int
		start, next string
	}{
		{ResetDay, 0, "2026-11-27 00:00", "2026-11-28 00:00"},
		{ResetWeek, 0, "2026-11-21 00:00", "2026-11-28 00:00"},
		{ResetMonth, 0, "2026-11-01 00:00", "2026-12-01 00:00"},
		{ResetMonthRolling, 0, "2026-10-31 00:00", "2026-11-30 00:00"},
		{ResetYear, 0, "2026-01-01 00:00", "2027-01-01 00:00"},
		{ResetEveryNDays, 10, "2026-11-20 00:00", "2026-11-30 00:00"},
		{ResetJalaliMonth, 0, "2026-11-22 00:00", "2026-12-22 00:00"},
	}
	for _, tc := range cases {
		start, next := cal.Period(tc.strategy, tc.interval, anchor, now)
		if !start.Equal(at(tc.start)) || !next.Equal(at(tc.next)) {
			t.Errorf("%s: %s .. %s, want %s .. %s", tc.strategy, start, next, tc.start, tc.next)
		}
	}

	start, next := cal.Period(ResetJalaliYear, 0, anchor, now)
	if !start.Equal(at("2026-03-21 00:00")) || next != (jalali.Date{Year: 1406, Month: 1, Day: 1}).Time(tehran) || next.Month() != time.March {
		t.Errorf("jalali year %s .. %s", start, next)
	}
	if s, n := cal.Period(ResetNever, 0, anchor, now); !s.IsZero() || !n.IsZero() {
		t.Error("never should have no period")
	}

	// Rolling months clamp the day to short months.
	jan31 := at("2027-01-31 10:00")
	s, n := cal.Period(ResetMonthRolling, 0, jan31, at("2027-02-28 08:00"))
	if !s.Equal(at("2027-02-28 00:00")) || !n.Equal(at("2027-03-31 00:00")) {
		t.Errorf("rolling February %s .. %s", s, n)
	}

	// Due when the last reset is before the current period.
	if !cal.ResetDue(ResetJalaliMonth, 0, anchor, at("2026-11-20 10:00"), now) {
		t.Error("reset should be due")
	}
	if cal.ResetDue(ResetJalaliMonth, 0, anchor, at("2026-11-23 10:00"), now) {
		t.Error("reset already done this month")
	}
	if cal.ResetDue(ResetNever, 0, anchor, at("2000-01-01 00:00"), now) {
		t.Error("never is never due")
	}
}
