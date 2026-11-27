package jalali

import (
	"testing"
	"time"
)

func TestKnownDates(t *testing.T) {
	cases := []struct {
		g    string
		want Date
	}{
		{"1979-02-11", Date{1357, 11, 22}},
		{"2021-03-20", Date{1399, 12, 30}},
		{"2021-03-21", Date{1400, 1, 1}},
		{"2024-03-20", Date{1403, 1, 1}},
		{"2025-03-20", Date{1403, 12, 30}},
		{"2025-03-21", Date{1404, 1, 1}},
		{"2026-03-21", Date{1405, 1, 1}},
		{"2026-11-27", Date{1405, 9, 6}},
	}
	for _, tc := range cases {
		g, _ := time.Parse(time.DateOnly, tc.g)
		got := FromTime(g)
		if got != tc.want {
			t.Errorf("%s: got %s want %s", tc.g, got, tc.want)
		}
		y, m, d := tc.want.Gregorian()
		if back := time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Format(time.DateOnly); back != tc.g {
			t.Errorf("%s back to Gregorian: %s", tc.want, back)
		}
	}
}

func TestRoundTripEveryDay(t *testing.T) {
	day := time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC)
	prev := FromTime(day.AddDate(0, 0, -1))
	for i := 0; i < 365*80; i++ {
		d := FromTime(day)
		y, m, dd := d.Gregorian()
		if y != day.Year() || m != day.Month() || dd != day.Day() {
			t.Fatalf("%s -> %s -> %d-%d-%d", day.Format(time.DateOnly), d, y, m, dd)
		}
		// Consecutive days advance by exactly one Jalali day.
		next := prev.Day + 1
		if d.Day != next && !(d.Day == 1 && prev.Day == MonthLength(prev.Year, prev.Month)) {
			t.Fatalf("%s follows %s", d, prev)
		}
		if d.Day > MonthLength(d.Year, d.Month) {
			t.Fatalf("%s is past the month length", d)
		}
		prev = d
		day = day.AddDate(0, 0, 1)
	}
}

func TestLeapYears(t *testing.T) {
	for _, y := range []int{1399, 1403, 1408} {
		if !IsLeap(y) {
			t.Errorf("%d should be leap", y)
		}
	}
	for _, y := range []int{1400, 1401, 1402, 1404, 1405} {
		if IsLeap(y) {
			t.Errorf("%d should not be leap", y)
		}
	}
	if MonthLength(1403, 12) != 30 || MonthLength(1404, 12) != 29 || MonthLength(1404, 7) != 30 || MonthLength(1404, 6) != 31 {
		t.Error("month lengths")
	}
	if got := (Date{1404, 12, 15}).AddMonths(1); got != (Date{1405, 1, 1}) {
		t.Errorf("AddMonths %s", got)
	}
}
