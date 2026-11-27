package policy

import (
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/jalali"
)

// Calendar decides where traffic-reset periods start.
type Calendar struct {
	// Loc is the panel's time zone; periods start at midnight there.
	Loc *time.Location
	// WeekStart is the first day of a week: Saturday in Iran, Monday in most
	// other places.
	WeekStart time.Weekday
}

func (c Calendar) loc() *time.Location {
	if c.Loc == nil {
		return time.Local
	}
	return c.Loc
}

func midnight(t time.Time) time.Time {
	y, m, d := t.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, t.Location())
}

// Period returns the start of the reset period that contains now and the
// start of the next one. anchor is when the user's clock started, for the
// rolling strategies. For "never" both are zero.
func (c Calendar) Period(strategy string, intervalDays int, anchor, now time.Time) (start, next time.Time) {
	t := now.In(c.loc())
	day := midnight(t)
	switch strategy {
	case ResetDay:
		return day, day.AddDate(0, 0, 1)
	case ResetWeek:
		back := (int(t.Weekday()) - int(c.WeekStart) + 7) % 7
		start = day.AddDate(0, 0, -back)
		return start, start.AddDate(0, 0, 7)
	case ResetMonth:
		start = time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, t.Location())
		return start, start.AddDate(0, 1, 0)
	case ResetMonthRolling:
		dom := anchor.In(c.loc()).Day()
		at := func(y int, m time.Month) time.Time {
			last := time.Date(y, m+1, 0, 0, 0, 0, 0, t.Location()).Day()
			return time.Date(y, m, min(dom, last), 0, 0, 0, 0, t.Location())
		}
		start = at(t.Year(), t.Month())
		if start.After(day) {
			prev := time.Date(t.Year(), t.Month()-1, 1, 0, 0, 0, 0, t.Location())
			start = at(prev.Year(), prev.Month())
		}
		nm := time.Date(start.Year(), start.Month()+1, 1, 0, 0, 0, 0, t.Location())
		return start, at(nm.Year(), nm.Month())
	case ResetYear:
		start = time.Date(t.Year(), 1, 1, 0, 0, 0, 0, t.Location())
		return start, start.AddDate(1, 0, 0)
	case ResetEveryNDays:
		if intervalDays < 1 {
			return time.Time{}, time.Time{}
		}
		first := midnight(anchor.In(c.loc()))
		if day.Before(first) {
			return first, first.AddDate(0, 0, intervalDays)
		}
		// Count calendar days in UTC so time-zone shifts cannot skew it.
		utc := func(x time.Time) time.Time { return time.Date(x.Year(), x.Month(), x.Day(), 0, 0, 0, 0, time.UTC) }
		days := int(utc(day).Sub(utc(first)).Hours() / 24)
		start = first.AddDate(0, 0, days/intervalDays*intervalDays)
		return start, start.AddDate(0, 0, intervalDays)
	case ResetJalaliMonth:
		jd := jalali.FromTime(t)
		first := jalali.Date{Year: jd.Year, Month: jd.Month, Day: 1}
		return first.Time(t.Location()), first.AddMonths(1).Time(t.Location())
	case ResetJalaliYear:
		jd := jalali.FromTime(t)
		return jalali.Date{Year: jd.Year, Month: 1, Day: 1}.Time(t.Location()),
			jalali.Date{Year: jd.Year + 1, Month: 1, Day: 1}.Time(t.Location())
	}
	return time.Time{}, time.Time{}
}

// ResetDue reports whether a user whose traffic was last reset (or who was
// created) at last needs a reset at now.
func (c Calendar) ResetDue(strategy string, intervalDays int, anchor, last, now time.Time) bool {
	start, _ := c.Period(strategy, intervalDays, anchor, now)
	return !start.IsZero() && last.Before(start) && !now.Before(start)
}
