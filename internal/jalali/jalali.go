// Package jalali converts between the Gregorian and the Jalali (Solar Hijri)
// calendars. It follows the arithmetic of Kazimierz Borkowski's algorithm as
// used by the jalaali-js library, valid for Jalali years -61 to 3177.
package jalali

import (
	"fmt"
	"time"
)

// breaks are the years in which the 33-year leap cycle changes.
var breaks = [...]int{-61, 9, 38, 199, 426, 686, 756, 818, 1111, 1181, 1210,
	1635, 2060, 2097, 2192, 2262, 2324, 2394, 2456, 3178}

// Date is a Jalali calendar date.
type Date struct {
	Year, Month, Day int
}

func (d Date) String() string { return fmt.Sprintf("%04d/%02d/%02d", d.Year, d.Month, d.Day) }

// jalCal returns how many years have passed since the last leap year (0 means
// jy itself is a leap year), the Gregorian year jy starts in, and the March
// day of 1 Farvardin.
func jalCal(jy int) (leap, gy, march int) {
	gy = jy + 621
	leapJ := -14
	jp := breaks[0]
	jump := 0
	for i := 1; i < len(breaks); i++ {
		jm := breaks[i]
		jump = jm - jp
		if jy < jm {
			break
		}
		leapJ += jump/33*8 + jump%33/4
		jp = jm
	}
	n := jy - jp
	leapJ += n/33*8 + (n%33+3)/4
	if jump%33 == 4 && jump-n == 4 {
		leapJ++
	}
	leapG := gy/4 - (gy/100+1)*3/4 - 150
	march = 20 + leapJ - leapG
	if jump-n < 6 {
		n = n - jump + (jump+4)/33*33
	}
	leap = ((n+1)%33 - 1) % 4
	if leap == -1 {
		leap = 4
	}
	return leap, gy, march
}

// g2d returns the Julian day number of a Gregorian date.
func g2d(gy, gm, gd int) int {
	d := (gy+(gm-8)/6+100100)*1461/4 + (153*((gm+9)%12)+2)/5 + gd - 34840408
	return d - (gy+100100+(gm-8)/6)/100*3/4 + 752
}

// d2g returns the Gregorian date of a Julian day number.
func d2g(jdn int) (gy, gm, gd int) {
	j := 4*jdn + 139361631
	j += (4*jdn+183187720)/146097*3/4*4 - 3908
	i := j%1461/4*5 + 308
	gd = i%153/5 + 1
	gm = i/153%12 + 1
	gy = j/1461 - 100100 + (8-gm)/6
	return gy, gm, gd
}

func j2d(jy, jm, jd int) int {
	_, gy, march := jalCal(jy)
	return g2d(gy, 3, march) + (jm-1)*31 - jm/7*(jm-7) + jd - 1
}

func d2j(jdn int) Date {
	gy, _, _ := d2g(jdn)
	jy := gy - 621
	leap, _, march := jalCal(jy)
	k := jdn - g2d(gy, 3, march)
	if k >= 0 {
		if k <= 185 {
			return Date{jy, 1 + k/31, k%31 + 1}
		}
		k -= 186
	} else {
		jy--
		k += 179
		if leap == 1 {
			k++
		}
	}
	return Date{jy, 7 + k/30, k%30 + 1}
}

// FromGregorian returns the Jalali date of a Gregorian date.
func FromGregorian(y int, m time.Month, d int) Date { return d2j(g2d(y, int(m), d)) }

// FromTime returns the Jalali date of t in t's location.
func FromTime(t time.Time) Date {
	y, m, d := t.Date()
	return FromGregorian(y, m, d)
}

// Gregorian returns the Gregorian date of a Jalali date.
func (d Date) Gregorian() (int, time.Month, int) {
	gy, gm, gd := d2g(j2d(d.Year, d.Month, d.Day))
	return gy, time.Month(gm), gd
}

// Time returns midnight of the date in loc.
func (d Date) Time(loc *time.Location) time.Time {
	y, m, day := d.Gregorian()
	return time.Date(y, m, day, 0, 0, 0, 0, loc)
}

// IsLeap reports whether a Jalali year has 366 days.
func IsLeap(jy int) bool {
	leap, _, _ := jalCal(jy)
	return leap == 0
}

// MonthLength returns the number of days in a Jalali month.
func MonthLength(jy, jm int) int {
	switch {
	case jm <= 6:
		return 31
	case jm <= 11:
		return 30
	case IsLeap(jy):
		return 30
	}
	return 29
}

// AddMonths returns the first day of the month n months after d's month.
func (d Date) AddMonths(n int) Date {
	m := d.Year*12 + (d.Month - 1) + n
	return Date{m / 12, m%12 + 1, 1}
}
