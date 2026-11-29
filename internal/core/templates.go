package core

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/jalali"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// TemplateVariable documents one {{NAME}} placeholder.
type TemplateVariable struct {
	Name    string `json:"name"`
	FA      string `json:"fa"`
	EN      string `json:"en"`
	Example string `json:"example"`
	// Emoji marks the variable in the picker and goes before it when
	// inserted with one.
	Emoji string `json:"emoji"`
	// Group sorts the picker: user, time, traffic or config.
	Group string `json:"group"`
	// PerLink is true for values that differ between a user's configs, such
	// as the node; they work in config names only.
	PerLink bool `json:"perLink,omitempty"`
}

// TemplateVariables lists every placeholder the panel fills in.
var TemplateVariables = []TemplateVariable{
	{Name: "USERNAME", FA: "نام کاربری", EN: "Username", Emoji: "👤", Group: "user", Example: "ali"},
	{Name: "STATUS", FA: "وضعیت (انگلیسی)", EN: "Status", Emoji: "🟢", Group: "user", Example: "active"},
	{Name: "STATUS_FA", FA: "وضعیت (فارسی)", EN: "Status in Persian", Emoji: "🟢", Group: "user", Example: "فعال"},
	{Name: "DAYS_LEFT", FA: "روزهای باقی‌مانده", EN: "Days left", Emoji: "⏳", Group: "time", Example: "23"},
	{Name: "EXPIRE_DATE", FA: "تاریخ انقضا (شمسی)", EN: "Expiry date (Jalali)", Emoji: "📅", Group: "time", Example: "1405/10/12"},
	{Name: "EXPIRE_DATE_EN", FA: "تاریخ انقضا (میلادی)", EN: "Expiry date", Emoji: "📅", Group: "time", Example: "2027-01-02"},
	{Name: "EXPIRE_UNIX", FA: "زمان انقضا (یونیکس)", EN: "Expiry as Unix time", Emoji: "🕒", Group: "time", Example: "1798380000"},
	{Name: "TRAFFIC_USED", FA: "حجم مصرف‌شده", EN: "Traffic used", Emoji: "📈", Group: "traffic", Example: "12.5 GB"},
	{Name: "TRAFFIC_LEFT", FA: "حجم باقی‌مانده", EN: "Traffic left", Emoji: "📊", Group: "traffic", Example: "37.5 GB"},
	{Name: "TOTAL_TRAFFIC", FA: "کل حجم", EN: "Total traffic", Emoji: "💾", Group: "traffic", Example: "50 GB"},
	{Name: "TRAFFIC_USED_BYTES", FA: "مصرف به بایت", EN: "Used, in bytes", Emoji: "📈", Group: "traffic", Example: "13421772800"},
	{Name: "TRAFFIC_LEFT_BYTES", FA: "باقی‌مانده به بایت", EN: "Left, in bytes", Emoji: "📊", Group: "traffic", Example: "40265318400"},
	{Name: "TOTAL_TRAFFIC_BYTES", FA: "کل حجم به بایت", EN: "Total, in bytes", Emoji: "💾", Group: "traffic", Example: "53687091200"},
	{Name: "LIFETIME_USED", FA: "مصرف کل از ابتدا", EN: "Lifetime usage", Emoji: "♾️", Group: "traffic", Example: "320 GB"},
	{Name: "LIFETIME_USED_BYTES", FA: "مصرف کل به بایت", EN: "Lifetime usage, in bytes", Emoji: "♾️", Group: "traffic", Example: "343597383680"},
	{Name: "RESET_STRATEGY", FA: "روش ریست حجم", EN: "Reset strategy", Emoji: "🔁", Group: "traffic", Example: "jalali_month"},
	{Name: "NEXT_RESET_DATE", FA: "تاریخ ریست بعدی (شمسی)", EN: "Next reset (Jalali)", Emoji: "🔄", Group: "time", Example: "1405/11/01"},
	{Name: "NEXT_RESET_UNIX", FA: "ریست بعدی (یونیکس)", EN: "Next reset as Unix time", Emoji: "🔄", Group: "time", Example: "1800000000"},
	{Name: "LAST_RESET_DATE", FA: "تاریخ آخرین ریست (شمسی)", EN: "Last reset (Jalali)", Emoji: "↩️", Group: "time", Example: "1405/10/01"},
	{Name: "CREATED_AT_UNIX", FA: "زمان ساخت (یونیکس)", EN: "Created, Unix time", Emoji: "🗓️", Group: "time", Example: "1790000000"},
	{Name: "DEVICE_LIMIT", FA: "تعداد دستگاه مجاز", EN: "Device limit", Emoji: "📱", Group: "user", Example: "2"},
	{Name: "EMAIL", FA: "ایمیل", EN: "Email", Emoji: "📧", Group: "user", Example: "ali@example.com"},
	{Name: "TELEGRAM_ID", FA: "آیدی تلگرام", EN: "Telegram ID", Emoji: "✈️", Group: "user", Example: "123456789"},
	{Name: "NOTE", FA: "یادداشت کاربر", EN: "User note", Emoji: "📝", Group: "user", Example: "VIP"},
	{Name: "ID", FA: "شناسه‌ی کاربر", EN: "User ID", Emoji: "🆔", Group: "user", Example: "42"},
	{Name: "SHORT_UUID", FA: "توکن اشتراک", EN: "Subscription token", Emoji: "🔑", Group: "user", Example: "aB3dE5fG7hJ9kL1m"},
	{Name: "SUBSCRIPTION_URL", FA: "لینک اشتراک", EN: "Subscription link", Emoji: "🔗", Group: "user", Example: "https://sub.example.com/sub/aB3d…"},
	{Name: "NODE", FA: "نام نود", EN: "Node name", Emoji: "🖥️", Group: "config", Example: "Germany 1", PerLink: true},
	{Name: "INBOUND", FA: "نام اینباند", EN: "Inbound tag", Emoji: "🚪", Group: "config", Example: "vless-reality", PerLink: true},
	{Name: "PROTOCOL", FA: "پروتکل", EN: "Protocol", Emoji: "🧬", Group: "config", Example: "vless", PerLink: true},
	{Name: "TRANSPORT", FA: "انتقال", EN: "Transport", Emoji: "🛣️", Group: "config", Example: "xhttp", PerLink: true},
	{Name: "SECURITY", FA: "امنیت", EN: "Security", Emoji: "🔒", Group: "config", Example: "reality", PerLink: true},
	{Name: "COUNTRY", FA: "کد کشور نود", EN: "Node country code", Emoji: "🌍", Group: "config", Example: "DE", PerLink: true},
	{Name: "FLAG", FA: "پرچم کشور نود", EN: "Node country flag", Emoji: "🏳️", Group: "config", Example: "🇩🇪", PerLink: true},
}

var statusFA = map[policy.UserStatus]string{
	policy.StatusActive: "فعال", policy.StatusOnHold: "در انتظار اتصال", policy.StatusLimited: "حجم تمام شده",
	policy.StatusExpired: "منقضی", policy.StatusDisabled: "غیرفعال",
}

// humanBytes formats a byte count as "12.5 GB".
func humanBytes(n int64) string {
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	f := float64(n)
	i := 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	if i < 2 {
		return fmt.Sprintf("%.0f %s", f, units[i])
	}
	s := strconv.FormatFloat(f, 'f', 2, 64)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	return s + " " + units[i]
}

func jalaliDate(t *time.Time, loc *time.Location) string {
	if t == nil {
		return ""
	}
	if loc == nil {
		loc = time.Local
	}
	return jalali.FromTime(t.In(loc)).String()
}

// Flag returns the flag emoji of a two-letter country code.
func Flag(cc string) string {
	cc = strings.ToUpper(cc)
	if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
		return ""
	}
	return string(rune(0x1F1E6+int(cc[0]-'A'))) + string(rune(0x1F1E6+int(cc[1]-'A')))
}

// TemplateValues returns the per-user placeholder values.
func (s *Service) TemplateValues(u *User, subURL string) map[string]string {
	now := s.now()
	v := map[string]string{
		"USERNAME": u.Username, "STATUS": string(u.Status), "STATUS_FA": statusFA[u.Status],
		"TRAFFIC_USED": humanBytes(u.TrafficUsedBytes), "TRAFFIC_USED_BYTES": strconv.FormatInt(u.TrafficUsedBytes, 10),
		"LIFETIME_USED": humanBytes(u.LifetimeUsedBytes), "LIFETIME_USED_BYTES": strconv.FormatInt(u.LifetimeUsedBytes, 10),
		"RESET_STRATEGY": u.ResetStrategy, "CREATED_AT_UNIX": strconv.FormatInt(u.CreatedAt.Unix(), 10),
		"DEVICE_LIMIT": strconv.Itoa(u.DeviceLimit), "EMAIL": u.Email, "NOTE": u.Note, "DESCRIPTION": u.Note,
		"ID": strconv.FormatInt(u.ID, 10), "SHORT_UUID": u.SubToken, "SUB_TOKEN": u.SubToken, "SUBSCRIPTION_URL": subURL,
		"LAST_RESET_DATE": jalaliDate(u.LastResetAt, s.Calendar.Loc), "NEXT_RESET_DATE": jalaliDate(u.NextResetAt, s.Calendar.Loc),
	}
	if u.TrafficLimitBytes > 0 {
		left := max(u.TrafficLimitBytes-u.TrafficUsedBytes, 0)
		v["TOTAL_TRAFFIC"], v["TOTAL_TRAFFIC_BYTES"] = humanBytes(u.TrafficLimitBytes), strconv.FormatInt(u.TrafficLimitBytes, 10)
		v["TRAFFIC_LEFT"], v["TRAFFIC_LEFT_BYTES"] = humanBytes(left), strconv.FormatInt(left, 10)
	} else {
		v["TOTAL_TRAFFIC"], v["TRAFFIC_LEFT"] = "∞", "∞"
		v["TOTAL_TRAFFIC_BYTES"], v["TRAFFIC_LEFT_BYTES"] = "0", "0"
	}
	switch {
	case u.Status == policy.StatusOnHold:
		v["DAYS_LEFT"] = strconv.Itoa(u.HoldDays)
	case u.ExpireAt == nil:
		v["DAYS_LEFT"] = "∞"
	default:
		v["DAYS_LEFT"] = strconv.Itoa(max(int(u.ExpireAt.Sub(now).Hours()/24), 0))
		v["EXPIRE_DATE"] = jalaliDate(u.ExpireAt, s.Calendar.Loc)
		v["EXPIRE_DATE_EN"] = u.ExpireAt.Format("2006-01-02")
		v["EXPIRE_UNIX"] = strconv.FormatInt(u.ExpireAt.Unix(), 10)
	}
	if u.NextResetAt != nil {
		v["NEXT_RESET_UNIX"] = strconv.FormatInt(u.NextResetAt.Unix(), 10)
	}
	if u.TelegramID != nil {
		v["TELEGRAM_ID"] = strconv.FormatInt(*u.TelegramID, 10)
	}
	return v
}

// ExpandTemplate replaces {{NAME}} with its value; unknown names stay.
func ExpandTemplate(text string, values ...map[string]string) string {
	if !strings.Contains(text, "{{") {
		return text
	}
	var b strings.Builder
	for {
		i := strings.Index(text, "{{")
		if i < 0 {
			break
		}
		j := strings.Index(text[i+2:], "}}")
		if j < 0 {
			break
		}
		name := strings.ToUpper(strings.TrimSpace(text[i+2 : i+2+j]))
		b.WriteString(text[:i])
		found := false
		for _, m := range values {
			if val, ok := m[name]; ok {
				b.WriteString(val)
				found = true
				break
			}
		}
		if !found {
			b.WriteString(text[i : i+2+j+2])
		}
		text = text[i+2+j+2:]
	}
	b.WriteString(text)
	return strings.TrimSpace(b.String())
}
