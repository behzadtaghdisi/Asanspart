// Package subpage renders the page people see when they open their
// subscription link in a browser: usage, expiry, the link as a QR code, every
// config, and buttons that add the subscription to common apps.
package subpage

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/behzadtaghdisi/asanspart/internal/jalali"
)

//go:embed page.html icon.png vazirmatn-arabic.woff2 vazirmatn-latin.woff2
var files embed.FS

var tmpl = template.Must(template.New("page.html").ParseFS(files, "page.html"))

// defaultLogo is the panel's logo as a data: URL: the page loads nothing but
// its font. It is also the page's icon in tabs and on home screens.
var defaultLogo = func() template.URL {
	b, err := files.ReadFile("icon.png")
	if err != nil {
		panic(err)
	}
	return template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(b)) //nolint:gosec // our own file
}()

// FontPath is where the page's font is served, next to the subscriptions.
const FontPath = "/_asp/font/"

// Font serves the embedded fonts.
func Font(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, FontPath)
	if name != "vazirmatn-arabic.woff2" && name != "vazirmatn-latin.woff2" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	b, _ := files.ReadFile(name)
	h := w.Header()
	h.Set("Content-Type", "font/woff2")
	h.Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Write(b) //nolint:errcheck
}

// Data is what the page shows.
type Data struct {
	Lang string // "fa" or "en"
	// Title names the subscription in the apps it is added to. The page
	// itself shows only the logo.
	Title      string
	Username   string
	Status     string // active, on_hold, limited, expired, disabled
	Blocked    string
	UsedBytes  int64
	LimitBytes int64
	ExpireAt   *time.Time
	HoldDays   int
	Announce   string
	Note       string
	SubURL     string
	Links      []string
	SupportURL string
	WebPageURL string
	// Daily is the user's traffic per day, oldest first, for the chart.
	Daily []Day
	// BrandLogo (a data: URL) is the logo of the user's reseller, shown in
	// place of the panel's.
	BrandLogo string
	// Files are WireGuard and OpenVPN config files to download.
	Files []File
}

// File is a config file the page offers for download.
type File struct {
	Name     string
	Kind     string // wireguard, amneziawg or openvpn
	URL      string // where it downloads from
	Content  string // shown as a QR code for WireGuard apps
	Username string // OpenVPN sign-in
	Password string
}

type fileItem struct {
	File
	QR template.URL
}

// Day is one day of a user's traffic.
type Day struct {
	Day       string // 2006-01-02
	UpBytes   int64
	DownBytes int64
}

type link struct {
	Name string
	URL  string
}

// group is one category of configs. The visitor picks one and sees only its
// configs.
type group struct {
	Key   string
	Label string
	Count string
	Hint  string // key of the text on how to use its files
	Items []link
	Files []fileItem
}

// categories are the groups in the order the page lists them.
var categories = []struct{ key, label string }{
	{"vless", "VLESS"},
	{"vmess", "VMess"},
	{"trojan", "Trojan"},
	{"ss", "Shadowsocks"},
	{"hysteria2", "Hysteria2"},
	{"hysteria", "Hysteria"},
	{"tuic", "TUIC"},
	{"anytls", "AnyTLS"},
	{"naive", "Naive"},
	{"wireguard", "WireGuard"},
	{"amneziawg", "AmneziaWG"},
	{"openvpn", "OpenVPN"},
	{"other", "SOCKS / HTTP"},
}

// category returns the group key of a link's scheme or a file's kind.
func category(scheme string) string {
	scheme = strings.ToLower(scheme)
	switch {
	case scheme == "hy2":
		return "hysteria2"
	case scheme == "wg":
		return "wireguard"
	case strings.HasPrefix(scheme, "naive"):
		return "naive"
	}
	for _, c := range categories {
		if c.key == scheme {
			return scheme
		}
	}
	return "other"
}

// linkName is the name a link carries: after the #, or for vmess inside its
// JSON.
func linkName(l string) string {
	if raw, ok := strings.CutPrefix(l, "vmess://"); ok {
		var j struct {
			PS string `json:"ps"`
		}
		if b, err := base64.StdEncoding.DecodeString(raw); err == nil && json.Unmarshal(b, &j) == nil && j.PS != "" {
			return j.PS
		}
	}
	if i := strings.LastIndex(l, "#"); i >= 0 {
		if n, err := url.QueryUnescape(l[i+1:]); err == nil && n != "" {
			return n
		}
	}
	return l
}

// groups sorts the links and files into categories; empty ones are left out.
func (v *view) groups() {
	byKey := map[string]*group{}
	at := func(key string) *group {
		if byKey[key] == nil {
			byKey[key] = &group{Key: key, Hint: "hint_" + key}
		}
		return byKey[key]
	}
	for _, l := range v.Links {
		scheme, _, _ := strings.Cut(l, "://")
		g := at(category(scheme))
		g.Items = append(g.Items, link{Name: linkName(l), URL: l})
	}
	for _, f := range v.Data.Files {
		it := fileItem{File: f}
		if f.Kind != "openvpn" {
			if code, err := qr.Encode(f.Content, qr.M); err == nil {
				code.Scale = 6
				it.QR = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()))
			}
		}
		g := at(category(f.Kind))
		g.Files = append(g.Files, it)
	}
	for _, c := range categories {
		if g := byKey[c.key]; g != nil {
			g.Label = c.label
			g.Count = v.num(fmt.Sprint(len(g.Items) + len(g.Files)))
			v.Groups = append(v.Groups, *g)
		}
	}
}

type app struct {
	Name     string
	Import   template.URL
	Download string
}

type platform struct {
	Name string
	Apps []app
}

type view struct {
	Data
	Dir         string
	T           map[string]string
	StatusLabel string
	StatusColor string
	Used        string
	Limit       string
	Percent     int
	PercentText string
	Expire      string
	Left        string
	QR          template.URL
	Groups      []group
	Platforms   []platform
	NoteLines   []string
	Nonce       string
	Chart       template.HTML
	Logo        template.URL
	ChartTotal  string
	ChartFrom   string
	ChartTo     string
}

var texts = map[string]map[string]string{
	"fa": {
		"usage": "مصرف", "of": "از", "unlimited": "نامحدود", "expiry": "انقضا", "never": "بدون انقضا",
		"copy": "کپی لینک", "copied": "کپی شد", "configs": "کانفیگ‌ها", "apps": "افزودن به برنامه",
		"add": "افزودن", "download": "دانلود", "scan": "با برنامه اسکن کنید", "support": "پشتیبانی", "site": "وب‌سایت",
		"hold": "مدت از اولین اتصال شروع می‌شود", "days": "روز", "left": "مانده", "ended": "تمام شده",
		"active": "فعال", "on_hold": "در انتظار اولین اتصال", "limited": "حجم تمام شده", "expired": "منقضی شده", "disabled": "غیرفعال",
		"pick": "نوع اتصال را انتخاب کن تا کانفیگ‌هایش را ببینی.", "user": "نام کاربری", "pass": "رمز", "showQR": "نمایش QR",
		"hint_wireguard": "فایل را دانلود کن و در برنامه‌ی WireGuard وارد کن، یا QR را با آن اسکن کن.",
		"hint_amneziawg": "فایل را دانلود کن و در برنامه‌ی AmneziaWG یا AmneziaVPN وارد کن. برنامه‌ی معمولی WireGuard این فایل را نمی‌خواند.",
		"hint_openvpn":   "فایل را دانلود کن و در برنامه‌ی OpenVPN Connect وارد کن؛ نام کاربری و رمز همین‌جاست.",
		"link":           "لینک اشتراک", "copyConfig": "کپی", "chart": "مصرف روزانه", "total": "مجموع", "down": "دانلود", "up": "آپلود",
	},
	"en": {
		"usage": "Usage", "of": "of", "unlimited": "unlimited", "expiry": "Expires", "never": "No expiry",
		"copy": "Copy link", "copied": "Copied", "configs": "Configs", "apps": "Add to an app",
		"add": "Add", "download": "Download", "scan": "Scan with your app", "support": "Support", "site": "Website",
		"hold": "The time starts at your first connection", "days": "days", "left": "left", "ended": "ended",
		"active": "Active", "on_hold": "Waiting for first use", "limited": "Traffic used up", "expired": "Expired", "disabled": "Disabled",
		"pick": "Pick a connection type to see its configs.", "user": "Username", "pass": "Password", "showQR": "Show QR",
		"hint_wireguard": "Download the file and import it into the WireGuard app, or scan the QR code with it.",
		"hint_amneziawg": "Download the file and import it into AmneziaWG or AmneziaVPN. The plain WireGuard app cannot read it.",
		"hint_openvpn":   "Download the file and import it into OpenVPN Connect; the username and password are here.",
		"link":           "Subscription link", "copyConfig": "Copy", "chart": "Daily usage", "total": "Total", "down": "Download", "up": "Upload",
	},
}

var faDigits = strings.NewReplacer("0", "۰", "1", "۱", "2", "۲", "3", "۳", "4", "۴", "5", "۵", "6", "۶", "7", "۷", "8", "۸", "9", "۹", ".", "٫")

func (v *view) num(s string) string {
	if v.Lang == "fa" {
		return faDigits.Replace(s)
	}
	return s
}

func (v *view) bytes(n int64) string {
	units := []string{"B", "KB", "MB", "GB", "TB"}
	if v.Lang == "fa" {
		units = []string{"بایت", "کیلوبایت", "مگابایت", "گیگابایت", "ترابایت"}
	}
	f := float64(n)
	i := 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	s := fmt.Sprintf("%.0f", f)
	if i >= 3 {
		s = strings.TrimSuffix(strings.TrimSuffix(fmt.Sprintf("%.2f", f), "0"), ".0")
	}
	return v.num(s) + " " + units[i]
}

var faMonths = []string{"فروردین", "اردیبهشت", "خرداد", "تیر", "مرداد", "شهریور", "مهر", "آبان", "آذر", "دی", "بهمن", "اسفند"}

// Render writes the page.
func Render(w http.ResponseWriter, d Data) error {
	if d.Lang != "en" {
		d.Lang = "fa"
	}
	v := &view{Data: d, Dir: "rtl", T: texts[d.Lang]}
	if d.Lang == "en" {
		v.Dir = "ltr"
	}
	v.StatusLabel = v.T[d.Status]
	v.StatusColor = map[string]string{"active": "ok", "on_hold": "info", "limited": "warn", "expired": "bad", "disabled": "muted"}[d.Status]
	v.Used = v.bytes(d.UsedBytes)
	v.Limit = v.T["unlimited"]
	if d.LimitBytes > 0 {
		v.Limit = v.bytes(d.LimitBytes)
		v.Percent = int(float64(d.UsedBytes) / float64(d.LimitBytes) * 100)
		if v.Percent > 100 {
			v.Percent = 100
		}
	}
	v.PercentText = v.num(fmt.Sprint(v.Percent)) + "%"
	if d.Lang == "fa" {
		v.PercentText = v.num(fmt.Sprint(v.Percent)) + "٪"
	}
	switch {
	case d.Status == "on_hold":
		v.Expire = v.T["hold"]
		v.Left = v.num(fmt.Sprint(d.HoldDays)) + " " + v.T["days"]
	case d.ExpireAt == nil:
		v.Expire = v.T["never"]
	default:
		if d.Lang == "fa" {
			j := jalali.FromTime(d.ExpireAt.In(time.Local))
			v.Expire = v.num(fmt.Sprint(j.Day)) + " " + faMonths[j.Month-1] + " " + v.num(fmt.Sprint(j.Year))
		} else {
			v.Expire = d.ExpireAt.Format("2 Jan 2006")
		}
		if left := time.Until(*d.ExpireAt); left > 0 {
			v.Left = v.num(fmt.Sprint(int(left.Hours()/24))) + " " + v.T["days"] + " " + v.T["left"]
		} else {
			v.Left = v.T["ended"]
		}
	}
	v.chart()
	v.groups()
	v.Logo = defaultLogo
	if strings.HasPrefix(d.BrandLogo, "data:image/") {
		v.Logo = template.URL(d.BrandLogo) //nolint:gosec // checked when it was saved
	}
	if code, err := qr.Encode(d.SubURL, qr.M); err == nil {
		code.Scale = 8
		v.QR = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()))
	}
	enc := url.QueryEscape(d.SubURL)
	b64 := base64.StdEncoding.EncodeToString([]byte(d.SubURL))
	name := url.QueryEscape(d.Title)
	v.Platforms = []platform{
		{Name: "Android", Apps: []app{
			{Name: "Happ", Import: template.URL("happ://add/" + d.SubURL), Download: "https://www.happ.su/main"},
			{Name: "Hiddify", Import: template.URL("hiddify://import/" + d.SubURL + "#" + name), Download: "https://github.com/hiddify/hiddify-app/releases/latest"},
			{Name: "v2rayNG", Import: template.URL("v2rayng://install-sub?url=" + enc + "&name=" + name), Download: "https://github.com/2dust/v2rayNG/releases/latest"},
		}},
		{Name: "iOS", Apps: []app{
			{Name: "Happ", Import: template.URL("happ://add/" + d.SubURL), Download: "https://www.happ.su/main"},
			{Name: "Streisand", Import: template.URL("streisand://import/" + d.SubURL + "#" + name)},
			{Name: "Shadowrocket", Import: template.URL("sub://" + b64)},
		}},
		{Name: "Windows / macOS", Apps: []app{
			{Name: "Hiddify", Import: template.URL("hiddify://import/" + d.SubURL + "#" + name), Download: "https://github.com/hiddify/hiddify-app/releases/latest"},
			{Name: "v2rayN", Download: "https://github.com/2dust/v2rayN/releases/latest"},
		}},
	}
	for _, line := range strings.Split(strings.TrimSpace(d.Note), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			v.NoteLines = append(v.NoteLines, line)
		}
	}
	nonce := make([]byte, 16)
	rand.Read(nonce) //nolint:errcheck
	v.Nonce = base64.StdEncoding.EncodeToString(nonce)

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, v); err != nil {
		return err
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; img-src data:; font-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-"+v.Nonce+"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	_, err := w.Write(buf.Bytes())
	return err
}

// WantsPage reports whether the request comes from a browser rather than a
// client app, which never ask for HTML.
func WantsPage(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// chart draws the daily usage as an SVG bar chart: download and upload
// stacked, with a tooltip per day. It needs no script.
func (v *view) chart() {
	days := v.Daily
	if len(days) == 0 {
		return
	}
	var top, total int64
	for _, d := range days {
		top = max(top, d.UpBytes+d.DownBytes)
		total += d.UpBytes + d.DownBytes
	}
	if total == 0 {
		return
	}
	const w, h, gap = 300.0, 96.0, 4.0
	bw := (w - gap*float64(len(days)-1)) / float64(len(days))
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="chart" viewBox="0 0 %.0f %.0f" preserveAspectRatio="none" role="img">`, w, h)
	for i, d := range days {
		x := float64(i) * (bw + gap)
		if v.Dir == "rtl" {
			x = w - x - bw
		}
		all := float64(d.UpBytes+d.DownBytes) / float64(top) * (h - 4)
		down := float64(d.DownBytes) / float64(top) * (h - 4)
		label := template.HTMLEscapeString(v.dayLabel(d.Day) + " · " + v.bytes(d.UpBytes+d.DownBytes))
		fmt.Fprintf(&b, `<g><title>%s</title><rect class="bg" x="%.2f" y="0" width="%.2f" height="%.0f" rx="3"/>`, label, x, bw, h)
		if all > 0 {
			all = max(all, 2)
			fmt.Fprintf(&b, `<rect class="up" x="%.2f" y="%.2f" width="%.2f" height="%.2f" rx="3"/>`, x, h-all, bw, all)
			if down > 0 {
				fmt.Fprintf(&b, `<rect class="down" x="%.2f" y="%.2f" width="%.2f" height="%.2f" rx="3"/>`, x, h-down, bw, max(down, 1))
			}
		}
		b.WriteString(`</g>`)
	}
	b.WriteString(`</svg>`)
	v.Chart = template.HTML(b.String()) //nolint:gosec // built from numbers and escaped labels
	v.ChartTotal = v.bytes(total)
	v.ChartFrom, v.ChartTo = v.dayLabel(days[0].Day), v.dayLabel(days[len(days)-1].Day)
}

func (v *view) dayLabel(day string) string {
	t, err := time.Parse("2006-01-02", day)
	if err != nil {
		return day
	}
	if v.Lang == "fa" {
		j := jalali.FromTime(t)
		return v.num(fmt.Sprint(j.Day)) + " " + faMonths[j.Month-1]
	}
	return t.Format("2 Jan")
}
