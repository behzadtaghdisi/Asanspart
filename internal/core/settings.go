package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// SubSettings changes what client apps and browsers see for a subscription.
type SubSettings struct {
	// Title is the profile name apps show. Empty uses the panel's subTitle.
	Title string `json:"title"`
	// UpdateHours is how often apps refresh the subscription.
	UpdateHours int `json:"updateHours"`
	// Announce is a message apps such as Happ show above the configs.
	Announce string `json:"announce"`
	// AnnounceAsConfig also puts the message as the first config's name, for
	// apps that do not show announcements.
	AnnounceAsConfig bool `json:"announceAsConfig"`
	// SupportURL is a link apps offer for support, such as a Telegram account.
	SupportURL string `json:"supportUrl"`
	// WebPageURL is a link apps offer to open, such as your website.
	WebPageURL string `json:"webPageUrl"`
	// Page turns on the page browsers see when they open the link.
	Page bool `json:"page"`
	// PageNote is shown on that page, for example how to connect.
	PageNote string `json:"pageNote"`
	// PageLang is "fa" or "en".
	PageLang string `json:"pageLang"`
	// RemarkPrefix is put before every config name, such as "🇩🇪 ".
	RemarkPrefix string `json:"remarkPrefix"`
	// RemarkTemplate names the configs of inbounds without hosts, with
	// placeholders such as {{FLAG}} {{NODE}} {{INBOUND}}.
	RemarkTemplate string `json:"remarkTemplate"`
	// RequireHWID refuses users with a device limit when their app sends no
	// device id (x-hwid). Off, such apps are let through uncounted.
	RequireHWID bool `json:"requireHwid"`
	// LinkPath is the path new subscription links use, such as "/sub" or
	// "/" (https://domain/TOKEN, like Remnawave). Empty uses the panel's
	// subPath from its config file.
	LinkPath string `json:"linkPath"`
	// ExtraPaths also serve subscriptions, so links of another panel (or an
	// older path) keep working, such as "/api/sub".
	ExtraPaths []string `json:"extraPaths"`
	// Messages are what users see instead of their configs when they cannot
	// connect (empty ones use the defaults). Placeholders such as
	// {{USERNAME}} and {{DAYS_LEFT}} work in them.
	Messages SubMessages `json:"messages"`
}

// SubMessages are the texts users see in their app (as the name of a config
// that does not connect) and on their subscription page.
type SubMessages struct {
	Disabled    string `json:"disabled"`
	Expired     string `json:"expired"`
	Limited     string `json:"limited"`
	Paused      string `json:"paused"`
	DeviceLimit string `json:"deviceLimit"`
	NoDeviceID  string `json:"noDeviceId"`
}

// DefaultSubMessages are used for messages left empty.
func DefaultSubMessages() SubMessages {
	return SubMessages{
		Disabled:    "⛔ اشتراک غیرفعال است — Subscription disabled",
		Expired:     "⛔ اشتراک تمام شده — Subscription expired",
		Limited:     "⛔ حجم تمام شده — Traffic used up",
		Paused:      "⛔ سرویس متوقف است — Service paused",
		DeviceLimit: "📵 سقف دستگاه پر است — Device limit reached",
		NoDeviceID:  "📵 این برنامه شناسه‌ی دستگاه نمی‌فرستد؛ از Happ یا v2RayTun استفاده کن — Use an app that sends a device id",
	}
}

// WithDefaults fills the empty messages with the default ones.
func (m SubMessages) WithDefaults() SubMessages {
	d := DefaultSubMessages()
	for _, p := range []struct{ v, def *string }{
		{&m.Disabled, &d.Disabled}, {&m.Expired, &d.Expired}, {&m.Limited, &d.Limited},
		{&m.Paused, &d.Paused}, {&m.DeviceLimit, &d.DeviceLimit}, {&m.NoDeviceID, &d.NoDeviceID},
	} {
		if strings.TrimSpace(*p.v) == "" {
			*p.v = *p.def
		}
	}
	return m
}

// CheckSubPath tells whether p can be a subscription path: "/" or a path
// that starts with "/" and does not end with it.
func CheckSubPath(p string) error {
	if p == "/" {
		return nil
	}
	if !strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") || strings.ContainsAny(p, "?#% \t") || strings.Contains(p, "//") || len(p) > 100 {
		return errInvalid("linkPath", "invalid", fmt.Sprintf("%q must be \"/\" or start with \"/\", not end with \"/\" and have no spaces, ? or #", p))
	}
	return nil
}

// DefaultRemarkTemplate names configs when no template is set.
const DefaultRemarkTemplate = "{{NODE}} {{INBOUND}}"

// DefaultSubSettings are used until the settings are saved.
func DefaultSubSettings() SubSettings {
	return SubSettings{UpdateHours: 12, Page: true, PageLang: "fa", RemarkTemplate: DefaultRemarkTemplate}
}

const subSettingsKey = "subscription"

type settingsCache struct {
	mu  sync.Mutex
	at  time.Time
	sub *SubSettings
}

// SubscriptionSettings returns the saved settings, read at most every few
// seconds because every subscription request needs them.
func (s *Service) SubscriptionSettings(ctx context.Context) (SubSettings, error) {
	s.settings.mu.Lock()
	defer s.settings.mu.Unlock()
	if s.settings.sub != nil && time.Since(s.settings.at) < 5*time.Second {
		return *s.settings.sub, nil
	}
	v := DefaultSubSettings()
	var raw []byte
	err := s.DB.QueryRow(ctx, "SELECT value FROM settings WHERE key = $1", subSettingsKey).Scan(&raw)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return v, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &v); err != nil {
			return DefaultSubSettings(), err
		}
	}
	s.settings.sub, s.settings.at = &v, time.Now()
	return v, nil
}

// GetSubscriptionSettings is SubscriptionSettings for the settings page.
func (s *Service) GetSubscriptionSettings(ctx context.Context, a *Actor) (SubSettings, error) {
	if err := s.canManageInbounds(a); err != nil {
		return SubSettings{}, err
	}
	return s.SubscriptionSettings(ctx)
}

// SaveSubscriptionSettings checks and stores the settings.
func (s *Service) SaveSubscriptionSettings(ctx context.Context, a *Actor, in SubSettings) (SubSettings, error) {
	if err := s.canManageInbounds(a); err != nil {
		return in, err
	}
	in.Title = strings.TrimSpace(in.Title)
	if len(in.Title) > 100 {
		return in, errInvalid("title", "too_long", "use at most 100 characters")
	}
	if in.UpdateHours < 1 || in.UpdateHours > 168 {
		return in, errInvalid("updateHours", "invalid", "use 1 to 168 hours")
	}
	if len(in.Announce) > 500 {
		return in, errInvalid("announce", "too_long", "use at most 500 characters")
	}
	if len(in.PageNote) > 4000 {
		return in, errInvalid("pageNote", "too_long", "use at most 4000 characters")
	}
	if len(in.RemarkTemplate) > 200 {
		return in, errInvalid("remarkTemplate", "too_long", "use at most 200 characters")
	}
	for field, v := range map[string]*string{"messages.disabled": &in.Messages.Disabled, "messages.expired": &in.Messages.Expired,
		"messages.limited": &in.Messages.Limited, "messages.paused": &in.Messages.Paused,
		"messages.deviceLimit": &in.Messages.DeviceLimit, "messages.noDeviceId": &in.Messages.NoDeviceID} {
		*v = strings.TrimSpace(strings.ReplaceAll(*v, "\n", " "))
		if len(*v) > 600 {
			return in, errInvalid(field, "too_long", "the message is too long")
		}
	}
	if len(in.RemarkPrefix) > 40 {
		return in, errInvalid("remarkPrefix", "too_long", "use at most 40 characters")
	}
	for field, u := range map[string]string{"supportUrl": in.SupportURL, "webPageUrl": in.WebPageURL} {
		if u != "" && !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "tg://") {
			return in, errInvalid(field, "invalid", "the link must start with https://, http:// or tg://")
		}
	}
	if in.PageLang != "en" {
		in.PageLang = "fa"
	}
	in.LinkPath = strings.TrimSpace(in.LinkPath)
	if in.LinkPath != "" {
		if err := CheckSubPath(in.LinkPath); err != nil {
			return in, err
		}
	}
	paths := in.ExtraPaths[:0:0]
	seen := map[string]bool{}
	for _, p := range in.ExtraPaths {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		if err := CheckSubPath(p); err != nil {
			return in, errInvalid("extraPaths", "invalid", err.Error())
		}
		seen[p] = true
		paths = append(paths, p)
	}
	if len(paths) > 10 {
		return in, errInvalid("extraPaths", "too_many", "use at most 10 paths")
	}
	in.ExtraPaths = paths
	b, _ := json.Marshal(in)
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, subSettingsKey, b); err != nil {
			return err
		}
		return audit(ctx, tx, a, "settings.subscription", "settings", subSettingsKey, "subscription", in)
	})
	if err != nil {
		return in, err
	}
	s.settings.mu.Lock()
	s.settings.sub = nil
	s.settings.mu.Unlock()
	return in, nil
}
