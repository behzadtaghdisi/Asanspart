// Package config loads and writes the panel's configuration file.
package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultPath is where the installer puts the panel configuration.
const DefaultPath = "/etc/asanspart/panel.json"

// Panel is the panel's configuration file. Settings that admins change in the
// panel live in the database; this file holds only what the panel needs before
// it can reach the database or serve a page.
type Panel struct {
	// Listen is the address the panel listens on, such as ":2053".
	Listen string `json:"listen"`
	// BasePath is the secret path the panel answers under, such as "/k3j9x".
	// Every other path answers 404.
	BasePath string `json:"basePath"`
	// DatabaseURL is a PostgreSQL connection string.
	DatabaseURL string `json:"databaseUrl"`
	// SecretKey is 32 random bytes in base64. It encrypts secrets stored in
	// the database, such as two-factor keys. Losing it disables 2FA logins.
	SecretKey string `json:"secretKey"`
	// TLSCert and TLSKey are paths to a certificate and key. Empty serves
	// plain HTTP, for use behind a reverse proxy.
	TLSCert string `json:"tlsCert,omitempty"`
	TLSKey  string `json:"tlsKey,omitempty"`
	// TrustProxy reads the client address from X-Forwarded-For. Turn it on
	// only behind a proxy you control.
	TrustProxy bool `json:"trustProxy,omitempty"`
	// SessionIdleHours signs a browser out after this long without activity.
	SessionIdleHours int `json:"sessionIdleHours,omitempty"`
	// TimeZone decides when daily and monthly resets happen, such as
	// "Asia/Tehran". Empty uses the server's zone.
	TimeZone string `json:"timeZone,omitempty"`
	// SubPath is where subscription links live, outside the secret path:
	// "/sub" (the default) gives /sub/TOKEN; "/" gives /TOKEN, like
	// Remnawave, so old links keep working after a migration.
	SubPath string `json:"subPath,omitempty"`
	// SubTitle is the profile name client apps show for subscriptions.
	SubTitle string `json:"subTitle,omitempty"`
	// WeekStart is the first day of a week for weekly resets: "saturday",
	// "sunday" or "monday". Empty means Saturday in Asia/Tehran, else Monday.
	WeekStart string `json:"weekStart,omitempty"`
}

// FirstWeekday returns the day weekly resets happen on.
func (c *Panel) FirstWeekday() time.Weekday {
	switch strings.ToLower(c.WeekStart) {
	case "saturday":
		return time.Saturday
	case "sunday":
		return time.Sunday
	case "monday":
		return time.Monday
	}
	if c.TimeZone == "Asia/Tehran" {
		return time.Saturday
	}
	return time.Monday
}

// Defaults returns a configuration with a random secret key and base path.
func Defaults() (*Panel, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	path, err := randomAlnum(12)
	if err != nil {
		return nil, err
	}
	return &Panel{
		Listen:           ":2053",
		BasePath:         "/" + path,
		DatabaseURL:      "postgres://asanspart:asanspart@127.0.0.1:5432/asanspart?sslmode=disable",
		SecretKey:        base64.StdEncoding.EncodeToString(key),
		SessionIdleHours: 12,
	}, nil
}

// randomAlnum returns n random lower-case letters and digits.
func randomAlnum(n int) (string, error) {
	const alphabet = "abcdefghijkmnpqrstuvwxyz23456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)] // 256 is a multiple of 32: uniform
	}
	return string(b), nil
}

// URL returns the panel's address for a host, such as "http://1.2.3.4:2053/abc/".
func (c *Panel) URL(host string) string {
	scheme := "http"
	if c.TLSCert != "" {
		scheme = "https"
	}
	addr := c.Listen
	if strings.HasPrefix(addr, ":") {
		addr = host + addr
	}
	return scheme + "://" + addr + c.BasePath + "/"
}

// Load reads a configuration file. ASANSPART_DATABASE_URL and
// ASANSPART_LISTEN override the file.
func Load(path string) (*Panel, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Panel
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if v := os.Getenv("ASANSPART_DATABASE_URL"); v != "" {
		c.DatabaseURL = v
	}
	if v := os.Getenv("ASANSPART_LISTEN"); v != "" {
		c.Listen = v
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Save writes the configuration with permissions 0600, creating the directory.
func (c *Panel) Save(path string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// Validate checks the fields the panel cannot start without.
func (c *Panel) Validate() error {
	if c.Listen == "" {
		return errors.New("listen is empty")
	}
	if c.DatabaseURL == "" {
		return errors.New("databaseUrl is empty")
	}
	if _, err := c.Key(); err != nil {
		return err
	}
	if c.BasePath != "" && (!strings.HasPrefix(c.BasePath, "/") || strings.HasSuffix(c.BasePath, "/") || strings.ContainsAny(c.BasePath, "?# ")) {
		return errors.New(`basePath must start with "/", not end with "/", and hold no spaces`)
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("tlsCert and tlsKey must be set together")
	}
	if c.TimeZone != "" {
		if _, err := time.LoadLocation(c.TimeZone); err != nil {
			return fmt.Errorf("timeZone: %w", err)
		}
	}
	if c.SubPath != "" && c.SubPath != "/" && (!strings.HasPrefix(c.SubPath, "/") || strings.HasSuffix(c.SubPath, "/") || strings.ContainsAny(c.SubPath, "?# ")) {
		return errors.New(`subPath must be "/" or start with "/" and not end with "/"`)
	}
	if c.SubPath != "" && c.BasePath != "" && strings.TrimSuffix(c.SubPath, "/") == c.BasePath {
		return errors.New("subPath and basePath must differ")
	}
	switch strings.ToLower(c.WeekStart) {
	case "", "saturday", "sunday", "monday":
	default:
		return errors.New("weekStart must be saturday, sunday or monday")
	}
	return nil
}

// Key returns the decoded secret key.
func (c *Panel) Key() ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(c.SecretKey)
	if err != nil || len(key) != 32 {
		return nil, errors.New("secretKey must be 32 bytes in base64")
	}
	return key, nil
}

// Location returns the configured time zone, or the server's.
func (c *Panel) Location() *time.Location {
	if c.TimeZone == "" {
		return time.Local
	}
	loc, err := time.LoadLocation(c.TimeZone)
	if err != nil {
		return time.Local
	}
	return loc
}

// SessionIdle returns the inactivity timeout for browser sessions.
func (c *Panel) SessionIdle() time.Duration {
	if c.SessionIdleHours <= 0 {
		return 12 * time.Hour
	}
	return time.Duration(c.SessionIdleHours) * time.Hour
}
