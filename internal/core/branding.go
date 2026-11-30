package core

import (
	"context"
	"encoding/base64"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Branding is the name and logo an account shows: its own, or the nearest
// one above it. Logo is a data: URL; empty fields mean the panel's default.
type Branding struct {
	Name string `json:"name,omitempty"`
	Logo string `json:"logo,omitempty"`
	// From is the account the branding comes from; 0 for the default.
	From int64 `json:"from,omitempty"`
	// Own is true when it is the account's own.
	Own bool `json:"own"`
	// Reseller is true when it comes from an account below the owner.
	Reseller bool `json:"reseller,omitempty"`
}

var logoRe = regexp.MustCompile(`^data:image/(png|jpeg|webp|gif|svg\+xml);base64,([A-Za-z0-9+/=]+)$`)

// maxLogo bounds a logo image.
const maxLogo = 300 << 10

// SetBranding sets the actor's own name and logo; empty values remove them.
func (s *Service) SetBranding(ctx context.Context, a *Actor, name, logo string) (Branding, error) {
	name = strings.TrimSpace(name)
	if len([]rune(name)) > 40 {
		return Branding{}, errInvalid("name", "too_long", "use at most 40 characters")
	}
	if logo != "" {
		m := logoRe.FindStringSubmatch(logo)
		if m == nil {
			return Branding{}, errInvalid("logo", "invalid", "the logo must be a PNG, JPEG, WebP, GIF or SVG image")
		}
		raw, err := base64.StdEncoding.DecodeString(m[2])
		if err != nil {
			return Branding{}, errInvalid("logo", "invalid", "the image is damaged")
		}
		if len(raw) > maxLogo {
			return Branding{}, errInvalid("logo", "too_big", "use an image of at most 300 KB")
		}
		if m[1] == "svg+xml" && strings.Contains(strings.ToLower(string(raw)), "<script") {
			return Branding{}, errInvalid("logo", "invalid", "SVG images with scripts are not allowed")
		}
	}
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE admins SET brand_name = $2, brand_logo = $3 WHERE id = $1", a.ID, name, logo); err != nil {
			return err
		}
		return audit(ctx, tx, a, "account.branding", "admin", a.ID, a.Username, map[string]any{"name": name, "logo": logo != ""})
	})
	if err != nil {
		return Branding{}, err
	}
	return s.BrandingOf(ctx, a.ID)
}

// BrandingOf returns the branding an account shows: its own name and logo,
// each falling back to the nearest account above that has one.
func (s *Service) BrandingOf(ctx context.Context, accountID int64) (Branding, error) {
	var path string
	if err := s.DB.QueryRow(ctx, "SELECT path FROM admins WHERE id = $1", accountID).Scan(&path); err != nil {
		return Branding{}, err
	}
	ids := pathIDs(path)
	rows, err := s.DB.Query(ctx, "SELECT id, brand_name, brand_logo FROM admins WHERE id = ANY($1)", ids)
	if err != nil {
		return Branding{}, err
	}
	defer rows.Close()
	type br struct{ name, logo string }
	by := map[int64]br{}
	for rows.Next() {
		var id int64
		var b br
		if err := rows.Scan(&id, &b.name, &b.logo); err != nil {
			return Branding{}, err
		}
		by[id] = b
	}
	var out Branding
	// From the account itself up to the owner.
	for i := len(ids) - 1; i >= 0; i-- {
		b := by[ids[i]]
		if out.Name == "" && b.name != "" {
			out.Name = b.name
		}
		if out.Logo == "" && b.logo != "" {
			out.Logo = b.logo
		}
		if (b.name != "" || b.logo != "") && out.From == 0 {
			out.From = ids[i]
		}
	}
	out.Own = out.From == accountID
	out.Reseller = out.From != 0 && len(ids) > 0 && out.From != ids[0]
	return out, rows.Err()
}
