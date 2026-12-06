package core

import (
	"context"
	_ "embed"
)

//go:embed remnawave_out.sql
var remnawaveOutSQL string

// RemnawaveScript returns a SQL script that puts every user of this panel
// into a Remnawave database (see remnawave_out.sql), the way back to
// Remnawave. Only the owner may make it: it holds every user's secrets.
func (s *Service) RemnawaveScript(ctx context.Context, a *Actor) (string, error) {
	if !a.Owner {
		return "", errForbidden("only the owner may export users")
	}
	var script string
	if err := s.DB.QueryRow(ctx, remnawaveOutSQL).Scan(&script); err != nil {
		return "", err
	}
	if err := audit(ctx, s.DB, a, "migrate.to-remnawave", "users", nil, "", nil); err != nil {
		return "", err
	}
	return script + "\n", nil
}
