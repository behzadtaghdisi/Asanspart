package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/behzadtaghdisi/asanspart/internal/auth"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// Lockout rules for failed sign-ins.
const (
	failureWindow   = 15 * time.Minute
	maxUserFailures = 5
	maxIPFailures   = 20
	maxMFAFailures  = 5
	maxAPITokens    = 25
)

// dummyHash is verified when the account does not exist, so a failed sign-in
// takes as long either way and does not reveal which names exist.
var dummyHash, _ = auth.HashPassword("asanspart-dummy-password")

// LoginResult is the outcome of a correct password.
type LoginResult struct {
	Token       string `json:"-"`
	MFARequired bool   `json:"mfaRequired"`
	AdminID     int64  `json:"adminId"`
}

func (s *Service) recentFailures(ctx context.Context, keys ...string) (map[string]int, error) {
	rows, err := s.DB.Query(ctx, `SELECT key, count(*) FROM login_failures WHERE key = ANY($1) AND at > $2 GROUP BY key`,
		keys, s.now().Add(-failureWindow))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

func (s *Service) addFailure(ctx context.Context, keys ...string) {
	for _, k := range keys {
		s.DB.Exec(ctx, "INSERT INTO login_failures (key, at) VALUES ($1, $2)", k, s.now()) //nolint:errcheck
	}
	// Old rows are useless; keep the table small.
	s.DB.Exec(ctx, "DELETE FROM login_failures WHERE at < $1", s.now().Add(-24*time.Hour)) //nolint:errcheck
}

var errLocked = errLimit("locked", "too many failed sign-ins; try again in 15 minutes")

// Login checks a username and password and opens a session. When the account
// has two-factor sign-in, the session waits for VerifyMFA.
func (s *Service) Login(ctx context.Context, username, password, ip, userAgent string) (*LoginResult, error) {
	userKey, ipKey := "user:"+strings.ToLower(strings.TrimSpace(username)), "ip:"+ip
	fails, err := s.recentFailures(ctx, userKey, ipKey)
	if err != nil {
		return nil, err
	}
	if fails[userKey] >= maxUserFailures || fails[ipKey] >= maxIPFailures {
		return nil, errLocked
	}

	var (
		id                   int64
		hash                 string
		enabled, totpEnabled bool
	)
	err = s.DB.QueryRow(ctx, `SELECT id, password_hash, enabled, totp_enabled FROM admins WHERE lower(username) = lower($1)`,
		strings.TrimSpace(username)).Scan(&id, &hash, &enabled, &totpEnabled)
	found := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if !found {
		hash = dummyHash
	}
	ok, _ := auth.VerifyPassword(hash, password)
	if !found || !ok {
		s.addFailure(ctx, userKey, ipKey)
		a := &Actor{Username: username, IP: ip, Via: "session"}
		if found {
			a.ID = id
		}
		audit(ctx, s.DB, a, "login.failed", "admin", nil, username, nil) //nolint:errcheck
		return nil, errUnauthorized("bad_credentials", "wrong username or password")
	}
	if !enabled {
		audit(ctx, s.DB, &Actor{ID: id, Username: username, IP: ip, Via: "session"}, "login.refused", "admin", id, username, nil) //nolint:errcheck
		return nil, errUnauthorized("account_disabled", "this account is switched off")
	}
	s.DB.Exec(ctx, "DELETE FROM login_failures WHERE key = $1", userKey) //nolint:errcheck

	token, tokenHash := auth.NewToken(auth.SessionPrefix)
	now := s.now()
	if _, err := s.DB.Exec(ctx, `INSERT INTO sessions (admin_id, token_hash, mfa_pending, ip, user_agent, created_at, last_seen_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $6, $7)`, id, tokenHash, totpEnabled, ip, truncate(userAgent, 300), now, now.Add(s.SessionMax)); err != nil {
		return nil, err
	}
	if !totpEnabled {
		s.finishLogin(ctx, id, username, ip, "login")
	}
	return &LoginResult{Token: token, MFARequired: totpEnabled, AdminID: id}, nil
}

func (s *Service) finishLogin(ctx context.Context, id int64, username, ip, action string) {
	s.DB.Exec(ctx, "UPDATE admins SET last_login_at = $2 WHERE id = $1", id, s.now())                                //nolint:errcheck
	audit(ctx, s.DB, &Actor{ID: id, Username: username, IP: ip, Via: "session"}, action, "admin", id, username, nil) //nolint:errcheck
}

// VerifyMFA completes a sign-in with a TOTP code or a recovery code.
func (s *Service) VerifyMFA(ctx context.Context, token, code, ip string) error {
	var (
		sessionID, adminID int64
		username, sealed   string
		lastStep           int64
	)
	err := s.DB.QueryRow(ctx, `SELECT s.id, a.id, a.username, a.totp_secret, a.totp_last_step FROM sessions s
		JOIN admins a ON a.id = s.admin_id WHERE s.token_hash = $1 AND s.mfa_pending AND s.expires_at > $2`,
		auth.HashToken(token), s.now()).Scan(&sessionID, &adminID, &username, &sealed, &lastStep)
	if errors.Is(err, pgx.ErrNoRows) {
		return errUnauthorized("no_pending_login", "sign in with your password first")
	}
	if err != nil {
		return err
	}
	key := "mfa:" + username
	fails, err := s.recentFailures(ctx, key)
	if err != nil {
		return err
	}
	if fails[key] >= maxMFAFailures {
		return errLocked
	}

	action := "login"
	accepted := false
	if secret, err := s.Box.Open(sealed); err == nil {
		if step, ok := auth.VerifyTOTP(secret, code, s.now(), lastStep); ok {
			tag, err := s.DB.Exec(ctx, "UPDATE admins SET totp_last_step = $2 WHERE id = $1 AND totp_last_step < $2", adminID, step)
			if err != nil {
				return err
			}
			accepted = tag.RowsAffected() == 1
		}
	}
	if !accepted {
		tag, err := s.DB.Exec(ctx, `UPDATE admin_recovery_codes SET used_at = $3 WHERE admin_id = $1 AND code_hash = $2 AND used_at IS NULL`,
			adminID, auth.HashRecoveryCode(code), s.now())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 1 {
			accepted, action = true, "login.recovery-code"
		}
	}
	if !accepted {
		s.addFailure(ctx, key)
		audit(ctx, s.DB, &Actor{ID: adminID, Username: username, IP: ip, Via: "session"}, "login.failed", "admin", adminID, username, map[string]any{"step": "2fa"}) //nolint:errcheck
		return errUnauthorized("bad_code", "wrong code")
	}
	if _, err := s.DB.Exec(ctx, "UPDATE sessions SET mfa_pending = false, last_seen_at = $2 WHERE id = $1", sessionID, s.now()); err != nil {
		return err
	}
	s.finishLogin(ctx, adminID, username, ip, action)
	return nil
}

// Authenticate returns the actor behind a session token.
func (s *Service) Authenticate(ctx context.Context, token, ip string) (*Actor, error) {
	var (
		sessionID, adminID int64
		pending            bool
		lastSeen, expires  time.Time
	)
	err := s.DB.QueryRow(ctx, `SELECT id, admin_id, mfa_pending, last_seen_at, expires_at FROM sessions WHERE token_hash = $1`,
		auth.HashToken(token)).Scan(&sessionID, &adminID, &pending, &lastSeen, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errUnauthorized("signed_out", "please sign in")
	}
	if err != nil {
		return nil, err
	}
	now := s.now()
	if now.After(expires) || now.Sub(lastSeen) > s.SessionIdle {
		s.DB.Exec(ctx, "DELETE FROM sessions WHERE id = $1", sessionID) //nolint:errcheck
		return nil, errUnauthorized("session_expired", "your session ended; please sign in again")
	}
	if pending {
		return nil, errUnauthorized("mfa_required", "enter your two-factor code")
	}
	if now.Sub(lastSeen) > time.Minute {
		s.DB.Exec(ctx, "UPDATE sessions SET last_seen_at = $2, ip = $3 WHERE id = $1", sessionID, now, ip) //nolint:errcheck
	}
	a, err := s.loadActor(ctx, adminID)
	if err != nil {
		return nil, err
	}
	a.Via, a.IP, a.SessionID = "session", ip, sessionID
	return a, nil
}

func (s *Service) loadActor(ctx context.Context, adminID int64) (*Actor, error) {
	acct, err := s.getAdmin(ctx, s.DB, adminID, false)
	if err != nil {
		return nil, errUnauthorized("signed_out", "please sign in")
	}
	if !acct.Enabled {
		s.DB.Exec(ctx, "DELETE FROM sessions WHERE admin_id = $1", adminID) //nolint:errcheck
		return nil, errUnauthorized("account_disabled", "this account is switched off")
	}
	return &Actor{ID: acct.ID, Username: acct.Username, Owner: acct.IsOwner, Perms: acct.permissions(), Path: acct.path}, nil
}

// ActorFor returns an actor for an account, for command-line tools.
func (s *Service) ActorFor(ctx context.Context, adminID int64) (*Actor, error) {
	a, err := s.loadActor(ctx, adminID)
	if err != nil {
		return nil, err
	}
	a.Via = "cli"
	return a, nil
}

// Logout ends the session of the token.
func (s *Service) Logout(ctx context.Context, token string) error {
	_, err := s.DB.Exec(ctx, "DELETE FROM sessions WHERE token_hash = $1", auth.HashToken(token))
	return err
}

// Session is a signed-in browser.
type Session struct {
	ID         int64     `json:"id"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"userAgent"`
	CreatedAt  time.Time `json:"createdAt"`
	LastSeenAt time.Time `json:"lastSeenAt"`
	Current    bool      `json:"current"`
}

// Sessions lists the actor's signed-in browsers.
func (s *Service) Sessions(ctx context.Context, a *Actor) ([]Session, error) {
	rows, err := s.DB.Query(ctx, `SELECT id, ip, user_agent, created_at, last_seen_at FROM sessions
		WHERE admin_id = $1 AND NOT mfa_pending AND expires_at > $2 ORDER BY last_seen_at DESC`, a.ID, s.now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		var x Session
		if err := rows.Scan(&x.ID, &x.IP, &x.UserAgent, &x.CreatedAt, &x.LastSeenAt); err != nil {
			return nil, err
		}
		x.Current = x.ID == a.SessionID
		out = append(out, x)
	}
	return out, rows.Err()
}

// RevokeSession signs out one of the actor's browsers.
func (s *Service) RevokeSession(ctx context.Context, a *Actor, id int64) error {
	if a.Via == "token" {
		return errForbidden("API tokens cannot manage sessions or tokens; sign in to the panel")
	}
	tag, err := s.DB.Exec(ctx, "DELETE FROM sessions WHERE id = $1 AND admin_id = $2", id, a.ID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errNotFound("session")
	}
	return audit(ctx, s.DB, a, "account.sessions.revoke", "session", id, "", nil)
}

// RevokeOtherSessions signs out every browser of the actor but this one.
func (s *Service) RevokeOtherSessions(ctx context.Context, a *Actor) error {
	if a.Via == "token" {
		return errForbidden("API tokens cannot manage sessions or tokens; sign in to the panel")
	}
	if _, err := s.DB.Exec(ctx, "DELETE FROM sessions WHERE admin_id = $1 AND id <> $2", a.ID, a.SessionID); err != nil {
		return err
	}
	return audit(ctx, s.DB, a, "account.sessions.revoke", "session", nil, "all others", nil)
}

// checkOwnPassword asks for the actor's password again. Wrong ones are
// counted like failed sign-ins, so a stolen session cannot be used to guess
// the password.
func (s *Service) checkOwnPassword(ctx context.Context, a *Actor, password string) error {
	key := fmt.Sprintf("own-password:%d", a.ID)
	fails, err := s.recentFailures(ctx, key)
	if err != nil {
		return err
	}
	if fails[key] >= maxUserFailures {
		return errLocked
	}
	var hash string
	if err := s.DB.QueryRow(ctx, "SELECT password_hash FROM admins WHERE id = $1", a.ID).Scan(&hash); err != nil {
		return err
	}
	if ok, _ := auth.VerifyPassword(hash, password); !ok {
		s.addFailure(ctx, key)
		return errInvalid("password", "wrong_password", "your password is not correct")
	}
	s.DB.Exec(ctx, "DELETE FROM login_failures WHERE key = $1", key) //nolint:errcheck
	return nil
}

// ChangePassword changes the actor's own password and signs out its other
// browsers.
func (s *Service) ChangePassword(ctx context.Context, a *Actor, current, next string) error {
	if a.Via == "token" {
		return errForbidden("API tokens cannot change the password")
	}
	if err := s.checkOwnPassword(ctx, a, current); err != nil {
		return err
	}
	if err := auth.CheckPasswordStrength(next); err != nil {
		return errInvalid("newPassword", "weak", err.Error())
	}
	hash, err := auth.HashPassword(next)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE admins SET password_hash = $2, updated_at = now() WHERE id = $1", a.ID, hash); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE admin_id = $1 AND id <> $2", a.ID, a.SessionID); err != nil {
			return err
		}
		return audit(ctx, tx, a, "account.password", "admin", a.ID, a.Username, nil)
	})
}

// TOTPSetup is the secret an authenticator app needs.
type TOTPSetup struct {
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

// BeginTOTP makes a new two-factor secret for the actor. It becomes active
// once EnableTOTP gets a valid code.
func (s *Service) BeginTOTP(ctx context.Context, a *Actor) (*TOTPSetup, error) {
	if a.Via == "token" {
		return nil, errForbidden("API tokens cannot change two-factor sign-in")
	}
	var enabled bool
	if err := s.DB.QueryRow(ctx, "SELECT totp_enabled FROM admins WHERE id = $1", a.ID).Scan(&enabled); err != nil {
		return nil, err
	}
	if enabled {
		return nil, errConflict("", "already_enabled", "two-factor sign-in is already on")
	}
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		return nil, err
	}
	if _, err := s.DB.Exec(ctx, "UPDATE admins SET totp_secret = $2 WHERE id = $1", a.ID, s.Box.Seal(secret)); err != nil {
		return nil, err
	}
	return &TOTPSetup{Secret: secret, URI: auth.TOTPURI(s.Issuer, a.Username, secret)}, nil
}

// EnableTOTP turns on two-factor sign-in after checking a code from the app,
// and returns ten recovery codes that are shown only once.
func (s *Service) EnableTOTP(ctx context.Context, a *Actor, code string) ([]string, error) {
	if a.Via == "token" {
		return nil, errForbidden("API tokens cannot change two-factor sign-in")
	}
	var sealed string
	var enabled bool
	if err := s.DB.QueryRow(ctx, "SELECT totp_secret, totp_enabled FROM admins WHERE id = $1", a.ID).Scan(&sealed, &enabled); err != nil {
		return nil, err
	}
	if enabled {
		return nil, errConflict("", "already_enabled", "two-factor sign-in is already on")
	}
	if sealed == "" {
		return nil, errConflict("", "no_setup", "start the setup first")
	}
	secret, err := s.Box.Open(sealed)
	if err != nil {
		return nil, err
	}
	step, ok := auth.VerifyTOTP(secret, code, s.now(), 0)
	if !ok {
		return nil, errInvalid("code", "bad_code", "wrong code; check the time on your phone")
	}
	codes, hashes := auth.NewRecoveryCodes(10)
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE admins SET totp_enabled = true, totp_last_step = $2 WHERE id = $1", a.ID, step); err != nil {
			return err
		}
		if err := replaceRecoveryCodes(ctx, tx, a.ID, hashes); err != nil {
			return err
		}
		return audit(ctx, tx, a, "account.2fa.enable", "admin", a.ID, a.Username, nil)
	})
	return codes, err
}

// DisableTOTP turns off the actor's two-factor sign-in.
func (s *Service) DisableTOTP(ctx context.Context, a *Actor, password string) error {
	if a.Via == "token" {
		return errForbidden("API tokens cannot change two-factor sign-in")
	}
	if err := s.checkOwnPassword(ctx, a, password); err != nil {
		return err
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		if err := clearTOTP(ctx, tx, a.ID); err != nil {
			return err
		}
		return audit(ctx, tx, a, "account.2fa.disable", "admin", a.ID, a.Username, nil)
	})
}

// NewRecoveryCodes replaces the actor's recovery codes.
func (s *Service) NewRecoveryCodes(ctx context.Context, a *Actor, password string) ([]string, error) {
	if a.Via == "token" {
		return nil, errForbidden("API tokens cannot change two-factor sign-in")
	}
	if err := s.checkOwnPassword(ctx, a, password); err != nil {
		return nil, err
	}
	codes, hashes := auth.NewRecoveryCodes(10)
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		var enabled bool
		if err := tx.QueryRow(ctx, "SELECT totp_enabled FROM admins WHERE id = $1", a.ID).Scan(&enabled); err != nil {
			return err
		}
		if !enabled {
			return errConflict("", "not_enabled", "two-factor sign-in is off")
		}
		if err := replaceRecoveryCodes(ctx, tx, a.ID, hashes); err != nil {
			return err
		}
		return audit(ctx, tx, a, "account.2fa.recovery-codes", "admin", a.ID, a.Username, nil)
	})
	return codes, err
}

func replaceRecoveryCodes(ctx context.Context, tx pgx.Tx, adminID int64, hashes [][]byte) error {
	if _, err := tx.Exec(ctx, "DELETE FROM admin_recovery_codes WHERE admin_id = $1", adminID); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.Exec(ctx, "INSERT INTO admin_recovery_codes (admin_id, code_hash) VALUES ($1, $2)", adminID, h); err != nil {
			return err
		}
	}
	return nil
}

func clearTOTP(ctx context.Context, q querier, adminID int64) error {
	if _, err := q.Exec(ctx, "UPDATE admins SET totp_secret = '', totp_enabled = false, totp_last_step = 0 WHERE id = $1", adminID); err != nil {
		return err
	}
	_, err := q.Exec(ctx, "DELETE FROM admin_recovery_codes WHERE admin_id = $1", adminID)
	return err
}

// APIToken is a token for scripts and bots. Its secret is shown only once.
type APIToken struct {
	ID         int64              `json:"id"`
	Name       string             `json:"name"`
	Prefix     string             `json:"prefix"`
	Scopes     policy.Permissions `json:"scopes,omitempty"`
	AllowedIPs []string           `json:"allowedIps"`
	ExpiresAt  *time.Time         `json:"expiresAt,omitempty"`
	LastUsedAt *time.Time         `json:"lastUsedAt,omitempty"`
	CreatedAt  time.Time          `json:"createdAt"`
}

// APITokenInput creates a token. Nil scopes give the token the account's
// full permissions; otherwise only the chosen ones, never more than the
// account has.
type APITokenInput struct {
	Name       string             `json:"name"`
	Scopes     policy.Permissions `json:"scopes"`
	AllowedIPs []string           `json:"allowedIps"`
	ExpiresAt  *time.Time         `json:"expiresAt"`
}

// CreateAPIToken creates a token and returns its secret.
func (s *Service) CreateAPIToken(ctx context.Context, a *Actor, in APITokenInput) (string, *APIToken, error) {
	if a.Via == "token" {
		return "", nil, errForbidden("API tokens cannot create tokens")
	}
	if a.Scope(policy.APITokens) == policy.ScopeNone && !a.Owner {
		return "", nil, errForbidden("you may not create API tokens")
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 64 {
		return "", nil, errInvalid("name", "invalid", "the name must have 1 to 64 characters")
	}
	if in.Scopes != nil {
		if err := in.Scopes.Validate(); err != nil {
			return "", nil, errInvalid("scopes", "invalid", err.Error())
		}
		if err := in.Scopes.WithinOf(a.Perms); err != nil {
			return "", nil, errInvalid("scopes", "above_yours", err.Error())
		}
	}
	for _, ip := range in.AllowedIPs {
		if _, err := netip.ParsePrefix(ip); err != nil {
			if _, err := netip.ParseAddr(ip); err != nil {
				return "", nil, errInvalid("allowedIps", "invalid", ip+" is not an IP address or range")
			}
		}
	}
	if in.AllowedIPs == nil {
		in.AllowedIPs = []string{}
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(s.now()) {
		return "", nil, errInvalid("expiresAt", "past", "the expiry must be in the future")
	}
	token, hash := auth.NewToken(auth.APITokenPrefix)
	var id int64
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM api_tokens WHERE admin_id = $1", a.ID).Scan(&n); err != nil {
			return err
		}
		if n >= maxAPITokens {
			return errLimit("token_limit", "an account can hold at most 25 API tokens")
		}
		var scopes any
		if in.Scopes != nil {
			scopes = in.Scopes
		}
		if err := tx.QueryRow(ctx, `INSERT INTO api_tokens (admin_id, name, token_hash, prefix, scopes, allowed_ips, expires_at)
			VALUES ($1, $2, $3, $4, coalesce($5::jsonb, 'null'::jsonb), $6, $7) RETURNING id`,
			a.ID, in.Name, hash, token[:12], scopes, in.AllowedIPs, in.ExpiresAt).Scan(&id); err != nil {
			return err
		}
		return audit(ctx, tx, a, "token.create", "token", id, in.Name, nil)
	})
	if err != nil {
		return "", nil, err
	}
	return token, &APIToken{ID: id, Name: in.Name, Prefix: token[:12], Scopes: in.Scopes, AllowedIPs: in.AllowedIPs,
		ExpiresAt: in.ExpiresAt, CreatedAt: s.now()}, nil
}

// APITokens lists the actor's tokens.
func (s *Service) APITokens(ctx context.Context, a *Actor) ([]APIToken, error) {
	rows, err := s.DB.Query(ctx, `SELECT id, name, prefix, scopes, allowed_ips, expires_at, last_used_at, created_at
		FROM api_tokens WHERE admin_id = $1 ORDER BY id`, a.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		var t APIToken
		if err := rows.Scan(&t.ID, &t.Name, &t.Prefix, &t.Scopes, &t.AllowedIPs, &t.ExpiresAt, &t.LastUsedAt, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteAPIToken revokes one of the actor's tokens.
func (s *Service) DeleteAPIToken(ctx context.Context, a *Actor, id int64) error {
	if a.Via == "token" {
		return errForbidden("API tokens cannot manage sessions or tokens; sign in to the panel")
	}
	tag, err := s.DB.Exec(ctx, "DELETE FROM api_tokens WHERE id = $1 AND admin_id = $2", id, a.ID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errNotFound("token")
	}
	return audit(ctx, s.DB, a, "token.delete", "token", id, "", nil)
}

// AuthenticateToken returns the actor behind an API token.
func (s *Service) AuthenticateToken(ctx context.Context, token, ip string) (*Actor, error) {
	if !strings.HasPrefix(token, auth.APITokenPrefix) {
		return nil, errUnauthorized("token_invalid", "invalid API token")
	}
	var (
		id, adminID int64
		scopes      policy.Permissions
		allowed     []string
		expires     *time.Time
		lastUsed    *time.Time
	)
	err := s.DB.QueryRow(ctx, `SELECT id, admin_id, scopes, allowed_ips, expires_at, last_used_at FROM api_tokens WHERE token_hash = $1`,
		auth.HashToken(token)).Scan(&id, &adminID, &scopes, &allowed, &expires, &lastUsed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errUnauthorized("token_invalid", "invalid API token")
	}
	if err != nil {
		return nil, err
	}
	now := s.now()
	if expires != nil && now.After(*expires) {
		return nil, errUnauthorized("token_expired", "this API token has expired")
	}
	if len(allowed) > 0 && !ipAllowed(ip, allowed) {
		e := errUnauthorized("token_ip", "this API token is not allowed from your address ("+ip+")")
		e.Kind = KindForbidden
		e.Params = map[string]any{"ip": ip}
		return nil, e
	}
	a, err := s.loadActor(ctx, adminID)
	if err != nil {
		return nil, err
	}
	if scopes != nil {
		a.Perms = a.Perms.Intersect(scopes)
		a.Owner = false
	}
	a.Via, a.IP, a.TokenID = "token", ip, id
	if lastUsed == nil || now.Sub(*lastUsed) > time.Minute {
		s.DB.Exec(ctx, "UPDATE api_tokens SET last_used_at = $2 WHERE id = $1", id, now) //nolint:errcheck
	}
	return a, nil
}

func ipAllowed(ip string, allowed []string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, a := range allowed {
		if p, err := netip.ParsePrefix(a); err == nil && p.Contains(addr) {
			return true
		}
		if x, err := netip.ParseAddr(a); err == nil && x.Unmap() == addr {
			return true
		}
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
