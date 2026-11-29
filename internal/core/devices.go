package core

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// Device is an app install that fetched a user's subscription.
type Device struct {
	ID        int64     `json:"id"`
	HWID      string    `json:"hwid"`
	Platform  string    `json:"platform"`
	OSVersion string    `json:"osVersion"`
	Model     string    `json:"model"`
	UserAgent string    `json:"userAgent"`
	IP        string    `json:"ip"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
}

// DeviceVerdict is what a subscription request may get.
type DeviceVerdict int

// Device verdicts.
const (
	DeviceAllowed DeviceVerdict = iota
	// DeviceOverLimit: a new device past the user's device limit.
	DeviceOverLimit
	// DeviceUnknown: the app sent no device id and the settings require one.
	DeviceUnknown
)

// CheckDevice records the device of a subscription request and decides
// whether it may get the configs. Users without a device limit always may;
// their devices are still recorded when the app names them.
func (s *Service) CheckDevice(ctx context.Context, u *User, d Device, requireID bool) (DeviceVerdict, error) {
	if d.HWID == "" {
		if u.DeviceLimit > 0 && requireID {
			return DeviceUnknown, nil
		}
		return DeviceAllowed, nil
	}
	if len(d.HWID) > 200 {
		d.HWID = d.HWID[:200]
	}
	verdict := DeviceAllowed
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		// One request at a time per user, so two new devices cannot both
		// take the last place.
		if _, err := tx.Exec(ctx, "SELECT 1 FROM users WHERE id = $1 FOR UPDATE", u.ID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE user_devices SET last_seen = $3, platform = $4, os_version = $5, model = $6,
			user_agent = $7, ip = $8 WHERE user_id = $1 AND hwid = $2`, u.ID, d.HWID, s.now(), truncate(d.Platform, 60),
			truncate(d.OSVersion, 60), truncate(d.Model, 100), truncate(d.UserAgent, 200), truncate(d.IP, 64))
		if err != nil || tag.RowsAffected() > 0 {
			return err
		}
		if u.DeviceLimit > 0 {
			var n int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM user_devices WHERE user_id = $1", u.ID).Scan(&n); err != nil {
				return err
			}
			if n >= u.DeviceLimit {
				verdict = DeviceOverLimit
				return nil
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO user_devices (user_id, hwid, platform, os_version, model, user_agent, ip, first_seen, last_seen)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)`, u.ID, d.HWID, truncate(d.Platform, 60), truncate(d.OSVersion, 60),
			truncate(d.Model, 100), truncate(d.UserAgent, 200), truncate(d.IP, 64), s.now())
		return err
	})
	return verdict, err
}

// UserDevices lists a user's devices, newest first.
func (s *Service) UserDevices(ctx context.Context, a *Actor, userID int64) ([]Device, error) {
	if _, err := s.GetUser(ctx, a, userID); err != nil {
		return nil, err
	}
	rows, err := s.DB.Query(ctx, `SELECT id, hwid, platform, os_version, model, user_agent, ip, first_seen, last_seen
		FROM user_devices WHERE user_id = $1 ORDER BY last_seen DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Device{}
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.ID, &d.HWID, &d.Platform, &d.OSVersion, &d.Model, &d.UserAgent, &d.IP, &d.FirstSeen, &d.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DeleteUserDevice frees a device's place; deviceID 0 removes them all.
func (s *Service) DeleteUserDevice(ctx context.Context, a *Actor, userID, deviceID int64) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		op, err := s.beginUserOp(ctx, tx, a, userID, policy.UsersEdit)
		if err != nil {
			return err
		}
		u := op.user
		tag, err := tx.Exec(ctx, "DELETE FROM user_devices WHERE user_id = $1 AND ($2 = 0 OR id = $2)", userID, deviceID)
		if err != nil {
			return err
		}
		if deviceID != 0 && tag.RowsAffected() == 0 {
			return errNotFound("device")
		}
		return audit(ctx, tx, a, "user.devices.delete", "user", userID, u.Username, map[string]any{"deviceId": deviceID})
	})
}
