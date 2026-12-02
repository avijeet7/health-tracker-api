package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"time"
)

var (
	ErrUsernameTaken = errors.New("that username is already taken")
	ErrEmailTaken    = errors.New("an account with that email already exists")
	ErrNotFound      = errors.New("not found")
	ErrExpired       = errors.New("expired or already used")
)

const (
	sessionTTL = 30 * 24 * time.Hour
	resetTTL   = time.Hour
	pairingTTL = 10 * time.Minute
)

type User struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email"`
}

type Device struct {
	ID       int64      `json:"id"`
	UserID   int64      `json:"-"`
	DeviceID string     `json:"device_id"`
	Name     string     `json:"name"`
	Created  time.Time  `json:"created"`
	LastSeen *time.Time `json:"last_seen,omitempty"`
}

// ---- users ----

// CreateUser adds an account. The very first account also receives any pre-accounts (legacy) samples.
func (d *DB) CreateUser(ctx context.Context, username, email, passwordHash string) (User, error) {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()

	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE username = ?`, username).Scan(&n); err != nil {
		return User{}, err
	}
	if n > 0 {
		return User{}, ErrUsernameTaken
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE email = ?`, email).Scan(&n); err != nil {
		return User{}, err
	}
	if n > 0 {
		return User{}, ErrEmailTaken
	}
	var total int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&total); err != nil {
		return User{}, err
	}

	res, err := tx.ExecContext(ctx, `INSERT INTO users (username, email, password_hash, created_ms) VALUES (?, ?, ?, ?)`,
		username, email, passwordHash, d.nowMs())
	if err != nil {
		return User{}, err
	}
	id, _ := res.LastInsertId()

	if total == 0 {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO samples
			(user_id, device_id, type, value, unit, start_ms, end_ms, source, received_ms)
			SELECT ?, device_id, type, value, unit, start_ms, end_ms, source, received_ms FROM samples_legacy`, id); err != nil {
			return User{}, fmt.Errorf("claim legacy samples: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM samples_legacy`); err != nil {
			return User{}, err
		}
	}
	return User{ID: id, Username: username, Email: email}, tx.Commit()
}

// UserByLogin finds a user by username or email and returns the stored password hash.
func (d *DB) UserByLogin(ctx context.Context, login string) (User, string, error) {
	var u User
	var hash string
	err := d.db.QueryRowContext(ctx,
		`SELECT id, username, email, password_hash FROM users WHERE username = ? OR email = ? LIMIT 1`,
		login, login).Scan(&u.ID, &u.Username, &u.Email, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, "", ErrNotFound
	}
	return u, hash, err
}

func (d *DB) UserByEmail(ctx context.Context, email string) (User, error) {
	var u User
	err := d.db.QueryRowContext(ctx, `SELECT id, username, email FROM users WHERE email = ?`, email).
		Scan(&u.ID, &u.Username, &u.Email)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

// ---- sessions ----

func (d *DB) CreateSession(ctx context.Context, userID int64) (string, error) {
	token, hash := newToken()
	now := d.nowMs()
	_, err := d.db.ExecContext(ctx, `INSERT INTO sessions (token_hash, user_id, created_ms, expires_ms) VALUES (?, ?, ?, ?)`,
		hash, userID, now, now+sessionTTL.Milliseconds())
	return token, err
}

func (d *DB) UserBySession(ctx context.Context, token string) (User, error) {
	var u User
	err := d.db.QueryRowContext(ctx, `SELECT u.id, u.username, u.email FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = ? AND s.expires_ms > ?`, hashToken(token), d.nowMs()).Scan(&u.ID, &u.Username, &u.Email)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

func (d *DB) DeleteSession(ctx context.Context, token string) error {
	_, err := d.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, hashToken(token))
	return err
}

// ---- password resets ----

func (d *DB) CreatePasswordReset(ctx context.Context, userID int64) (string, error) {
	token, hash := newToken()
	now := d.nowMs()
	_, err := d.db.ExecContext(ctx, `INSERT INTO password_resets (token_hash, user_id, created_ms, expires_ms) VALUES (?, ?, ?, ?)`,
		hash, userID, now, now+resetTTL.Milliseconds())
	return token, err
}

// ResetPassword consumes a reset token, sets the new password and ends all of the user's sessions.
func (d *DB) ResetPassword(ctx context.Context, token, newHash string) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := d.nowMs()
	var userID int64
	err = tx.QueryRowContext(ctx, `UPDATE password_resets SET used_ms = ?
		WHERE token_hash = ? AND used_ms IS NULL AND expires_ms > ? RETURNING user_id`,
		now, hashToken(token), now).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrExpired
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, newHash, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

// ResetTokenValid reports whether a reset token can still be used (for showing the form).
func (d *DB) ResetTokenValid(ctx context.Context, token string) bool {
	var n int
	_ = d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM password_resets WHERE token_hash = ? AND used_ms IS NULL AND expires_ms > ?`,
		hashToken(token), d.nowMs()).Scan(&n)
	return n > 0
}

// ---- devices ----

func (d *DB) DeviceByToken(ctx context.Context, token string) (Device, error) {
	var dev Device
	var created int64
	err := d.db.QueryRowContext(ctx, `SELECT id, user_id, device_id, name, created_ms FROM devices
		WHERE token_hash = ? AND revoked_ms IS NULL`, hashToken(token)).Scan(&dev.ID, &dev.UserID, &dev.DeviceID, &dev.Name, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return Device{}, ErrNotFound
	}
	dev.Created = fromMs(created)
	return dev, err
}

func (d *DB) TouchDevice(ctx context.Context, id int64) {
	_, _ = d.db.ExecContext(ctx, `UPDATE devices SET last_seen_ms = ? WHERE id = ?`, d.nowMs(), id)
}

func (d *DB) ListDevices(ctx context.Context, userID int64) ([]Device, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT id, device_id, name, created_ms, last_seen_ms FROM devices
		WHERE user_id = ? AND revoked_ms IS NULL ORDER BY created_ms DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Device, 0)
	for rows.Next() {
		var dev Device
		var created int64
		var seen sql.NullInt64
		if err := rows.Scan(&dev.ID, &dev.DeviceID, &dev.Name, &created, &seen); err != nil {
			return nil, err
		}
		dev.UserID, dev.Created = userID, fromMs(created)
		if seen.Valid {
			t := fromMs(seen.Int64)
			dev.LastSeen = &t
		}
		out = append(out, dev)
	}
	return out, rows.Err()
}

func (d *DB) RevokeDevice(ctx context.Context, userID, id int64) error {
	res, err := d.db.ExecContext(ctx, `UPDATE devices SET revoked_ms = ? WHERE id = ? AND user_id = ? AND revoked_ms IS NULL`,
		d.nowMs(), id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- pairing (device-code flow) ----

// StartPairing creates a short code the user types on the web and a secret the watch polls with.
func (d *DB) StartPairing(ctx context.Context, deviceID, deviceName string) (secret, code string, err error) {
	now := d.nowMs()
	_, _ = d.db.ExecContext(ctx, `DELETE FROM pairings WHERE expires_ms < ?`, now-24*time.Hour.Milliseconds())
	for attempt := 0; attempt < 10; attempt++ {
		code = randomCode()
		var n int
		if err = d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pairings WHERE code = ? AND expires_ms > ? AND issued_ms IS NULL`,
			code, now).Scan(&n); err != nil {
			return "", "", err
		}
		if n == 0 {
			break
		}
	}
	secret, hash := newToken()
	_, err = d.db.ExecContext(ctx, `INSERT INTO pairings (secret_hash, code, device_id, device_name, created_ms, expires_ms)
		VALUES (?, ?, ?, ?, ?, ?)`, hash, code, deviceID, deviceName, now, now+pairingTTL.Milliseconds())
	return secret, code, err
}

// ClaimPairing links a pending code to the logged-in user. Returns the device name on success.
func (d *DB) ClaimPairing(ctx context.Context, userID int64, code string) (string, error) {
	now := d.nowMs()
	var name string
	err := d.db.QueryRowContext(ctx, `UPDATE pairings SET user_id = ?, claimed_ms = ?
		WHERE code = ? AND expires_ms > ? AND user_id IS NULL AND issued_ms IS NULL RETURNING device_name`,
		userID, now, code, now).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return name, err
}

// PollPairing returns ("", nil) while waiting, the device token once claimed (only once), or ErrExpired.
func (d *DB) PollPairing(ctx context.Context, secret string) (string, error) {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	now := d.nowMs()
	var deviceID, name string
	var expires int64
	var userID, issued sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT device_id, device_name, expires_ms, user_id, issued_ms FROM pairings WHERE secret_hash = ?`,
		hashToken(secret)).Scan(&deviceID, &name, &expires, &userID, &issued)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (issued.Valid || (!userID.Valid && expires <= now))) {
		return "", ErrExpired
	}
	if err != nil {
		return "", err
	}
	if !userID.Valid {
		return "", nil // not claimed yet
	}

	// Re-pairing the same watch replaces its previous token.
	if _, err := tx.ExecContext(ctx, `UPDATE devices SET revoked_ms = ? WHERE user_id = ? AND device_id = ? AND revoked_ms IS NULL`,
		now, userID.Int64, deviceID); err != nil {
		return "", err
	}
	token, hash := newToken()
	if _, err := tx.ExecContext(ctx, `INSERT INTO devices (user_id, device_id, name, token_hash, created_ms) VALUES (?, ?, ?, ?, ?)`,
		userID.Int64, deviceID, name, hash, now); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE pairings SET issued_ms = ? WHERE secret_hash = ?`, now, hashToken(secret)); err != nil {
		return "", err
	}
	return token, tx.Commit()
}

func randomCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}
