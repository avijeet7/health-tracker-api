package main

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ---- account management (DB) ----

// UserWithHash returns a user and their password hash.
func (d *DB) UserWithHash(ctx context.Context, id int64) (User, string, error) {
	var u User
	var hash string
	err := d.db.QueryRowContext(ctx, `SELECT id, username, email, password_hash FROM users WHERE id = ?`, id).
		Scan(&u.ID, &u.Username, &u.Email, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, "", ErrNotFound
	}
	return u, hash, err
}

// ChangePassword sets a new hash and ends every session except keepToken (the caller's own).
func (d *DB) ChangePassword(ctx context.Context, userID int64, newHash, keepToken string) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, newHash, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?`,
		userID, hashToken(keepToken)); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteUser removes the account; sessions, devices, pairings, resets and samples cascade.
func (d *DB) DeleteUser(ctx context.Context, userID int64) error {
	res, err := d.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// PurgeExpired deletes expired sessions, reset links and stale pairings.
func (d *DB) PurgeExpired(ctx context.Context) {
	now := d.nowMs()
	_, _ = d.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_ms < ?`, now)
	_, _ = d.db.ExecContext(ctx, `DELETE FROM password_resets WHERE expires_ms < ?`, now-24*time.Hour.Milliseconds())
	_, _ = d.db.ExecContext(ctx, `DELETE FROM pairings WHERE expires_ms < ?`, now-24*time.Hour.Milliseconds())
}

// DailyValue is one local calendar day of a metric.
type DailyValue struct {
	Date  string  `json:"date"` // YYYY-MM-DD in the requested time zone
	Value float64 `json:"value"`
	Min   float64 `json:"min"`
	Max   float64 `json:"max"`
	Count int     `json:"count"`
}

// Daily aggregates a metric per local day. agg: "max" (cumulative daily totals such as STEPS_DAILY),
// "sum" (interval amounts such as STEPS) or "avg" (readings such as HEART_RATE).
func (d *DB) Daily(ctx context.Context, userID int64, typ, agg string, from, to time.Time, loc *time.Location) ([]DailyValue, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT value, end_ms FROM samples
		WHERE user_id = ? AND type = ? AND end_ms >= ? AND end_ms <= ? ORDER BY end_ms`,
		userID, typ, from.UnixMilli(), to.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]DailyValue, 0)
	var cur *DailyValue
	var sum float64
	flush := func() {
		if cur == nil {
			return
		}
		switch agg {
		case "sum":
			cur.Value = sum
		case "avg":
			cur.Value = sum / float64(cur.Count)
		default:
			cur.Value = cur.Max
		}
		out = append(out, *cur)
	}
	for rows.Next() {
		var v float64
		var ms int64
		if err := rows.Scan(&v, &ms); err != nil {
			return nil, err
		}
		day := time.UnixMilli(ms).In(loc).Format("2006-01-02")
		if cur == nil || cur.Date != day {
			flush()
			cur, sum = &DailyValue{Date: day, Min: v, Max: v}, 0
		}
		sum += v
		cur.Count++
		cur.Min, cur.Max = min(cur.Min, v), max(cur.Max, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	flush()
	return out, nil
}
