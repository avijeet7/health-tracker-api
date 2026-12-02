package main

import (
	"context"
	"time"
)

// Sample is a single health metric reading.
type Sample struct {
	DeviceID   string    `json:"device_id"`
	Type       string    `json:"type"`
	Value      float64   `json:"value"`
	Unit       string    `json:"unit"`
	Start      time.Time `json:"start"`
	End        time.Time `json:"end"`
	Source     string    `json:"source"`
	ReceivedAt time.Time `json:"received_at"`
}

// Filter narrows a Query. Zero values mean "no constraint".
type Filter struct {
	Type  string
	From  time.Time
	To    time.Time
	Limit int
}

// Point is one time bucket of a chart series.
type Point struct {
	T     time.Time `json:"t"`
	Avg   float64   `json:"avg"`
	Min   float64   `json:"min"`
	Max   float64   `json:"max"`
	Count int       `json:"count"`
}

// TypeSummary describes everything stored for one metric type.
type TypeSummary struct {
	Type        string    `json:"type"`
	Unit        string    `json:"unit"`
	Count       int       `json:"count"`
	First       time.Time `json:"first"`
	Last        time.Time `json:"last"`
	LatestValue float64   `json:"latest_value"`
}

// AddSamples stores samples for a user; exact duplicates are ignored. Returns how many were new.
func (d *DB) AddSamples(ctx context.Context, userID int64, samples []Sample) (int, error) {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO samples
		(user_id, device_id, type, value, unit, start_ms, end_ms, source, received_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()

	inserted := 0
	for _, x := range samples {
		res, err := stmt.ExecContext(ctx, userID, x.DeviceID, x.Type, x.Value, x.Unit,
			x.Start.UnixMilli(), x.End.UnixMilli(), x.Source, x.ReceivedAt.UnixMilli())
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		inserted += int(n)
	}
	return inserted, tx.Commit()
}

// QuerySamples returns a user's matching samples, newest (by end time) first.
func (d *DB) QuerySamples(ctx context.Context, userID int64, f Filter) ([]Sample, error) {
	q := `SELECT device_id, type, value, unit, start_ms, end_ms, source, received_ms
		FROM samples WHERE user_id = ?`
	args := []any{userID}
	if f.Type != "" {
		q += ` AND type = ?`
		args = append(args, f.Type)
	}
	if !f.From.IsZero() {
		q += ` AND end_ms >= ?`
		args = append(args, f.From.UnixMilli())
	}
	if !f.To.IsZero() {
		q += ` AND end_ms <= ?`
		args = append(args, f.To.UnixMilli())
	}
	q += ` ORDER BY end_ms DESC`
	if f.Limit > 0 {
		q += ` LIMIT ?`
		args = append(args, f.Limit)
	}

	rows, err := d.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Sample, 0)
	for rows.Next() {
		var x Sample
		var startMs, endMs, recvMs int64
		if err := rows.Scan(&x.DeviceID, &x.Type, &x.Value, &x.Unit, &startMs, &endMs, &x.Source, &recvMs); err != nil {
			return nil, err
		}
		x.Start, x.End, x.ReceivedAt = fromMs(startMs), fromMs(endMs), fromMs(recvMs)
		out = append(out, x)
	}
	return out, rows.Err()
}

// Series aggregates one of a user's metric types into fixed-size buckets (by sample end time).
func (d *DB) Series(ctx context.Context, userID int64, typ string, from, to time.Time, bucket time.Duration) ([]Point, error) {
	b := bucket.Milliseconds()
	if b <= 0 {
		b = 60_000
	}
	rows, err := d.db.QueryContext(ctx, `
		SELECT (end_ms / ?) * ? AS bucket, AVG(value), MIN(value), MAX(value), COUNT(*)
		FROM samples
		WHERE user_id = ? AND type = ? AND end_ms >= ? AND end_ms <= ?
		GROUP BY bucket ORDER BY bucket`,
		b, b, userID, typ, from.UnixMilli(), to.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Point, 0)
	for rows.Next() {
		var p Point
		var ms int64
		if err := rows.Scan(&ms, &p.Avg, &p.Min, &p.Max, &p.Count); err != nil {
			return nil, err
		}
		p.T = fromMs(ms)
		out = append(out, p)
	}
	return out, rows.Err()
}

// Summary returns per-type totals and the latest value for a user.
func (d *DB) Summary(ctx context.Context, userID int64) ([]TypeSummary, error) {
	rows, err := d.db.QueryContext(ctx, `
		SELECT t.type, COUNT(*), MIN(t.start_ms), MAX(t.end_ms),
		       (SELECT value FROM samples l WHERE l.user_id = t.user_id AND l.type = t.type ORDER BY end_ms DESC LIMIT 1),
		       (SELECT unit  FROM samples l WHERE l.user_id = t.user_id AND l.type = t.type ORDER BY end_ms DESC LIMIT 1)
		FROM samples t WHERE t.user_id = ?
		GROUP BY t.type ORDER BY t.type`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TypeSummary, 0)
	for rows.Next() {
		var ts TypeSummary
		var first, last int64
		if err := rows.Scan(&ts.Type, &ts.Count, &first, &last, &ts.LatestValue, &ts.Unit); err != nil {
			return nil, err
		}
		ts.First, ts.Last = fromMs(first), fromMs(last)
		out = append(out, ts)
	}
	return out, rows.Err()
}
