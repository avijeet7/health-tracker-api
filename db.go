package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver, registers "sqlite"
)

// DB wraps the SQLite database. All times are stored as Unix milliseconds (UTC).
type DB struct {
	db  *sql.DB
	now func() time.Time
}

func OpenDB(path string) (*DB, error) {
	dsn := "file:" + path +
		"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
	sqldb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection: SQLite has a single writer, and this keeps transactions simple.
	sqldb.SetMaxOpenConns(1)
	d := &DB{db: sqldb, now: time.Now}
	if err := d.migrate(context.Background()); err != nil {
		sqldb.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return d, nil
}

func (d *DB) Close() error { return d.db.Close() }

// Migrations are applied in order; PRAGMA user_version records how many have run.
var migrations = []string{
	// 1: original single-user samples table (kept so older databases upgrade cleanly).
	`CREATE TABLE IF NOT EXISTS samples (
		id          INTEGER PRIMARY KEY,
		device_id   TEXT    NOT NULL,
		type        TEXT    NOT NULL,
		value       REAL    NOT NULL,
		unit        TEXT    NOT NULL DEFAULT '',
		start_ms    INTEGER NOT NULL,
		end_ms      INTEGER NOT NULL,
		source      TEXT    NOT NULL DEFAULT '',
		received_ms INTEGER NOT NULL,
		UNIQUE (device_id, type, start_ms, end_ms, source)
	);`,

	// 2: user accounts. Existing samples move to samples_legacy and are given to the first user.
	`DROP INDEX IF EXISTS idx_samples_type_end;
	ALTER TABLE samples RENAME TO samples_legacy;

	CREATE TABLE users (
		id            INTEGER PRIMARY KEY,
		username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
		email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
		password_hash TEXT NOT NULL,
		created_ms    INTEGER NOT NULL
	);

	CREATE TABLE sessions (
		token_hash TEXT PRIMARY KEY,
		user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		created_ms INTEGER NOT NULL,
		expires_ms INTEGER NOT NULL
	);
	CREATE INDEX idx_sessions_user ON sessions (user_id);

	CREATE TABLE devices (
		id           INTEGER PRIMARY KEY,
		user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		device_id    TEXT    NOT NULL,
		name         TEXT    NOT NULL DEFAULT '',
		token_hash   TEXT    NOT NULL UNIQUE,
		created_ms   INTEGER NOT NULL,
		last_seen_ms INTEGER,
		revoked_ms   INTEGER
	);
	CREATE INDEX idx_devices_user ON devices (user_id);

	CREATE TABLE pairings (
		secret_hash TEXT PRIMARY KEY,
		code        TEXT    NOT NULL,
		device_id   TEXT    NOT NULL,
		device_name TEXT    NOT NULL DEFAULT '',
		created_ms  INTEGER NOT NULL,
		expires_ms  INTEGER NOT NULL,
		user_id     INTEGER REFERENCES users(id) ON DELETE CASCADE,
		claimed_ms  INTEGER,
		issued_ms   INTEGER
	);
	CREATE INDEX idx_pairings_code ON pairings (code);

	CREATE TABLE password_resets (
		token_hash TEXT PRIMARY KEY,
		user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		created_ms INTEGER NOT NULL,
		expires_ms INTEGER NOT NULL,
		used_ms    INTEGER
	);

	CREATE TABLE samples (
		id          INTEGER PRIMARY KEY,
		user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		device_id   TEXT    NOT NULL,
		type        TEXT    NOT NULL,
		value       REAL    NOT NULL,
		unit        TEXT    NOT NULL DEFAULT '',
		start_ms    INTEGER NOT NULL,
		end_ms      INTEGER NOT NULL,
		source      TEXT    NOT NULL DEFAULT '',
		received_ms INTEGER NOT NULL,
		UNIQUE (user_id, device_id, type, start_ms, end_ms, source)
	);
	CREATE INDEX idx_samples_user_type_end ON samples (user_id, type, end_ms);`,
}

func (d *DB) migrate(ctx context.Context) error {
	var version int
	if err := d.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	for i := version; i < len(migrations); i++ {
		tx, err := d.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, i+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func (d *DB) nowMs() int64 { return d.now().UnixMilli() }

// newToken returns a random URL-safe secret and its SHA-256 hash (only the hash is stored).
func newToken() (token, hash string) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, hashToken(token)
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func fromMs(ms int64) time.Time { return time.UnixMilli(ms).UTC() }
