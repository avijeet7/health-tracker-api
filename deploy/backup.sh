#!/usr/bin/env bash
# Nightly SQLite backup (run by cron as root). Keeps 14 days.
set -euo pipefail
DB=/var/lib/healthtracker/health.db
DIR=/var/backups/healthtracker
mkdir -p "$DIR"
chmod 700 "$DIR"
OUT="$DIR/health-$(date -u +%Y%m%d-%H%M%S).db"
# .backup takes a consistent snapshot even while the server is writing.
sqlite3 "$DB" ".backup '$OUT'"
gzip -f "$OUT"
ln -sf "$OUT.gz" "$DIR/latest.db.gz"
find "$DIR" -name 'health-*.db.gz' -mtime +14 -delete
