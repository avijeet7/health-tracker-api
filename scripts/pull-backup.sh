#!/usr/bin/env bash
# Copies the newest nightly backup from the server to ~/HealthTrackerBackups on this Mac.
#   scripts/pull-backup.sh <server-ip>
set -euo pipefail
HOST="${1:?usage: scripts/pull-backup.sh <server-ip>}"
DEST="${BACKUP_DIR:-$HOME/HealthTrackerBackups}"
mkdir -p "$DEST"
NAME="health-$(date +%Y%m%d).db.gz"
scp "root@$HOST:/var/backups/healthtracker/latest.db.gz" "$DEST/$NAME"
echo "saved $DEST/$NAME"
