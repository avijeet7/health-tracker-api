#!/usr/bin/env bash
# Manual deploy from the Mac (CI does the same on every push to main):
#   deploy/deploy.sh <server-ip>
set -euo pipefail
HOST="${1:?usage: deploy/deploy.sh <server-ip>}"
cd "$(dirname "$0")/.."

go test ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /tmp/healthtracker .
scp /tmp/healthtracker "deploy@$HOST:/home/deploy/healthtracker.new"
ssh "deploy@$HOST" 'sudo /usr/local/bin/healthtracker-install'
curl -fsS "https://$(echo "$HOST" | tr . -).sslip.io/v1/health" && echo " deployed"
