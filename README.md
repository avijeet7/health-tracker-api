# health-tracker-api

Go backend + web dashboard for the Health Tracker Wear OS app. Each user has an account; their paired
watches upload health metrics, which are stored per user in SQLite (`health.db`).

## Run locally

```bash
go run .
```

Open http://localhost:8080/, create an account, then pair a watch on **Devices**.

Env vars:
- `LISTEN_ADDR` (default `0.0.0.0:$PORT`, `PORT` default `8080`)
- `DB_PATH` (default `health.db`)
- `TRUST_PROXY=1` when running behind Caddy/another reverse proxy (client IP, HTTPS cookies)
- `PUBLIC_URL` base URL used in password-reset links, e.g. `https://1-2-3-4.sslip.io`

## Accounts
- **Signup** (`/signup`): username, email, password + confirmation (min 10 chars). Passwords are bcrypt-hashed.
- **Login** (`/login`) with username or email; session cookie (HttpOnly, SameSite=Lax, 30 days).
- **Forgot password** (`/forgot`): creates a 1-hour, single-use reset link. Email sending isn't set up yet,
  so the link is written to the server log (`journalctl -u healthtracker | grep "reset link"`).
- **Devices** (`/devices`): enter the 6-digit code shown on the watch to pair it; remove a watch to revoke its token.
- The first account created also receives any data stored before accounts existed.

## API (`/v1`)
| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/v1/health` | none | liveness (`/health` too) |
| POST | `/v1/pair/start` | none | watch asks for a pairing code → `{pair_secret, code, expires_in}` |
| POST | `/v1/pair/poll` | none | watch polls with `pair_secret` → 202 pending, 200 `{token}` once, 410 expired |
| POST | `/v1/metrics` | `Authorization: Bearer <device token>` | upload `{"samples":[{type,value,unit,start,end,source}]}` |
| GET | `/v1/metrics` | session or bearer | raw samples (`type`, `from`, `to`, `limit`) |
| GET | `/v1/summary` | session or bearer | per type: count, first/last, latest value |
| GET | `/v1/series` | session or bearer | bucketed avg/min/max (`type`, `from`, `to`, `bucket` seconds) |
| GET | `/v1/me` | session or bearer | current user |

Duplicate samples (same user, device, type, start, end, source) are ignored.

## Deploy (DigitalOcean droplet)
- `deploy/setup-server.sh <hostname>`: one-time server setup (Caddy HTTPS, systemd service, `deploy` user,
  swap, firewall, nightly backups). Copy `deploy/` to the server and run it as root.
- CI: `.github/workflows/deploy.yml` runs tests on every push/PR and, on `main`, builds a linux binary,
  uploads it as the `deploy` user and restarts the service. Secrets: `DEPLOY_SSH_KEY`, `DEPLOY_KNOWN_HOSTS`,
  `DEPLOY_HOST`, `PUBLIC_URL`.
- `deploy/deploy.sh <ip>`: the same deploy by hand from the Mac.
- Backups: `/var/backups/healthtracker/` (14 days); `scripts/pull-backup.sh <ip>` copies the latest to the Mac.

## Making changes
`main` is protected: no direct pushes, changes go through a pull request, only squash merges, and the
`test` check must pass on an up-to-date branch. Merging a PR pushes to `main`, which runs the tests
again and then deploys automatically.

```bash
git switch -c my-change
# edit, commit
git push -u origin my-change
gh pr create --fill
gh pr merge --squash --auto   # merges (and deploys) once tests pass
```

## Test

```bash
go test ./...
```
