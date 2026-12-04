# health-tracker-api

Go REST API for Health Tracker. Each user has an account; their paired Wear OS watches upload health
metrics, which are stored per user in SQLite (`health.db`). The API serves JSON only: the web UI and the
Android app are the Flutter app in [health-tracker-app](https://github.com/avijeet7/health-tracker-app),
served by Caddy on the same origin.

## Run locally

```bash
go run .
```

The API listens on http://localhost:8080 (`/v1/...`). To use the web UI against it, build
health-tracker-app for the web and serve it behind a proxy that forwards `/v1` here (as Caddy does in
production); the Android emulator can talk to it directly at `http://10.0.2.2:8080`.

Env vars:
- `LISTEN_ADDR` (default `0.0.0.0:$PORT`, `PORT` default `8080`)
- `DB_PATH` (default `health.db`)
- `TRUST_PROXY=1` when running behind Caddy/another reverse proxy (client IP, HTTPS cookies)
- `PUBLIC_URL` base URL used in password-reset links, e.g. `https://1-2-3-4.sslip.io`

## Accounts
- **Signup**: username, email, password (10–72 chars). Passwords are bcrypt-hashed.
- **Login** with username or email; sessions last 30 days.
- **Forgot password**: creates a 1-hour, single-use reset link (`<PUBLIC_URL>/reset?token=...`, a page of
  the Flutter app). Email sending isn't set up yet, so the link is written to the server log
  (`journalctl -u healthtracker | grep "reset link"`).
- **Devices**: the user enters the 6-digit code shown on the watch to pair it; removing a watch revokes its token.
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
| GET | `/v1/daily` | session or bearer | one value per local day (`type`, `agg`=max\|sum\|avg, `days` ≤366, `tz` IANA name) |
| POST | `/v1/auth/signup` | none | `{username,email,password,client?}` → 201 `{user, token?}` |
| POST | `/v1/auth/login` | none | `{login,password,client?}` → `{user, token?}` (login = username or email) |
| POST | `/v1/auth/logout` | user session | ends the current session → 204 |
| POST | `/v1/auth/forgot` | none | `{email}` → always 202; reset link goes to the server log for now |
| POST | `/v1/auth/reset/check` | none | `{token}` → `{valid}` |
| POST | `/v1/auth/reset` | none | `{token,password}` → 204, ends all sessions |
| POST | `/v1/me/password` | user session | `{current,password}` → 204, ends the user's other sessions |
| DELETE | `/v1/me` | user session | `{password}` → 204, deletes the account and all its data |
| GET | `/v1/devices` | user session | paired watches |
| POST | `/v1/devices/claim` | user session | `{code}` from the watch → `{name}` |
| DELETE | `/v1/devices/{id}` | user session | revoke a watch's token → 204 |

Duplicate samples (same user, device, type, start, end, source) are ignored.

### Auth model
- **Watches** pair with a 6-digit code and get their own random device token (only its SHA-256 is
  stored). A device token can upload and read data, but never manage the account or devices; revoking
  the watch kills the token. No shared secret is baked into any app, since anything shipped in an APK
  can be extracted.
- **Web** (same origin) gets an HttpOnly, SameSite=Lax session cookie. Cookie-authenticated writes under
  `/v1` must be `application/json` and same-origin (blocks cross-site forms / CSRF); no CORS is allowed.
- **Android** sends `"client":"app"` and gets the session token in the body, kept in the Android Keystore
  (flutter_secure_storage) and sent as `Authorization: Bearer <token>`.
- Login, signup, reset, pairing and re-auth are rate limited per IP/user; failed logins don't reveal
  whether the account exists. Expired sessions, reset links and pairings are purged hourly.
- Every response carries `Content-Security-Policy: default-src 'none'`, `nosniff` and `X-Frame-Options: DENY`.

## Deploy (DigitalOcean droplet)
- `deploy/setup-server.sh <hostname>`: one-time server setup (Caddy HTTPS with the API under `/v1` and the
  Flutter web UI in `/srv/healthtracker-web`, systemd service, `deploy` user and its two install commands,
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
