package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func jsonBody(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// apiSignup signs up through the JSON API as a native app and returns the bearer session token.
func (e *env) apiSignup(username string) string {
	e.t.Helper()
	rec := e.do(req{method: "POST", path: "/v1/auth/signup", body: jsonBody(map[string]string{
		"username": username, "email": username + "@example.com", "password": "correct horse battery", "client": "app",
	})})
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("api signup: %d %s", rec.Code, rec.Body)
	}
	got := decode[authResp](e.t, rec)
	if got.Token == "" || got.User.Username != username {
		e.t.Fatalf("api signup response: %+v", got)
	}
	if sessionFrom(rec) != "" {
		e.t.Fatal("app signup must not set a cookie")
	}
	return got.Token
}

func TestAPISignupLoginLogout(t *testing.T) {
	e := newEnv(t, "")
	tok := e.apiSignup("alice")

	if rec := e.do(req{method: "GET", path: "/v1/me", token: tok}); rec.Code != 200 || !strings.Contains(rec.Body.String(), "alice") {
		t.Fatalf("me with bearer session: %d %s", rec.Code, rec.Body)
	}

	// Duplicate and invalid signups.
	dup := e.do(req{method: "POST", path: "/v1/auth/signup", body: jsonBody(map[string]string{
		"username": "ALICE", "email": "x@example.com", "password": "correct horse battery"})})
	if dup.Code != http.StatusConflict {
		t.Fatalf("duplicate username: want 409, got %d", dup.Code)
	}
	short := e.do(req{method: "POST", path: "/v1/auth/signup", body: jsonBody(map[string]string{
		"username": "bob", "email": "bob@example.com", "password": "short"})})
	if short.Code != http.StatusBadRequest {
		t.Fatalf("short password: want 400, got %d", short.Code)
	}

	// Web login sets an HttpOnly cookie and returns no token.
	rec := e.do(req{method: "POST", path: "/v1/auth/login", body: jsonBody(map[string]string{
		"login": "alice@example.com", "password": "correct horse battery"})})
	if rec.Code != 200 || decode[authResp](t, rec).Token != "" {
		t.Fatalf("web login: %d %s", rec.Code, rec.Body)
	}
	cookie := sessionFrom(rec)
	if cookie == "" {
		t.Fatal("web login set no cookie")
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie && (!c.HttpOnly || c.SameSite != http.SameSiteLaxMode) {
			t.Fatalf("cookie flags: %+v", c)
		}
	}

	if rec := e.do(req{method: "POST", path: "/v1/auth/login", body: jsonBody(map[string]string{
		"login": "alice", "password": "wrong password!!"})}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad password: want 401, got %d", rec.Code)
	}

	// Logout ends only that session.
	if rec := e.do(req{method: "POST", path: "/v1/auth/logout", token: tok}); rec.Code != http.StatusNoContent {
		t.Fatalf("logout: %d", rec.Code)
	}
	if rec := e.do(req{method: "GET", path: "/v1/me", token: tok}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("token after logout: want 401, got %d", rec.Code)
	}
	if rec := e.do(req{method: "GET", path: "/v1/me", cookie: cookie}); rec.Code != 200 {
		t.Fatalf("other session must survive: %d", rec.Code)
	}
}

func TestCSRFGuard(t *testing.T) {
	e := newEnv(t, "")
	cookie := e.signup("alice")

	// A cross-site form post with the cookie is refused.
	rec := e.do(req{method: "POST", path: "/v1/devices/claim", cookie: cookie, body: "code=123456",
		ctype: "application/x-www-form-urlencoded"})
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("form post to JSON API: want 415, got %d", rec.Code)
	}
	rec = e.do(req{method: "POST", path: "/v1/devices/claim", cookie: cookie, body: `{"code":"123456"}`,
		origin: "https://evil.example"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin: want 403, got %d", rec.Code)
	}
	// Same-origin JSON reaches the handler (bad code -> 400).
	rec = e.do(req{method: "POST", path: "/v1/devices/claim", cookie: cookie, body: `{"code":"123456"}`,
		origin: "http://example.com"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("same-origin claim: want 400, got %d %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'none'") {
		t.Fatalf("API CSP header missing: %q", got)
	}
}

func TestDevicesAPIAndDeviceTokenLimits(t *testing.T) {
	e := newEnv(t, "")
	cookie := e.signup("alice")
	devTok := e.pair(cookie, "watch-1")
	appTok := e.apiSignup("bob")

	// A device token can upload and read data but can't manage the account or devices.
	for _, r := range []req{
		{method: "GET", path: "/v1/devices", token: devTok},
		{method: "DELETE", path: "/v1/me", token: devTok, body: `{"password":"correct horse battery"}`},
		{method: "POST", path: "/v1/me/password", token: devTok, body: `{"current":"correct horse battery","password":"another long pass"}`},
	} {
		if rec := e.do(r); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s with device token: want 401, got %d", r.method, r.path, rec.Code)
		}
	}

	rec := e.do(req{method: "GET", path: "/v1/devices", cookie: cookie})
	devs := decode[struct {
		Devices []Device `json:"devices"`
	}](t, rec).Devices
	if rec.Code != 200 || len(devs) != 1 || devs[0].DeviceID != "watch-1" {
		t.Fatalf("list devices: %d %s", rec.Code, rec.Body)
	}

	// Another user can't revoke it.
	if rec := e.do(req{method: "DELETE", path: "/v1/devices/" + strconv.FormatInt(devs[0].ID, 10), token: appTok}); rec.Code != http.StatusNotFound {
		t.Fatalf("revoke other user's device: want 404, got %d", rec.Code)
	}
	if rec := e.do(req{method: "DELETE", path: "/v1/devices/" + strconv.FormatInt(devs[0].ID, 10), cookie: cookie}); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke: %d", rec.Code)
	}
	if rec := e.do(req{method: "POST", path: "/v1/metrics", token: devTok, body: samplesBody}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked device upload: want 401, got %d", rec.Code)
	}

	// Pairing through the JSON claim endpoint (what the apps use).
	start := decode[struct {
		PairSecret string `json:"pair_secret"`
		Code       string `json:"code"`
	}](t, e.do(req{method: "POST", path: "/v1/pair/start", body: `{"device_id":"watch-2","device_name":"Pixel Watch"}`}))
	rec = e.do(req{method: "POST", path: "/v1/devices/claim", token: appTok, body: jsonBody(map[string]string{"code": start.Code})})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Pixel Watch") {
		t.Fatalf("api claim: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(req{method: "POST", path: "/v1/pair/poll", body: jsonBody(map[string]string{"pair_secret": start.PairSecret})}); rec.Code != 200 {
		t.Fatalf("poll after api claim: %d", rec.Code)
	}
}

func TestChangePasswordAndDeleteAccount(t *testing.T) {
	e := newEnv(t, "")
	tok := e.apiSignup("alice")
	other := e.apiSignup("bob")
	// Second session for alice.
	rec := e.do(req{method: "POST", path: "/v1/auth/login", body: jsonBody(map[string]string{
		"login": "alice", "password": "correct horse battery", "client": "app"})})
	tok2 := decode[authResp](t, rec).Token
	devTok := e.pair(e.signupCookieFromToken(tok), "watch-1")
	e.do(req{method: "POST", path: "/v1/metrics", token: devTok, body: samplesBody})

	if rec := e.do(req{method: "POST", path: "/v1/me/password", token: tok,
		body: `{"current":"wrong password!!","password":"another long pass"}`}); rec.Code != http.StatusForbidden {
		t.Fatalf("wrong current password: want 403, got %d", rec.Code)
	}
	if rec := e.do(req{method: "POST", path: "/v1/me/password", token: tok,
		body: `{"current":"correct horse battery","password":"another long pass"}`}); rec.Code != http.StatusNoContent {
		t.Fatalf("change password: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(req{method: "GET", path: "/v1/me", token: tok2}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("other sessions must end after password change: %d", rec.Code)
	}
	if rec := e.do(req{method: "GET", path: "/v1/me", token: tok}); rec.Code != 200 {
		t.Fatalf("own session must survive: %d", rec.Code)
	}

	if rec := e.do(req{method: "DELETE", path: "/v1/me", token: tok, body: `{"password":"correct horse battery"}`}); rec.Code != http.StatusForbidden {
		t.Fatalf("delete with old password: want 403, got %d", rec.Code)
	}
	if rec := e.do(req{method: "DELETE", path: "/v1/me", token: tok, body: `{"password":"another long pass"}`}); rec.Code != http.StatusNoContent {
		t.Fatalf("delete account: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(req{method: "GET", path: "/v1/me", token: tok}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("session after delete: %d", rec.Code)
	}
	if rec := e.do(req{method: "POST", path: "/v1/metrics", token: devTok, body: samplesBody}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("device after delete: %d", rec.Code)
	}
	var n int
	e.db.db.QueryRow(`SELECT COUNT(*) FROM samples`).Scan(&n)
	if n != 0 {
		t.Fatalf("samples left after delete: %d", n)
	}
	if rec := e.do(req{method: "GET", path: "/v1/me", token: other}); rec.Code != 200 {
		t.Fatalf("other user affected: %d", rec.Code)
	}
}

// signupCookieFromToken lets the form-based pairing helper act as a token user.
func (e *env) signupCookieFromToken(tok string) string { return tok }

func TestAPIPasswordReset(t *testing.T) {
	e := newEnv(t, "")
	tok := e.apiSignup("alice")
	u, _ := e.db.UserBySession(t.Context(), tok)
	reset, err := e.db.CreatePasswordReset(t.Context(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rec := e.do(req{method: "POST", path: "/v1/auth/forgot", body: `{"email":"nobody@example.com"}`}); rec.Code != http.StatusAccepted {
		t.Fatalf("forgot for unknown email must look the same: %d", rec.Code)
	}
	chk := func(token string) bool {
		return decode[map[string]bool](t, e.do(req{method: "POST", path: "/v1/auth/reset/check", body: jsonBody(map[string]string{"token": token})}))["valid"]
	}
	if !chk(reset) || chk("nope") {
		t.Fatal("reset check")
	}
	if rec := e.do(req{method: "POST", path: "/v1/auth/reset", body: jsonBody(map[string]string{"token": reset, "password": "brand new password"})}); rec.Code != http.StatusNoContent {
		t.Fatalf("reset: %d %s", rec.Code, rec.Body)
	}
	if chk(reset) {
		t.Fatal("reset token reusable")
	}
	if rec := e.do(req{method: "GET", path: "/v1/me", token: tok}); rec.Code != http.StatusUnauthorized {
		t.Fatal("sessions must end after reset")
	}
}

func TestDaily(t *testing.T) {
	e := newEnv(t, "")
	cookie := e.signup("alice")
	dev := e.pair(cookie, "w")
	now := time.Now().UTC()
	y := now.AddDate(0, 0, -1)
	day := func(t time.Time, h int) string {
		return time.Date(t.Year(), t.Month(), t.Day(), h, 0, 0, 0, time.UTC).Format(time.RFC3339)
	}
	body := jsonBody(map[string]any{"samples": []map[string]any{
		{"type": "STEPS_DAILY", "value": 1000, "start": day(y, 0), "end": day(y, 10)},
		{"type": "STEPS_DAILY", "value": 5000, "start": day(y, 0), "end": day(y, 20)},
		{"type": "STEPS_DAILY", "value": 300, "start": day(now, 0), "end": day(now, 0)},
		{"type": "HEART_RATE", "value": 60, "start": day(y, 9), "end": day(y, 9)},
		{"type": "HEART_RATE", "value": 80, "start": day(y, 10), "end": day(y, 10)},
	}})
	if rec := e.do(req{method: "POST", path: "/v1/metrics", token: dev, body: body}); rec.Code != 200 {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	type dailyResp struct {
		Days []DailyValue `json:"days"`
	}
	steps := decode[dailyResp](t, e.do(req{method: "GET", path: "/v1/daily?type=STEPS_DAILY&days=7&tz=UTC", cookie: cookie})).Days
	if len(steps) != 2 || steps[0].Value != 5000 || steps[1].Value != 300 {
		t.Fatalf("daily steps (max): %+v", steps)
	}
	hr := decode[dailyResp](t, e.do(req{method: "GET", path: "/v1/daily?type=HEART_RATE&agg=avg&days=7", cookie: cookie})).Days
	if len(hr) != 1 || hr[0].Value != 70 || hr[0].Min != 60 || hr[0].Max != 80 {
		t.Fatalf("daily hr (avg): %+v", hr)
	}
	if rec := e.do(req{method: "GET", path: "/v1/daily?type=X&tz=Mars/Base", cookie: cookie}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad tz: %d", rec.Code)
	}
}
