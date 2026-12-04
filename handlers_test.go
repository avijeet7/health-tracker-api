package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const samplesBody = `{"samples":[
 {"type":"HEART_RATE","value":70,"unit":"BPM","start":"2026-12-03T10:00:00Z","end":"2026-12-03T10:00:00Z","source":"w"},
 {"type":"HEART_RATE","value":80,"unit":"BPM","start":"2026-12-03T10:00:30Z","end":"2026-12-03T10:00:30Z","source":"w"},
 {"type":"STEPS_DAILY","value":120,"unit":"count","start":"2026-12-03T00:00:00Z","end":"2026-12-03T10:15:00Z","source":"w"}
]}`

type env struct {
	t  *testing.T
	db *DB
	h  http.Handler
}

func newEnv(t *testing.T, path string) *env {
	t.Helper()
	if path == "" {
		path = filepath.Join(t.TempDir(), "t.db")
	}
	db, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &env{t: t, db: db, h: NewServer(db, Config{}).Routes()}
}

type req struct {
	method, path, body string
	form               url.Values
	cookie, token      string
	origin             string
	ctype              string
}

func (e *env) do(r req) *httptest.ResponseRecorder {
	e.t.Helper()
	var hr *http.Request
	if r.form != nil {
		hr = httptest.NewRequest(r.method, r.path, strings.NewReader(r.form.Encode()))
		hr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		hr = httptest.NewRequest(r.method, r.path, strings.NewReader(r.body))
		if r.body != "" && r.ctype == "" {
			hr.Header.Set("Content-Type", "application/json")
		}
	}
	if r.ctype != "" {
		hr.Header.Set("Content-Type", r.ctype)
	}
	if r.cookie != "" {
		hr.AddCookie(&http.Cookie{Name: sessionCookie, Value: r.cookie})
	}
	if r.token != "" {
		hr.Header.Set("Authorization", "Bearer "+r.token)
	}
	if r.origin != "" {
		hr.Header.Set("Origin", r.origin)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, hr)
	return rec
}

func sessionFrom(rec *httptest.ResponseRecorder) string {
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie && c.MaxAge >= 0 {
			return c.Value
		}
	}
	return ""
}

func (e *env) signup(username string) string {
	e.t.Helper()
	rec := e.do(req{method: "POST", path: "/signup", form: url.Values{
		"username": {username}, "email": {username + "@example.com"},
		"password": {"correct horse battery"}, "confirm": {"correct horse battery"},
	}})
	if rec.Code != http.StatusSeeOther {
		e.t.Fatalf("signup %s: %d %s", username, rec.Code, rec.Body)
	}
	c := sessionFrom(rec)
	if c == "" {
		e.t.Fatal("signup set no session cookie")
	}
	return c
}

// pair runs the full device-code flow and returns the device token.
func (e *env) pair(cookie, deviceID string) string {
	e.t.Helper()
	rec := e.do(req{method: "POST", path: "/v1/pair/start", body: `{"device_id":"` + deviceID + `","device_name":"SM-R890"}`})
	var start struct {
		PairSecret string `json:"pair_secret"`
		Code       string `json:"code"`
	}
	json.Unmarshal(rec.Body.Bytes(), &start)
	if rec.Code != 200 || len(start.Code) != 6 || start.PairSecret == "" {
		e.t.Fatalf("pair start: %d %s", rec.Code, rec.Body)
	}
	poll := `{"pair_secret":"` + start.PairSecret + `"}`
	if rec := e.do(req{method: "POST", path: "/v1/pair/poll", body: poll}); rec.Code != http.StatusAccepted {
		e.t.Fatalf("poll before claim: want 202, got %d", rec.Code)
	}
	if rec := e.do(req{method: "POST", path: "/devices/claim", cookie: cookie, form: url.Values{"code": {start.Code}}}); rec.Code != http.StatusSeeOther {
		e.t.Fatalf("claim: %d %s", rec.Code, rec.Body)
	}
	rec = e.do(req{method: "POST", path: "/v1/pair/poll", body: poll})
	var got struct {
		Token string `json:"token"`
	}
	json.Unmarshal(rec.Body.Bytes(), &got)
	if rec.Code != 200 || got.Token == "" {
		e.t.Fatalf("poll after claim: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(req{method: "POST", path: "/v1/pair/poll", body: poll}); rec.Code != http.StatusGone {
		e.t.Fatalf("second poll must not reissue the token: got %d", rec.Code)
	}
	return got.Token
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return v
}

type metricsResp struct {
	Count   int      `json:"count"`
	Samples []Sample `json:"samples"`
}

func TestSignupValidation(t *testing.T) {
	e := newEnv(t, "")
	base := url.Values{"username": {"avi"}, "email": {"avi@example.com"}, "password": {"0123456789"}, "confirm": {"0123456789"}}
	cases := map[string]func(v url.Values){
		"short username":     func(v url.Values) { v.Set("username", "ab") },
		"bad username chars": func(v url.Values) { v.Set("username", "a b c") },
		"bad email":          func(v url.Values) { v.Set("email", "not-an-email") },
		"short password":     func(v url.Values) { v.Set("password", "short"); v.Set("confirm", "short") },
		"mismatch":           func(v url.Values) { v.Set("confirm", "0123456780") },
	}
	for name, mutate := range cases {
		v := url.Values{}
		for k, vs := range base {
			v[k] = append([]string{}, vs...)
		}
		mutate(v)
		if rec := e.do(req{method: "POST", path: "/signup", form: v}); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d", name, rec.Code)
		}
	}

	e.signup("avi")
	dupe := url.Values{"username": {"AVI"}, "email": {"other@example.com"}, "password": {"0123456789"}, "confirm": {"0123456789"}}
	if rec := e.do(req{method: "POST", path: "/signup", form: dupe}); rec.Code != 400 || !strings.Contains(rec.Body.String(), "taken") {
		t.Errorf("duplicate username (case-insensitive): %d", rec.Code)
	}
}

func TestLoginLogoutAndPageProtection(t *testing.T) {
	e := newEnv(t, "")
	e.signup("avi")

	if rec := e.do(req{method: "GET", path: "/"}); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("dashboard logged out: want redirect to /login, got %d", rec.Code)
	}
	bad := e.do(req{method: "POST", path: "/login", form: url.Values{"login": {"avi"}, "password": {"wrong password!"}}})
	if bad.Code != http.StatusUnauthorized || sessionFrom(bad) != "" {
		t.Fatalf("wrong password: %d", bad.Code)
	}
	ok := e.do(req{method: "POST", path: "/login", form: url.Values{"login": {"avi@example.com"}, "password": {"correct horse battery"}}})
	cookie := sessionFrom(ok)
	if ok.Code != http.StatusSeeOther || cookie == "" {
		t.Fatalf("login by email: %d", ok.Code)
	}
	if rec := e.do(req{method: "GET", path: "/", cookie: cookie}); rec.Code != 200 {
		t.Fatalf("dashboard logged in: %d", rec.Code)
	}
	if rec := e.do(req{method: "GET", path: "/v1/me", cookie: cookie}); !strings.Contains(rec.Body.String(), `"username":"avi"`) {
		t.Fatalf("me: %s", rec.Body)
	}
	if rec := e.do(req{method: "POST", path: "/logout", cookie: cookie, origin: "https://evil.example"}); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin logout must be blocked, got %d", rec.Code)
	}
	e.do(req{method: "POST", path: "/logout", cookie: cookie})
	if rec := e.do(req{method: "GET", path: "/v1/summary", cookie: cookie}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("after logout: want 401, got %d", rec.Code)
	}
}

func TestPairingUploadAndRevoke(t *testing.T) {
	e := newEnv(t, "")
	cookie := e.signup("avi")
	token := e.pair(cookie, "watch-1")

	if rec := e.do(req{method: "POST", path: "/v1/metrics", body: samplesBody}); rec.Code != 401 {
		t.Fatalf("upload without token: want 401, got %d", rec.Code)
	}
	r := decode[postMetricsResp](t, e.do(req{method: "POST", path: "/v1/metrics", body: samplesBody, token: token}))
	if r.Inserted != 3 || r.Duplicates != 0 {
		t.Fatalf("first upload: %+v", r)
	}
	r = decode[postMetricsResp](t, e.do(req{method: "POST", path: "/v1/metrics", body: samplesBody, token: token}))
	if r.Inserted != 0 || r.Duplicates != 3 {
		t.Fatalf("re-upload: %+v", r)
	}

	got := decode[metricsResp](t, e.do(req{method: "GET", path: "/v1/metrics?type=HEART_RATE", cookie: cookie}))
	if got.Count != 2 || got.Samples[0].Value != 80 || got.Samples[0].DeviceID != "watch-1" {
		t.Fatalf("query: %+v", got)
	}

	devices, _ := e.db.ListDevices(t.Context(), 1)
	if len(devices) != 1 || devices[0].LastSeen == nil {
		t.Fatalf("devices: %+v", devices)
	}
	if rec := e.do(req{method: "POST", path: "/devices/" + itoa(devices[0].ID) + "/revoke", cookie: cookie}); rec.Code != http.StatusSeeOther {
		t.Fatalf("revoke: %d", rec.Code)
	}
	if rec := e.do(req{method: "POST", path: "/v1/metrics", body: samplesBody, token: token}); rec.Code != 401 {
		t.Fatalf("revoked token: want 401, got %d", rec.Code)
	}
}

func TestUsersAreIsolated(t *testing.T) {
	e := newEnv(t, "")
	avi := e.signup("avi")
	bob := e.signup("bob")
	e.do(req{method: "POST", path: "/v1/metrics", body: samplesBody, token: e.pair(avi, "watch-a")})

	if got := decode[metricsResp](t, e.do(req{method: "GET", path: "/v1/metrics", cookie: avi})); got.Count != 3 {
		t.Fatalf("avi sees %d samples, want 3", got.Count)
	}
	if got := decode[metricsResp](t, e.do(req{method: "GET", path: "/v1/metrics", cookie: bob})); got.Count != 0 {
		t.Fatalf("bob sees %d of avi's samples", got.Count)
	}
	sum := decode[struct {
		Types []TypeSummary `json:"types"`
	}](t, e.do(req{method: "GET", path: "/v1/summary", cookie: bob}))
	if len(sum.Types) != 0 {
		t.Fatalf("bob summary: %+v", sum)
	}

	// Bob can't revoke Avi's device.
	devs, _ := e.db.ListDevices(t.Context(), 1)
	if rec := e.do(req{method: "POST", path: "/devices/" + itoa(devs[0].ID) + "/revoke", cookie: bob}); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-user revoke: want 404, got %d", rec.Code)
	}
}

func TestSummaryAndSeries(t *testing.T) {
	e := newEnv(t, "")
	cookie := e.signup("avi")
	e.do(req{method: "POST", path: "/v1/metrics", body: samplesBody, token: e.pair(cookie, "w")})

	sum := decode[struct {
		Types []TypeSummary `json:"types"`
	}](t, e.do(req{method: "GET", path: "/v1/summary", cookie: cookie}))
	if len(sum.Types) != 2 || sum.Types[0].Type != "HEART_RATE" || sum.Types[0].Count != 2 || sum.Types[0].LatestValue != 80 {
		t.Fatalf("summary: %+v", sum)
	}
	ser := decode[struct {
		BucketSeconds int     `json:"bucket_seconds"`
		Points        []Point `json:"points"`
	}](t, e.do(req{method: "GET", cookie: cookie,
		path: "/v1/series?type=HEART_RATE&from=2026-12-03T09:00:00Z&to=2026-12-03T11:00:00Z&bucket=60"}))
	if ser.BucketSeconds != 60 || len(ser.Points) != 1 {
		t.Fatalf("series: %+v", ser)
	}
	if p := ser.Points[0]; p.Avg != 75 || p.Min != 70 || p.Max != 80 || p.Count != 2 {
		t.Fatalf("point: %+v", p)
	}
}

func TestPasswordReset(t *testing.T) {
	e := newEnv(t, "")
	old := e.signup("avi")

	// Unknown email gets the same response (no account enumeration).
	a := e.do(req{method: "POST", path: "/forgot", form: url.Values{"email": {"nobody@example.com"}}})
	b := e.do(req{method: "POST", path: "/forgot", form: url.Values{"email": {"avi@example.com"}}})
	if a.Code != 200 || b.Code != 200 || a.Body.String() != b.Body.String() {
		t.Fatal("forgot responses differ between known and unknown email")
	}

	token, err := e.db.CreatePasswordReset(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if rec := e.do(req{method: "GET", path: "/reset?token=" + token}); rec.Code != 200 {
		t.Fatalf("reset page: %d", rec.Code)
	}
	if rec := e.do(req{method: "POST", path: "/reset", form: url.Values{"token": {token}, "password": {"a brand new pass"}, "confirm": {"different pass!!"}}}); rec.Code != 400 {
		t.Fatalf("mismatch: want 400, got %d", rec.Code)
	}
	if rec := e.do(req{method: "POST", path: "/reset", form: url.Values{"token": {token}, "password": {"a brand new pass"}, "confirm": {"a brand new pass"}}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("reset: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(req{method: "POST", path: "/reset", form: url.Values{"token": {token}, "password": {"another password"}, "confirm": {"another password"}}}); rec.Code != 400 {
		t.Fatalf("token reuse: want 400, got %d", rec.Code)
	}
	if rec := e.do(req{method: "GET", path: "/v1/me", cookie: old}); rec.Code != 401 {
		t.Fatalf("old session should be ended by reset, got %d", rec.Code)
	}
	if rec := e.do(req{method: "POST", path: "/login", form: url.Values{"login": {"avi"}, "password": {"a brand new pass"}}}); sessionFrom(rec) == "" {
		t.Fatal("login with new password failed")
	}
}

func TestLegacySamplesGoToFirstUser(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(migrations[0] + `
		INSERT INTO samples (device_id, type, value, unit, start_ms, end_ms, source, received_ms)
		VALUES ('old-watch', 'HEART_RATE', 72, 'BPM', 1, 1, 'w', 1), ('old-watch', 'HEART_RATE', 74, 'BPM', 2, 2, 'w', 2);
		PRAGMA user_version = 1;`); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	e := newEnv(t, path)
	first := e.signup("avi")
	second := e.signup("bob")
	if got := decode[metricsResp](t, e.do(req{method: "GET", path: "/v1/metrics", cookie: first})); got.Count != 2 {
		t.Fatalf("first user got %d legacy samples, want 2", got.Count)
	}
	if got := decode[metricsResp](t, e.do(req{method: "GET", path: "/v1/metrics", cookie: second})); got.Count != 0 {
		t.Fatalf("second user got %d legacy samples", got.Count)
	}
}

func TestValidationAndHealth(t *testing.T) {
	e := newEnv(t, "")
	token := e.pair(e.signup("avi"), "w")
	for _, c := range []string{
		`not json`,
		`{"samples":[{"type":"X","start":"2026-12-03T10:00:00Z"}]}`,
		`{"samples":[{"type":"X","value":1,"start":"yesterday"}]}`,
	} {
		if rec := e.do(req{method: "POST", path: "/v1/metrics", body: c, token: token}); rec.Code != 400 {
			t.Errorf("%q: want 400, got %d", c, rec.Code)
		}
	}
	for _, p := range []string{"/health", "/v1/health"} {
		if rec := e.do(req{method: "GET", path: p}); rec.Code != 200 {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
	if rec := e.do(req{method: "GET", path: "/signup"}); rec.Code != 200 || !regexp.MustCompile(`Confirm password`).MatchString(rec.Body.String()) {
		t.Errorf("signup page: %d", rec.Code)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
