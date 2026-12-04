package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

//go:embed web
var webFS embed.FS

const (
	maxBodyBytes     = 10 << 20 // 10 MiB
	maxSamplesPerReq = 5000
	defaultLimit     = 100
	maxLimit         = 10000
	maxSeriesPoints  = 5000
)

type Config struct {
	// TrustProxy: read client IP / scheme from X-Forwarded-* (set when running behind Caddy).
	TrustProxy bool
	// BaseURL used in password-reset links, e.g. https://1-2-3-4.sslip.io. Defaults to the request host.
	BaseURL string
}

type Server struct {
	db         *DB
	now        func() time.Time
	pages      map[string]*template.Template
	trustProxy bool
	baseURL    string
	authLimit  *limiter
	pairLimit  *limiter
}

func NewServer(db *DB, cfg Config) *Server {
	return &Server{
		db:         db,
		now:        time.Now,
		pages:      parsePages(),
		trustProxy: cfg.TrustProxy,
		baseURL:    cfg.BaseURL,
		authLimit:  newLimiter(10, 5*time.Minute),
		pairLimit:  newLimiter(20, 5*time.Minute),
	}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	// Health checks.
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /v1/health", s.handleHealth)

	// Data API.
	mux.HandleFunc("POST /v1/metrics", s.requireDevice(s.handlePostMetrics))
	mux.HandleFunc("GET /v1/metrics", s.requireAPIUser(s.handleGetMetrics))
	mux.HandleFunc("GET /v1/summary", s.requireAPIUser(s.handleSummary))
	mux.HandleFunc("GET /v1/series", s.requireAPIUser(s.handleSeries))
	mux.HandleFunc("GET /v1/me", s.requireAPIUser(s.handleMe))

	// Accounts (JSON, for the Flutter web and Android apps).
	mux.HandleFunc("POST /v1/auth/signup", s.apiSignup)
	mux.HandleFunc("POST /v1/auth/login", s.apiLogin)
	mux.HandleFunc("POST /v1/auth/logout", s.apiLogout)
	mux.HandleFunc("POST /v1/auth/forgot", s.apiForgot)
	mux.HandleFunc("POST /v1/auth/reset/check", s.apiResetCheck)
	mux.HandleFunc("POST /v1/auth/reset", s.apiReset)
	mux.HandleFunc("POST /v1/me/password", s.requireUser(s.apiChangePassword))
	mux.HandleFunc("DELETE /v1/me", s.requireUser(s.apiDeleteAccount))
	mux.HandleFunc("GET /v1/devices", s.requireUser(s.apiDevices))
	mux.HandleFunc("POST /v1/devices/claim", s.requireUser(s.apiClaimDevice))
	mux.HandleFunc("DELETE /v1/devices/{id}", s.requireUser(s.apiRevokeDevice))
	mux.HandleFunc("GET /v1/daily", s.requireAPIUser(s.apiDaily))

	// Watch pairing.
	mux.HandleFunc("POST /v1/pair/start", s.handlePairStart)
	mux.HandleFunc("POST /v1/pair/poll", s.handlePairPoll)

	// Web pages.
	mux.HandleFunc("GET /signup", s.handleSignupPage)
	mux.HandleFunc("POST /signup", s.sameOrigin(s.handleSignup))
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.sameOrigin(s.handleLogin))
	mux.HandleFunc("POST /logout", s.sameOrigin(s.handleLogout))
	mux.HandleFunc("GET /forgot", s.handleForgotPage)
	mux.HandleFunc("POST /forgot", s.sameOrigin(s.handleForgot))
	mux.HandleFunc("GET /reset", s.handleResetPage)
	mux.HandleFunc("POST /reset", s.sameOrigin(s.handleReset))
	mux.HandleFunc("GET /devices", s.requirePage(s.handleDevicesPage))
	mux.HandleFunc("POST /devices/claim", s.sameOrigin(s.requirePage(s.handleDeviceClaim)))
	mux.HandleFunc("POST /devices/{id}/revoke", s.sameOrigin(s.requirePage(s.handleDeviceRevoke)))

	static, _ := fs.Sub(webFS, "web/static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /{$}", s.requirePage(s.handleDashboard))

	return securityHeaders(s.withUser(s.csrfGuard(mux)))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			// JSON only: nothing here should ever render or load content.
			h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	b, err := webFS.ReadFile("web/index.html")
	if err != nil {
		http.Error(w, "dashboard missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

// ---- API auth ----

type deviceKey struct{}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// requireDevice authenticates a paired watch by its bearer token.
func (s *Server) requireDevice(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := bearer(r)
		if tok == "" {
			writeError(w, http.StatusUnauthorized, "missing device token")
			return
		}
		dev, err := s.db.DeviceByToken(r.Context(), tok)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid or revoked device token")
			return
		}
		s.db.TouchDevice(r.Context(), dev.ID)
		next(w, r.WithContext(context.WithValue(r.Context(), deviceKey{}, dev)))
	}
}

// requireAPIUser accepts the web session cookie or a device bearer token, and sets the user.
func (s *Server) requireAPIUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := userFrom(r.Context()); ok {
			next(w, r)
			return
		}
		if tok := bearer(r); tok != "" {
			if dev, err := s.db.DeviceByToken(r.Context(), tok); err == nil {
				ctx := context.WithValue(r.Context(), userKey, User{ID: dev.UserID})
				next(w, r.WithContext(ctx))
				return
			}
		}
		writeError(w, http.StatusUnauthorized, "log in or use a device token")
	}
}

// ---- handlers ----

type sampleIn struct {
	Type   string   `json:"type"`
	Value  *float64 `json:"value"`
	Unit   string   `json:"unit"`
	Start  string   `json:"start"`
	End    string   `json:"end"`
	Source string   `json:"source"`
}

type postMetricsReq struct {
	DeviceID string     `json:"device_id"` // optional; the token's device is authoritative
	Samples  []sampleIn `json:"samples"`
}

type postMetricsResp struct {
	Inserted   int `json:"inserted"`
	Duplicates int `json:"duplicates"`
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	u, _ := userFrom(r.Context())
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handlePostMetrics(w http.ResponseWriter, r *http.Request) {
	dev := r.Context().Value(deviceKey{}).(Device)
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var req postMetricsReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if len(req.Samples) > maxSamplesPerReq {
		writeError(w, http.StatusRequestEntityTooLarge,
			fmt.Sprintf("too many samples (max %d per request)", maxSamplesPerReq))
		return
	}

	received := s.now().UTC()
	samples := make([]Sample, 0, len(req.Samples))
	for i, in := range req.Samples {
		smp, err := in.toSample(dev.DeviceID, received)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("samples[%d]: %v", i, err))
			return
		}
		samples = append(samples, smp)
	}

	inserted, err := s.db.AddSamples(r.Context(), dev.UserID, samples)
	if err != nil {
		log.Printf("store add: %v", err)
		writeError(w, http.StatusInternalServerError, "failed to store samples")
		return
	}
	resp := postMetricsResp{Inserted: inserted, Duplicates: len(samples) - inserted}
	log.Printf("POST /v1/metrics user=%d device=%d received=%d inserted=%d duplicates=%d types=%v",
		dev.UserID, dev.ID, len(samples), resp.Inserted, resp.Duplicates, countByType(samples))
	writeJSON(w, http.StatusOK, resp)
}

func (in sampleIn) toSample(deviceID string, received time.Time) (Sample, error) {
	if in.Type == "" || len(in.Type) > 64 {
		return Sample{}, errors.New("type is required (max 64 chars)")
	}
	if in.Value == nil {
		return Sample{}, errors.New("value is required")
	}
	start, err := time.Parse(time.RFC3339, in.Start)
	if err != nil {
		return Sample{}, fmt.Errorf("start must be RFC3339: %w", err)
	}
	end := start
	if in.End != "" {
		end, err = time.Parse(time.RFC3339, in.End)
		if err != nil {
			return Sample{}, fmt.Errorf("end must be RFC3339: %w", err)
		}
	}
	if end.Before(start) {
		return Sample{}, errors.New("end is before start")
	}
	return Sample{
		DeviceID:   deviceID,
		Type:       in.Type,
		Value:      *in.Value,
		Unit:       truncate(in.Unit, 32),
		Start:      start.UTC(),
		End:        end.UTC(),
		Source:     truncate(in.Source, 128),
		ReceivedAt: received,
	}, nil
}

func (s *Server) handleGetMetrics(w http.ResponseWriter, r *http.Request) {
	u, _ := userFrom(r.Context())
	q := r.URL.Query()
	f := Filter{Type: q.Get("type"), Limit: defaultLimit}
	var ok bool
	if f.From, ok = parseTimeParam(w, q.Get("from"), "from"); !ok {
		return
	}
	if f.To, ok = parseTimeParam(w, q.Get("to"), "to"); !ok {
		return
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxLimit {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("limit must be 1..%d", maxLimit))
			return
		}
		f.Limit = n
	}
	samples, err := s.db.QuerySamples(r.Context(), u.ID, f)
	if err != nil {
		log.Printf("store query: %v", err)
		writeError(w, http.StatusInternalServerError, "query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": len(samples), "samples": samples})
}

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	u, _ := userFrom(r.Context())
	sum, err := s.db.Summary(r.Context(), u.ID)
	if err != nil {
		log.Printf("store summary: %v", err)
		writeError(w, http.StatusInternalServerError, "summary failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"types": sum})
}

// GET /v1/series?type=HEART_RATE&from=<RFC3339>&to=<RFC3339>&bucket=<seconds>
// Defaults: last 24h, bucket sized for ~300 points.
func (s *Server) handleSeries(w http.ResponseWriter, r *http.Request) {
	u, _ := userFrom(r.Context())
	q := r.URL.Query()
	typ := q.Get("type")
	if typ == "" {
		writeError(w, http.StatusBadRequest, "type is required")
		return
	}
	to, ok := parseTimeParam(w, q.Get("to"), "to")
	if !ok {
		return
	}
	if to.IsZero() {
		to = s.now()
	}
	from, ok := parseTimeParam(w, q.Get("from"), "from")
	if !ok {
		return
	}
	if from.IsZero() {
		from = to.Add(-24 * time.Hour)
	}
	if !from.Before(to) {
		writeError(w, http.StatusBadRequest, "from must be before to")
		return
	}

	bucket := to.Sub(from) / 300
	if v := q.Get("bucket"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "bucket must be a positive number of seconds")
			return
		}
		bucket = time.Duration(n) * time.Second
	}
	if min := to.Sub(from) / maxSeriesPoints; bucket < min {
		bucket = min
	}
	if bucket < time.Second {
		bucket = time.Second
	}
	bucket = bucket.Truncate(time.Second)

	pts, err := s.db.Series(r.Context(), u.ID, typ, from, to, bucket)
	if err != nil {
		log.Printf("store series: %v", err)
		writeError(w, http.StatusInternalServerError, "series failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"type": typ, "from": from.UTC(), "to": to.UTC(),
		"bucket_seconds": int(bucket.Seconds()), "points": pts,
	})
}

// ---- helpers ----

func parseTimeParam(w http.ResponseWriter, v, name string) (time.Time, bool) {
	if v == "" {
		return time.Time{}, true
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		writeError(w, http.StatusBadRequest, name+" must be RFC3339")
		return time.Time{}, false
	}
	return t, true
}

func countByType(samples []Sample) map[string]int {
	m := make(map[string]int)
	for _, s := range samples {
		m[s.Type]++
	}
	return m
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func urlQueryEscape(s string) string { return url.QueryEscape(s) }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
