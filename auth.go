package main

import (
	"context"
	"errors"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const sessionCookie = "ht_session"

var usernameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,32}$`)

// A valid bcrypt hash used to keep login timing similar when the user doesn't exist.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("not-a-real-password"), bcrypt.DefaultCost)

type ctxKey int

const userKey ctxKey = 1

func userFrom(ctx context.Context) (User, bool) {
	u, ok := ctx.Value(userKey).(User)
	return u, ok
}

// ---- page rendering ----

type pageData struct {
	Title   string
	User    *User
	Error   string
	Notice  string
	Values  map[string]string
	Devices []Device
	Token   string
	Host    string
}

func (s *Server) render(w http.ResponseWriter, name string, status int, data pageData) {
	t, ok := s.pages[name]
	if !ok {
		http.Error(w, "page not found", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := t.ExecuteTemplate(w, "base", data); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

func parsePages() map[string]*template.Template {
	funcs := template.FuncMap{
		"ago": func(t *time.Time) string {
			if t == nil {
				return "never"
			}
			return humanAgo(time.Since(*t))
		},
		"date": func(t time.Time) string { return t.Local().Format("2 Jan 2006") },
	}
	pages := map[string]*template.Template{}
	for _, name := range []string{"signup", "login", "forgot", "reset", "devices", "message"} {
		pages[name] = template.Must(template.New(name).Funcs(funcs).
			ParseFS(webFS, "web/templates/base.html", "web/templates/"+name+".html"))
	}
	return pages
}

func humanAgo(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return strconv.Itoa(int(d.Minutes())) + " min ago"
	case d < 24*time.Hour:
		return strconv.Itoa(int(d.Hours())) + " h ago"
	default:
		return strconv.Itoa(int(d.Hours()/24)) + " d ago"
	}
}

// ---- middleware ----

// withUser loads the logged-in user (if any) from a bearer session token (native apps) or the
// session cookie (browsers). A bearer token that isn't a session may be a device token, which
// requireDevice/requireAPIUser handle.
func (s *Server) withUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := bearer(r)
		if tok == "" {
			if c, err := r.Cookie(sessionCookie); err == nil {
				tok = c.Value
			}
		}
		if tok != "" {
			if u, err := s.db.UserBySession(r.Context(), tok); err == nil {
				ctx := context.WithValue(r.Context(), userKey, u)
				r = r.WithContext(context.WithValue(ctx, sessionKey{}, tok))
			}
		}
		next.ServeHTTP(w, r)
	})
}

// requirePage redirects logged-out visitors to /login.
func (s *Server) requirePage(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := userFrom(r.Context()); !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next(w, r)
	}
}

// sameOrigin rejects form posts coming from other sites (SameSite cookies are the first line of defense).
func (s *Server) sameOrigin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" && o != "null" {
			u, err := url.Parse(o)
			if err != nil || !strings.EqualFold(u.Host, r.Host) {
				http.Error(w, "cross-origin request blocked", http.StatusForbidden)
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) isHTTPS(r *http.Request) bool {
	return r.TLS != nil || (s.trustProxy && r.Header.Get("X-Forwarded-Proto") == "https")
}

func (s *Server) clientIP(r *http.Request) string {
	if s.trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			return strings.TrimSpace(strings.Split(xff, ",")[0])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) publicURL(r *http.Request) string {
	if s.baseURL != "" {
		return strings.TrimRight(s.baseURL, "/")
	}
	scheme := "http"
	if s.isHTTPS(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// ---- rate limiting (in memory, per key, sliding window) ----

type limiter struct {
	mu     sync.Mutex
	hits   map[string][]time.Time
	limit  int
	window time.Duration
}

func newLimiter(limit int, window time.Duration) *limiter {
	return &limiter{hits: map[string][]time.Time{}, limit: limit, window: window}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	recent := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if now.Sub(t) < l.window {
			recent = append(recent, t)
		}
	}
	if len(recent) >= l.limit {
		l.hits[key] = recent
		return false
	}
	l.hits[key] = append(recent, now)
	if len(l.hits) > 10_000 { // crude cap so the map can't grow forever
		l.hits = map[string][]time.Time{}
	}
	return true
}

// ---- signup / login / logout ----

func (s *Server) handleSignupPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := userFrom(r.Context()); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, "signup", http.StatusOK, pageData{Title: "Create account"})
}

func (s *Server) handleSignup(w http.ResponseWriter, r *http.Request) {
	if !s.authLimit.allow("signup:" + s.clientIP(r)) {
		s.render(w, "signup", http.StatusTooManyRequests, pageData{Title: "Create account", Error: "Too many attempts. Try again in a few minutes."})
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	email := strings.TrimSpace(r.FormValue("email"))
	password, confirm := r.FormValue("password"), r.FormValue("confirm")
	vals := map[string]string{"username": username, "email": email}
	fail := func(msg string) {
		s.render(w, "signup", http.StatusBadRequest, pageData{Title: "Create account", Error: msg, Values: vals})
	}

	if !usernameRe.MatchString(username) {
		fail("Username must be 3–32 characters: letters, numbers, dots, dashes or underscores.")
		return
	}
	if addr, err := mail.ParseAddress(email); err != nil || addr.Address != email || len(email) > 254 {
		fail("Enter a valid email address.")
		return
	}
	if msg := checkPassword(password, confirm); msg != "" {
		fail(msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		fail("Something went wrong. Please try again.")
		return
	}
	u, err := s.db.CreateUser(r.Context(), username, email, string(hash))
	if errors.Is(err, ErrUsernameTaken) || errors.Is(err, ErrEmailTaken) {
		fail(err.Error() + ".")
		return
	}
	if err != nil {
		log.Printf("create user: %v", err)
		fail("Something went wrong. Please try again.")
		return
	}
	log.Printf("new user id=%d username=%s", u.ID, u.Username)
	s.startSession(w, r, u.ID)
	http.Redirect(w, r, "/devices?welcome=1", http.StatusSeeOther)
}

func checkPassword(password, confirm string) string {
	switch {
	case len(password) < 10:
		return "Password must be at least 10 characters."
	case len(password) > 72:
		return "Password must be at most 72 characters."
	case password != confirm:
		return "Passwords don't match."
	}
	return ""
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, userID int64) {
	token, err := s.db.CreateSession(r.Context(), userID)
	if err != nil {
		log.Printf("create session: %v", err)
		http.Error(w, "could not start session", http.StatusInternalServerError)
		return
	}
	s.setSessionCookie(w, r, token, int(sessionTTL.Seconds()))
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := userFrom(r.Context()); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	notice := ""
	if r.URL.Query().Get("reset") == "1" {
		notice = "Password updated. Log in with your new password."
	}
	s.render(w, "login", http.StatusOK, pageData{Title: "Log in", Notice: notice})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	login := strings.TrimSpace(r.FormValue("login"))
	vals := map[string]string{"login": login}
	if !s.authLimit.allow("login:"+s.clientIP(r)) || !s.authLimit.allow("login-user:"+strings.ToLower(login)) {
		s.render(w, "login", http.StatusTooManyRequests, pageData{Title: "Log in", Error: "Too many attempts. Try again in a few minutes.", Values: vals})
		return
	}
	u, hash, err := s.db.UserByLogin(r.Context(), login)
	if err != nil {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(r.FormValue("password")))
	}
	if err != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(r.FormValue("password"))) != nil {
		s.render(w, "login", http.StatusUnauthorized, pageData{Title: "Log in", Error: "Invalid username or password.", Values: vals})
		return
	}
	s.startSession(w, r, u.ID)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = s.db.DeleteSession(r.Context(), c.Value)
	}
	s.setSessionCookie(w, r, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---- forgot / reset password ----

func (s *Server) handleForgotPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, "forgot", http.StatusOK, pageData{Title: "Reset password"})
}

func (s *Server) handleForgot(w http.ResponseWriter, r *http.Request) {
	email := strings.TrimSpace(r.FormValue("email"))
	sent := pageData{Title: "Check your email",
		Notice: "If an account exists for that email, we've sent a link to reset your password. It expires in 1 hour."}
	if !s.authLimit.allow("forgot:" + s.clientIP(r)) {
		s.render(w, "message", http.StatusOK, sent)
		return
	}
	if u, err := s.db.UserByEmail(r.Context(), email); err == nil {
		token, err := s.db.CreatePasswordReset(r.Context(), u.ID)
		if err == nil {
			// Email sending isn't set up yet: the link goes to the server log.
			log.Printf("password reset link for user id=%d: %s/reset?token=%s", u.ID, s.publicURL(r), token)
		}
	}
	s.render(w, "message", http.StatusOK, sent)
}

func (s *Server) handleResetPage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if !s.db.ResetTokenValid(r.Context(), token) {
		s.render(w, "message", http.StatusBadRequest, pageData{Title: "Link expired",
			Error: "This reset link is invalid or has expired. Request a new one."})
		return
	}
	s.render(w, "reset", http.StatusOK, pageData{Title: "Choose a new password", Token: token})
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request) {
	token := r.FormValue("token")
	password, confirm := r.FormValue("password"), r.FormValue("confirm")
	if msg := checkPassword(password, confirm); msg != "" {
		s.render(w, "reset", http.StatusBadRequest, pageData{Title: "Choose a new password", Token: token, Error: msg})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := s.db.ResetPassword(r.Context(), token, string(hash)); err != nil {
		s.render(w, "message", http.StatusBadRequest, pageData{Title: "Link expired",
			Error: "This reset link is invalid or has expired. Request a new one."})
		return
	}
	s.setSessionCookie(w, r, "", -1)
	http.Redirect(w, r, "/login?reset=1", http.StatusSeeOther)
}
