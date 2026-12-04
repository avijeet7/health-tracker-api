package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"mime"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // IANA zones for /v1/daily, independent of the server's zoneinfo

	"golang.org/x/crypto/bcrypt"
)

// JSON auth and account API used by the Flutter web and Android apps.
//
// Web (same origin) gets an HttpOnly session cookie. Native apps send "client":"app" and get the
// session token in the response instead, which they send as "Authorization: Bearer <token>".
// Watches never use these endpoints: they authenticate with per-device pairing tokens.

const maxAuthBody = 16 << 10

type sessionKey struct{}

// sessionToken returns the session token used for this request ("" for device tokens).
func sessionToken(ctx context.Context) string {
	t, _ := ctx.Value(sessionKey{}).(string)
	return t
}

// decodeJSON reads a small JSON body into v, writing a 400 on failure.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAuthBody)).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}

// requireUser accepts only a user session (cookie or bearer), never a device token.
// Account and device-management endpoints use it, so a stolen watch token can't touch the account.
func (s *Server) requireUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := userFrom(r.Context()); ok && sessionToken(r.Context()) != "" {
			next(w, r)
			return
		}
		writeError(w, http.StatusUnauthorized, "log in first")
	}
}

// csrfGuard protects cookie-authenticated state changes under /v1: they must be JSON (which a
// cross-site form can't send without a CORS preflight, and we allow no CORS) and, when the browser
// sends Origin, same-origin. Bearer-authenticated requests carry no ambient credentials, so they pass.
func (s *Server) csrfGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, cookieErr := r.Cookie(sessionCookie)
		if !strings.HasPrefix(r.URL.Path, "/v1/") || r.Method == http.MethodGet || r.Method == http.MethodHead ||
			r.Method == http.MethodOptions || bearer(r) != "" || cookieErr != nil {
			next.ServeHTTP(w, r)
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			u, err := url.Parse(o)
			if err != nil || !strings.EqualFold(u.Host, r.Host) {
				writeError(w, http.StatusForbidden, "cross-origin request blocked")
				return
			}
		}
		if r.ContentLength != 0 || r.Header.Get("Content-Type") != "" {
			mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if mt != "application/json" {
				writeError(w, http.StatusUnsupportedMediaType, "send JSON (Content-Type: application/json)")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

type authReq struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Login    string `json:"login"` // username or email
	Password string `json:"password"`
	Client   string `json:"client"` // "app" for native apps (token in body), else cookie
}

type authResp struct {
	User  User   `json:"user"`
	Token string `json:"token,omitempty"`
}

// validateSignup returns a user-facing message, or "" when the input is acceptable.
func validateSignup(username, email, password, confirm string) string {
	if !usernameRe.MatchString(username) {
		return "Username must be 3–32 characters: letters, numbers, dots, dashes or underscores."
	}
	if addr, err := mail.ParseAddress(email); err != nil || addr.Address != email || len(email) > 254 {
		return "Enter a valid email address."
	}
	return checkPassword(password, confirm)
}

// issueSession creates a session and hands it to the client the way it asked for.
func (s *Server) issueSession(w http.ResponseWriter, r *http.Request, u User, client string, status int) {
	token, err := s.db.CreateSession(r.Context(), u.ID)
	if err != nil {
		log.Printf("create session: %v", err)
		writeError(w, http.StatusInternalServerError, "could not start session")
		return
	}
	resp := authResp{User: u}
	if client == "app" {
		resp.Token = token
	} else {
		s.setSessionCookie(w, r, token, int(sessionTTL.Seconds()))
	}
	writeJSON(w, status, resp)
}

// POST /v1/auth/signup {username, email, password, client?}
func (s *Server) apiSignup(w http.ResponseWriter, r *http.Request) {
	if !s.authLimit.allow("signup:" + s.clientIP(r)) {
		writeError(w, http.StatusTooManyRequests, "Too many attempts. Try again in a few minutes.")
		return
	}
	var in authReq
	if !decodeJSON(w, r, &in) {
		return
	}
	in.Username, in.Email = strings.TrimSpace(in.Username), strings.TrimSpace(in.Email)
	if msg := validateSignup(in.Username, in.Email, in.Password, in.Password); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Something went wrong. Please try again.")
		return
	}
	u, err := s.db.CreateUser(r.Context(), in.Username, in.Email, string(hash))
	if errors.Is(err, ErrUsernameTaken) || errors.Is(err, ErrEmailTaken) {
		writeError(w, http.StatusConflict, strings.ToUpper(err.Error()[:1])+err.Error()[1:]+".")
		return
	}
	if err != nil {
		log.Printf("create user: %v", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong. Please try again.")
		return
	}
	log.Printf("new user id=%d username=%s", u.ID, u.Username)
	s.issueSession(w, r, u, in.Client, http.StatusCreated)
}

// POST /v1/auth/login {login, password, client?}
func (s *Server) apiLogin(w http.ResponseWriter, r *http.Request) {
	var in authReq
	if !decodeJSON(w, r, &in) {
		return
	}
	login := strings.TrimSpace(in.Login)
	if !s.authLimit.allow("login:"+s.clientIP(r)) || !s.authLimit.allow("login-user:"+strings.ToLower(login)) {
		writeError(w, http.StatusTooManyRequests, "Too many attempts. Try again in a few minutes.")
		return
	}
	u, hash, err := s.db.UserByLogin(r.Context(), login)
	if err != nil {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(in.Password))
	}
	if err != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(in.Password)) != nil {
		writeError(w, http.StatusUnauthorized, "Invalid username or password.")
		return
	}
	s.issueSession(w, r, u, in.Client, http.StatusOK)
}

// POST /v1/auth/logout ends the current session (cookie or bearer).
func (s *Server) apiLogout(w http.ResponseWriter, r *http.Request) {
	if tok := sessionToken(r.Context()); tok != "" {
		_ = s.db.DeleteSession(r.Context(), tok)
	}
	s.setSessionCookie(w, r, "", -1)
	w.WriteHeader(http.StatusNoContent)
}

// POST /v1/auth/forgot {email} always answers 202, so it can't be used to find accounts.
func (s *Server) apiForgot(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email string `json:"email"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if s.authLimit.allow("forgot:" + s.clientIP(r)) {
		if u, err := s.db.UserByEmail(r.Context(), strings.TrimSpace(in.Email)); err == nil {
			if token, err := s.db.CreatePasswordReset(r.Context(), u.ID); err == nil {
				// Email sending isn't set up yet: the link goes to the server log.
				log.Printf("password reset link for user id=%d: %s/reset?token=%s", u.ID, s.publicURL(r), token)
			}
		}
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "If an account exists for that email, a reset link has been sent."})
}

// POST /v1/auth/reset/check {token} -> {valid}
func (s *Server) apiResetCheck(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"valid": s.db.ResetTokenValid(r.Context(), in.Token)})
}

// POST /v1/auth/reset {token, password} sets a new password and ends all sessions.
func (s *Server) apiReset(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if !s.authLimit.allow("reset:" + s.clientIP(r)) {
		writeError(w, http.StatusTooManyRequests, "Too many attempts. Try again in a few minutes.")
		return
	}
	if msg := checkPassword(in.Password, in.Password); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := s.db.ResetPassword(r.Context(), in.Token, string(hash)); err != nil {
		writeError(w, http.StatusBadRequest, "This reset link is invalid or has expired. Request a new one.")
		return
	}
	s.setSessionCookie(w, r, "", -1)
	w.WriteHeader(http.StatusNoContent)
}

// checkCurrentPassword verifies the logged-in user's password (for sensitive account changes).
func (s *Server) checkCurrentPassword(w http.ResponseWriter, r *http.Request, password string) (User, bool) {
	u, _ := userFrom(r.Context())
	if !s.authLimit.allow("reauth:" + strconv.FormatInt(u.ID, 10)) {
		writeError(w, http.StatusTooManyRequests, "Too many attempts. Try again in a few minutes.")
		return u, false
	}
	_, hash, err := s.db.UserWithHash(r.Context(), u.ID)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		writeError(w, http.StatusForbidden, "Current password is incorrect.")
		return u, false
	}
	return u, true
}

// POST /v1/me/password {current, password} changes the password and signs out other sessions.
func (s *Server) apiChangePassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Current  string `json:"current"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	u, ok := s.checkCurrentPassword(w, r, in.Current)
	if !ok {
		return
	}
	if msg := checkPassword(in.Password, in.Password); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := s.db.ChangePassword(r.Context(), u.ID, string(hash), sessionToken(r.Context())); err != nil {
		log.Printf("change password: %v", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// DELETE /v1/me {password} permanently deletes the account and all its data.
func (s *Server) apiDeleteAccount(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	u, ok := s.checkCurrentPassword(w, r, in.Password)
	if !ok {
		return
	}
	if err := s.db.DeleteUser(r.Context(), u.ID); err != nil {
		log.Printf("delete user: %v", err)
		writeError(w, http.StatusInternalServerError, "could not delete account")
		return
	}
	log.Printf("deleted user id=%d", u.ID)
	s.setSessionCookie(w, r, "", -1)
	w.WriteHeader(http.StatusNoContent)
}

// ---- devices ----

// GET /v1/devices
func (s *Server) apiDevices(w http.ResponseWriter, r *http.Request) {
	u, _ := userFrom(r.Context())
	devs, err := s.db.ListDevices(r.Context(), u.ID)
	if err != nil {
		log.Printf("list devices: %v", err)
		writeError(w, http.StatusInternalServerError, "could not list devices")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devs})
}

// POST /v1/devices/claim {code} links the watch showing that code to this account.
func (s *Server) apiClaimDevice(w http.ResponseWriter, r *http.Request) {
	u, _ := userFrom(r.Context())
	var in struct {
		Code string `json:"code"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if !s.pairLimit.allow("claim:"+s.clientIP(r)) || !s.pairLimit.allow("claim-user:"+strconv.FormatInt(u.ID, 10)) {
		writeError(w, http.StatusTooManyRequests, "Too many attempts. Try again in a few minutes.")
		return
	}
	code := strings.ReplaceAll(strings.TrimSpace(in.Code), " ", "")
	if !codeRe.MatchString(code) {
		writeError(w, http.StatusBadRequest, "Enter the 6-digit code shown on your watch.")
		return
	}
	name, err := s.db.ClaimPairing(r.Context(), u.ID, code)
	if err != nil {
		writeError(w, http.StatusBadRequest, "That code isn't valid or has expired. Check the watch for a new one.")
		return
	}
	if name == "" {
		name = "Watch"
	}
	log.Printf("user id=%d claimed pairing for %q", u.ID, name)
	writeJSON(w, http.StatusOK, map[string]string{"name": name})
}

// DELETE /v1/devices/{id} revokes a watch's token.
func (s *Server) apiRevokeDevice(w http.ResponseWriter, r *http.Request) {
	u, _ := userFrom(r.Context())
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad device id")
		return
	}
	if err := s.db.RevokeDevice(r.Context(), u.ID, id); err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- daily aggregates ----

// GET /v1/daily?type=STEPS_DAILY&agg=max&days=30&tz=Europe/London
func (s *Server) apiDaily(w http.ResponseWriter, r *http.Request) {
	u, _ := userFrom(r.Context())
	q := r.URL.Query()
	typ := q.Get("type")
	if typ == "" || len(typ) > 64 {
		writeError(w, http.StatusBadRequest, "type is required")
		return
	}
	agg := q.Get("agg")
	if agg == "" {
		agg = "max"
	}
	if agg != "max" && agg != "sum" && agg != "avg" {
		writeError(w, http.StatusBadRequest, "agg must be max, sum or avg")
		return
	}
	days := 30
	if v := q.Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 366 {
			writeError(w, http.StatusBadRequest, "days must be 1..366")
			return
		}
		days = n
	}
	loc := time.UTC
	if tz := q.Get("tz"); tz != "" {
		l, err := time.LoadLocation(tz)
		if err != nil {
			writeError(w, http.StatusBadRequest, "unknown tz")
			return
		}
		loc = l
	}
	now := s.now().In(loc)
	from := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc).AddDate(0, 0, -(days - 1))
	vals, err := s.db.Daily(r.Context(), u.ID, typ, agg, from, now, loc)
	if err != nil {
		log.Printf("daily: %v", err)
		writeError(w, http.StatusInternalServerError, "daily failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"type": typ, "agg": agg, "tz": loc.String(), "days": vals})
}
