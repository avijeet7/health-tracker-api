package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

var codeRe = regexp.MustCompile(`^\d{6}$`)

// POST /v1/pair/start {"device_id","device_name"} -> {"pair_secret","code","expires_in"}
func (s *Server) handlePairStart(w http.ResponseWriter, r *http.Request) {
	if !s.pairLimit.allow("start:" + s.clientIP(r)) {
		writeError(w, http.StatusTooManyRequests, "too many requests")
		return
	}
	var req struct {
		DeviceID   string `json:"device_id"`
		DeviceName string `json:"device_name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.DeviceID == "" {
		writeError(w, http.StatusBadRequest, "device_id is required")
		return
	}
	if len(req.DeviceID) > 128 || len(req.DeviceName) > 128 {
		writeError(w, http.StatusBadRequest, "device_id/device_name too long")
		return
	}
	secret, code, err := s.db.StartPairing(r.Context(), req.DeviceID, req.DeviceName)
	if err != nil {
		log.Printf("start pairing: %v", err)
		writeError(w, http.StatusInternalServerError, "could not start pairing")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"pair_secret": secret, "code": code, "expires_in": int(pairingTTL.Seconds()),
	})
}

// POST /v1/pair/poll {"pair_secret"} -> 202 pending | 200 {"token"} | 410 expired/used
func (s *Server) handlePairPoll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PairSecret string `json:"pair_secret"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.PairSecret == "" {
		writeError(w, http.StatusBadRequest, "pair_secret is required")
		return
	}
	token, err := s.db.PollPairing(r.Context(), req.PairSecret)
	switch {
	case errors.Is(err, ErrExpired):
		writeError(w, http.StatusGone, "pairing expired or already used; start again")
	case err != nil:
		log.Printf("poll pairing: %v", err)
		writeError(w, http.StatusInternalServerError, "poll failed")
	case token == "":
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
	default:
		writeJSON(w, http.StatusOK, map[string]string{"token": token})
	}
}

// ---- devices page ----

func (s *Server) devicesPage(r *http.Request, data pageData) pageData {
	u, _ := userFrom(r.Context())
	devs, err := s.db.ListDevices(r.Context(), u.ID)
	if err != nil {
		log.Printf("list devices: %v", err)
	}
	data.Title, data.User, data.Devices, data.Host = "Devices", &u, devs, s.publicURL(r)
	return data
}

func (s *Server) handleDevicesPage(w http.ResponseWriter, r *http.Request) {
	data := pageData{}
	switch {
	case r.URL.Query().Get("welcome") == "1":
		data.Notice = "Account created. Open Health Tracker on your watch and enter the code it shows below."
	case r.URL.Query().Get("paired") != "":
		data.Notice = r.URL.Query().Get("paired") + " paired. It will start uploading within a few seconds."
	case r.URL.Query().Get("revoked") == "1":
		data.Notice = "Device removed. It can no longer upload data."
	}
	s.render(w, "devices", http.StatusOK, s.devicesPage(r, data))
}

func (s *Server) handleDeviceClaim(w http.ResponseWriter, r *http.Request) {
	u, _ := userFrom(r.Context())
	code := strings.ReplaceAll(strings.TrimSpace(r.FormValue("code")), " ", "")
	fail := func(status int, msg string) {
		s.render(w, "devices", status, s.devicesPage(r, pageData{Error: msg, Values: map[string]string{"code": code}}))
	}
	if !s.pairLimit.allow("claim:"+s.clientIP(r)) || !s.pairLimit.allow("claim-user:"+strconv.FormatInt(u.ID, 10)) {
		fail(http.StatusTooManyRequests, "Too many attempts. Try again in a few minutes.")
		return
	}
	if !codeRe.MatchString(code) {
		fail(http.StatusBadRequest, "Enter the 6-digit code shown on your watch.")
		return
	}
	name, err := s.db.ClaimPairing(r.Context(), u.ID, code)
	if err != nil {
		fail(http.StatusBadRequest, "That code isn't valid or has expired. Check the watch for a new one.")
		return
	}
	if name == "" {
		name = "Watch"
	}
	log.Printf("user id=%d claimed pairing for %q", u.ID, name)
	http.Redirect(w, r, "/devices?paired="+urlQueryEscape(name), http.StatusSeeOther)
}

func (s *Server) handleDeviceRevoke(w http.ResponseWriter, r *http.Request) {
	u, _ := userFrom(r.Context())
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad device id", http.StatusBadRequest)
		return
	}
	if err := s.db.RevokeDevice(r.Context(), u.ID, id); err != nil {
		http.Error(w, "device not found", http.StatusNotFound)
		return
	}
	http.Redirect(w, r, "/devices?revoked=1", http.StatusSeeOther)
}
