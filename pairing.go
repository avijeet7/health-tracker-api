package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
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
