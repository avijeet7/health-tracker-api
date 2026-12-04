package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	addr := getenv("LISTEN_ADDR", "0.0.0.0:"+getenv("PORT", "8080"))
	dbPath := getenv("DB_PATH", "health.db")
	cfg := Config{
		TrustProxy: os.Getenv("TRUST_PROXY") == "1",
		BaseURL:    os.Getenv("PUBLIC_URL"),
	}

	db, err := OpenDB(dbPath)
	if err != nil {
		log.Fatalf("open database %s: %v", dbPath, err)
	}
	defer db.Close()

	// Hourly cleanup of expired sessions, reset links and pairings.
	go func() {
		for {
			db.PurgeExpired(context.Background())
			time.Sleep(time.Hour)
		}
	}()

	srv := &http.Server{
		Addr:              addr,
		Handler:           logRequests(NewServer(db, cfg).Routes()),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		log.Printf("health-tracker-api listening on %s (db: %s, behind proxy: %t)", addr, dbPath, cfg.TrustProxy)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	log.Println("shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

// logRequests logs method, path and status; query strings are left out (reset tokens live there).
func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: 200}
		next.ServeHTTP(rec, r)
		log.Printf("%s %s %d (%s)", r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Microsecond))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
