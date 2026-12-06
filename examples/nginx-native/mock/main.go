package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"sync/atomic"
	"time"
)

func main() {
	var requests atomic.Uint64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hash := sha256.New()
		if _, err := io.Copy(hash, io.LimitReader(r.Body, 2<<20)); err != nil {
			http.Error(w, "body read failed", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/login":
			w.WriteHeader(http.StatusUnauthorized)
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
		}
		_ = json.NewEncoder(w).Encode(struct {
			Requests     uint64 `json:"requests"`
			SHA256       string `json:"sha256"`
			RequestID    string `json:"request_id"`
			ForwardedFor string `json:"forwarded_for"`
		}{requests.Add(1), hex.EncodeToString(hash.Sum(nil)), r.Header.Get("X-Request-ID"), r.Header.Get("X-Forwarded-For")})
	})
	server := &http.Server{Addr: ":8080", Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(server.ListenAndServe())
}
