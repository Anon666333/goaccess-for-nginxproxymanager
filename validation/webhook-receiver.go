package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"time"
)

// The integration test mounts this fixture into a container on the application
// network. It verifies the request over HTTP without pulling a receiver image.
func main() {
	handler := http.NewServeMux()
	handler.HandleFunc("GET /__ready", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	handler.HandleFunc("POST /webhook/goaccess-security", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil {
			http.Error(w, "invalid fixture payload", http.StatusBadRequest)
			return
		}
		var event struct {
			ID   string `json:"event_id"`
			Type string `json:"type"`
		}
		signature := hmac.New(sha256.New, []byte("fixture-signing"))
		signature.Write(body)
		expected := "sha256=" + hex.EncodeToString(signature.Sum(nil))
		if json.Unmarshal(body, &event) != nil || event.ID == "" || event.Type != "test" ||
			event.ID != r.Header.Get("X-GoAccess-Event-ID") ||
			r.Header.Get("Authorization") != "Bearer docker-fixture" ||
			!hmac.Equal([]byte(expected), []byte(r.Header.Get("X-GoAccess-Signature"))) {
			http.Error(w, "unexpected fixture request", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	server := &http.Server{
		Addr:              ":5678",
		Handler:           handler,
		ReadHeaderTimeout: 3 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}
