package main

import (
	"encoding/json"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/jakekiernan/token-mint/pkg/verify"
)

type order struct {
	ID     string `json:"id"`
	Item   string `json:"item"`
	Status string `json:"status"`
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8081", "listen address")
	issuer := flag.String("issuer", "http://127.0.0.1:8080/oauth2/default", "expected issuer")
	audience := flag.String("audience", "api://orders", "expected audience")
	jwks := flag.String("jwks", "http://127.0.0.1:8080/oauth2/default/v1/keys", "JWKS URL")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	v, err := verify.New(verify.Config{
		Issuer:      *issuer,
		Audience:    *audience,
		JWKSURL:     *jwks,
		AllowedAlgs: []string{"ES256"},
	})
	if err != nil {
		log.Error("verifier", "err", err)
		os.Exit(1)
	}

	var mu sync.Mutex
	orders := []order{{ID: "ord_1001", Item: "widget", Status: "open"}}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.Handle("GET /v1/orders", v.RequireScopes("orders:read")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"orders": orders})
	})))
	mux.Handle("POST /v1/orders", v.RequireScopes("orders:write")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Item string `json:"item"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil || in.Item == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		mu.Lock()
		created := order{ID: "ord_1002", Item: in.Item, Status: "open"}
		orders = append(orders, created)
		mu.Unlock()
		writeJSON(w, http.StatusCreated, created)
	})))
	mux.Handle("GET /v1/admin/stats", v.RequireScopes("orders:admin")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := verify.ClaimsFromContext(r.Context())
		mu.Lock()
		n := len(orders)
		mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"order_count": n,
			"client_id":   claims.ClientID,
		})
	})))

	srv := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	log.Info("resource listen", "addr", *listen)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Error("resource server", "err", err)
		os.Exit(1)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
