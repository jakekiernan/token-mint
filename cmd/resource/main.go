package main

import (
	"flag"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/jakekiernan/token-mint/internal/store"
	"github.com/jakekiernan/token-mint/pkg/verify"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8081", "listen address")
	issuer := flag.String("issuer", "http://127.0.0.1:8080/oauth2/default", "expected issuer")
	audience := flag.String("audience", "api://orders", "expected audience")
	jwks := flag.String("jwks", "http://127.0.0.1:8080/oauth2/default/v1/keys", "JWKS URL")
	refundLimit := flag.Int64("refund-limit-cents", store.DefaultRefundLimitCents, "refund amount above this requires the admin role")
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

	srv := &http.Server{
		Addr:              *listen,
		Handler:           store.New(v, *refundLimit).Handler(),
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
