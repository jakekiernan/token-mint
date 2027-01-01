package main

import (
	"flag"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/jakekiernan/token-mint/internal/config"
	"github.com/jakekiernan/token-mint/internal/mint"
)

func main() {
	cfgPath := flag.String("config", "configs/demo.yaml", "path to YAML config")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Error("load config", "err", err)
		os.Exit(1)
	}
	rt, err := mint.Build(cfg, mint.Options{
		Logger:     log,
		AdminToken: os.Getenv("TOKEN_MINT_ADMIN_TOKEN"),
	})
	if err != nil {
		log.Error("build mint", "err", err)
		os.Exit(1)
	}

	if rt.Admin != nil {
		go func() {
			srv := &http.Server{
				Addr:              cfg.AdminListen,
				Handler:           rt.Admin,
				ReadHeaderTimeout: 5 * time.Second,
			}
			log.Info("admin listen", "addr", cfg.AdminListen)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Error("admin server", "err", err)
				os.Exit(1)
			}
		}()
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           rt.Public,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Info("mint listen", "addr", cfg.Listen)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Error("mint server", "err", err)
		os.Exit(1)
	}
}
