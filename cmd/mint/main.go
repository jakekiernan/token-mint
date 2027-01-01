package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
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

	var adminSrv *http.Server
	if rt.Admin != nil {
		adminSrv = newServer(cfg.AdminListen, rt.Admin)
		go func() {
			log.Info("admin listen", "addr", cfg.AdminListen)
			if err := adminSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Error("admin server", "err", err)
				os.Exit(1)
			}
		}()
	}

	srv := newServer(cfg.Listen, rt.Public)
	go func() {
		log.Info("mint listen", "addr", cfg.Listen)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("mint server", "err", err)
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	if adminSrv != nil {
		_ = adminSrv.Shutdown(ctx)
	}
}

func newServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}
