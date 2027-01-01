package mint

import (
	"fmt"
	"log/slog"
	"net/http"

	"net"
	"time"

	"github.com/jakekiernan/token-mint/internal/admin"
	"github.com/jakekiernan/token-mint/internal/clock"
	"github.com/jakekiernan/token-mint/internal/config"
	"github.com/jakekiernan/token-mint/internal/oauth"
	"github.com/jakekiernan/token-mint/internal/ratelimit"
	"github.com/jakekiernan/token-mint/internal/secret"
)

// Runtime is a fully wired mint process.
type Runtime struct {
	Config     *config.Config
	Servers    map[string]*oauth.AS
	Public     http.Handler
	Admin      http.Handler
	HashParams secret.Params
}

type Options struct {
	Clock      clock.Clock
	HashParams secret.Params
	Logger     *slog.Logger
	AdminToken string
}

func Build(cfg *config.Config, opt Options) (*Runtime, error) {
	if opt.HashParams.Memory == 0 {
		if cfg.FastHash {
			opt.HashParams = secret.FastParams()
		} else {
			opt.HashParams = secret.DefaultParams()
		}
	}
	if err := hashClientSecrets(cfg, opt.HashParams); err != nil {
		return nil, err
	}
	servers := map[string]*oauth.AS{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	for i := range cfg.Servers {
		if err := admin.LoadRuntime(cfg.DataDir, &cfg.Servers[i]); err != nil {
			return nil, fmt.Errorf("server %s runtime state: %w", cfg.Servers[i].ID, err)
		}
		as, err := oauth.NewAS(&cfg.Servers[i], oauth.Options{
			DataDir:    cfg.DataDir,
			Clock:      opt.Clock,
			HashParams: opt.HashParams,
			Logger:     opt.Logger,
		})
		if err != nil {
			return nil, fmt.Errorf("server %s: %w", cfg.Servers[i].ID, err)
		}
		as.Register(mux)
		servers[cfg.Servers[i].ID] = as
	}
	if len(cfg.Servers) == 1 {
		id := cfg.Servers[0].ID
		mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/oauth2/" + id + "/.well-known/oauth-authorization-server"
			mux.ServeHTTP(w, r2)
		})
	}
	rt := &Runtime{
		Config:     cfg,
		Servers:    servers,
		Public:     rateLimit(mux, ratelimit.New(60, time.Minute)),
		HashParams: opt.HashParams,
	}
	if opt.AdminToken != "" {
		rt.Admin = admin.New(opt.AdminToken, servers, opt.HashParams, cfg.DataDir).Handler()
	}
	return rt, nil
}

func rateLimit(next http.Handler, lim *ratelimit.Limiter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				host = r.RemoteAddr
			}
			if !lim.Allow(host) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"temporarily_unavailable"}`))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func hashClientSecrets(cfg *config.Config, p secret.Params) error {
	for i := range cfg.Servers {
		for j := range cfg.Servers[i].Clients {
			c := &cfg.Servers[i].Clients[j]
			if c.ClientSecret == "" {
				continue
			}
			hash, err := secret.Hash(c.ClientSecret, p)
			if err != nil {
				return err
			}
			c.ClientSecretHash = hash
			c.ClientSecret = ""
		}
	}
	return nil
}
