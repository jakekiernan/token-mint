package mint_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jakekiernan/token-mint/internal/config"
	"github.com/jakekiernan/token-mint/internal/mint"
	"github.com/jakekiernan/token-mint/internal/secret"
)

func TestHealthAndMetadata(t *testing.T) {
	cfg := &config.Config{
		DataDir:  t.TempDir(),
		FastHash: true,
		Servers: []config.Server{{
			ID:             "default",
			Issuer:         "http://mint.test/oauth2/default",
			Audience:       "api://orders",
			SigningAlg:     config.AlgES256,
			AccessTokenTTL: config.Duration(time.Minute),
			Scopes:         []config.Scope{{Name: "orders:read"}},
			Clients:        []config.Client{{ID: "c1", ClientSecret: "s"}},
			Policies: []config.Policy{{
				Name:    "p",
				Clients: []string{"c1"},
				Rules:   []config.Rule{{GrantTypes: []string{config.GrantClientCreds}, Scopes: []string{"orders:read"}}},
			}},
		}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rt, err := mint.Build(cfg, mint.Options{HashParams: secret.FastParams()})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rt.Public)
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health status=%d", resp.StatusCode)
	}
	resp, err = http.Get(srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("metadata status=%d", resp.StatusCode)
	}
}
