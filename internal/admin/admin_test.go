package admin_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jakekiernan/token-mint/internal/config"
	"github.com/jakekiernan/token-mint/internal/mint"
	"github.com/jakekiernan/token-mint/internal/secret"
)

func TestAdminAuthAndClientCreate(t *testing.T) {
	cfg := &config.Config{
		Listen:   "127.0.0.1:0",
		DataDir:  t.TempDir(),
		FastHash: true,
		Servers: []config.Server{{
			ID:             "default",
			Issuer:         "http://mint.test/oauth2/default",
			Audience:       "api://orders",
			SigningAlg:     config.AlgES256,
			AccessTokenTTL: config.Duration(5 * time.Minute),
			Scopes:         []config.Scope{{Name: "orders:read"}},
			Clients:        []config.Client{{ID: "orders-reader", ClientSecret: "orders-reader-secret"}},
			Policies: []config.Policy{{
				Name:    "readers",
				Clients: []string{"orders-reader"},
				Rules:   []config.Rule{{GrantTypes: []string{config.GrantClientCreds}, Scopes: []string{"orders:read"}}},
			}},
		}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rt, err := mint.Build(cfg, mint.Options{HashParams: secret.FastParams(), AdminToken: "admin-token"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rt.Admin)
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/admin/v1/servers")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status=%d", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/admin/v1/servers", nil)
	req.Header.Set("Authorization", "Bearer admin-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list status=%d", resp.StatusCode)
	}

	body, _ := json.Marshal(map[string]string{
		"id":     "orders-extra",
		"policy": "readers",
	})
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/admin/v1/servers/default/clients", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer admin-token")
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status=%d", resp.StatusCode)
	}
	var created struct {
		Secret string `json:"client_secret"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	if created.Secret == "" {
		t.Fatal("expected one-time secret")
	}
	if cfg.Servers[0].ClientByID("orders-extra") == nil {
		t.Fatal("client not registered")
	}
}
