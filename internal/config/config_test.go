package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDemoConfig(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "configs", "demo.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Servers) != 2 {
		t.Fatalf("servers=%d", len(cfg.Servers))
	}
	if cfg.Servers[0].ClientByID("orders-reader") == nil {
		t.Fatal("missing demo client")
	}
}

func TestValidateRejectsHMACAlg(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	raw := []byte(`
listen: 127.0.0.1:8080
authorization_servers:
  - id: default
    issuer: http://127.0.0.1:8080/oauth2/default
    audience: api://orders
    signing_alg: HS256
    scopes: [{name: orders:read}]
    clients:
      - id: c1
        client_secret: x
    policies:
      - name: p
        clients: [c1]
        rules:
          - grant_types: [client_credentials]
            scopes: [orders:read]
`)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected HS256 to be rejected")
	}
}
