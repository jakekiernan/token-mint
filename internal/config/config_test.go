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
	dpopClient := cfg.Servers[0].ClientByID("orders-dpop")
	if dpopClient == nil || !dpopClient.DPoPBoundAccessTokens {
		t.Fatal("missing dpop demo client")
	}
}

func TestValidateRejectsRemoteAdminAndFastHash(t *testing.T) {
	cfg := &Config{
		Listen:      "0.0.0.0:8080",
		AdminListen: "127.0.0.1:9090",
		FastHash:    true,
		Servers: []Server{{
			ID:       "default",
			Issuer:   "http://127.0.0.1:8080/oauth2/default",
			Audience: "api://orders",
			Scopes:   []Scope{{Name: "orders:read"}},
			Clients:  []Client{{ID: "c1", ClientSecret: "x"}},
			Policies: []Policy{{
				Name:    "p",
				Clients: []string{"c1"},
				Rules:   []Rule{{GrantTypes: []string{GrantClientCreds}, Scopes: []string{"orders:read"}}},
			}},
		}},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected fast_hash on non-loopback listen to fail")
	}
	cfg.FastHash = false
	cfg.AdminListen = "0.0.0.0:9090"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected remote admin listen to fail")
	}
}

func TestLoadDemoConfigRoles(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "configs", "demo.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Servers[0].ClientByID("store-auditor")
	if c == nil || len(c.Roles) != 1 || c.Roles[0] != "auditor" {
		t.Fatalf("auditor client=%+v", c)
	}
	if cfg.Servers[0].ClientByID("orders-reader").Roles != nil {
		t.Fatal("scope-only client must not gain roles")
	}
}

func TestLoadDockerDemoConfig(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "configs", "docker-demo.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "0.0.0.0:8080" {
		t.Fatalf("listen=%s", cfg.Listen)
	}
	if cfg.FastHash {
		t.Fatal("docker demo must not enable fast_hash on a non-loopback listen")
	}
	if cfg.AdminListen != "127.0.0.1:9090" {
		t.Fatalf("admin_listen=%s", cfg.AdminListen)
	}
	if cfg.DataDir != "/tmp/token-mint" {
		t.Fatalf("data_dir=%s", cfg.DataDir)
	}
}

func TestValidateRejectsUnknownRole(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	raw := []byte(`
listen: 127.0.0.1:8080
authorization_servers:
  - id: default
    issuer: http://127.0.0.1:8080/oauth2/default
    audience: api://orders
    scopes: [{name: orders:read}]
    roles:
      - name: viewer
        scopes: [orders:read]
    clients:
      - id: c1
        client_secret: x
        roles: [admin]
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
		t.Fatal("expected unknown role to be rejected")
	}
}

func TestValidateAuthMethodsAndJWKSURI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ok.yaml")
	raw := []byte(`
listen: 127.0.0.1:8080
authorization_servers:
  - id: default
    issuer: http://127.0.0.1:8080/oauth2/default
    audience: api://orders
    scopes: [{name: orders:read}]
    clients:
      - id: dual
        token_endpoint_auth_methods: [client_secret_basic, private_key_jwt]
        client_secret: x
        jwks_uri: http://127.0.0.1:9/jwks
    policies:
      - name: p
        clients: [dual]
        rules:
          - grant_types: [client_credentials]
            scopes: [orders:read]
`)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Servers[0].ClientByID("dual")
	if c == nil || !c.AllowsAuth(AuthBasic) || !c.AllowsAuth(AuthPrivateKeyJWT) {
		t.Fatalf("client=%+v", c)
	}

	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte(`
listen: 127.0.0.1:8080
authorization_servers:
  - id: default
    issuer: http://127.0.0.1:8080/oauth2/default
    audience: api://orders
    scopes: [{name: orders:read}]
    clients:
      - id: remote
        token_endpoint_auth_method: private_key_jwt
        jwks_uri: http://keys.example/jwks
    policies:
      - name: p
        clients: [remote]
        rules:
          - grant_types: [client_credentials]
            scopes: [orders:read]
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad); err == nil {
		t.Fatal("expected remote http jwks_uri to fail")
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
