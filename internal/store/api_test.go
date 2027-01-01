package store_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jakekiernan/token-mint/internal/store"
	"github.com/jakekiernan/token-mint/pkg/verify"
)

func TestRoleEndpointMatrix(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{ecJWK("kid-good", &key.PublicKey)},
		})
	}))
	t.Cleanup(jwks.Close)

	v, err := verify.New(verify.Config{
		Issuer:      "http://mint.test/oauth2/default",
		Audience:    "api://orders",
		JWKSURL:     jwks.URL,
		AllowedAlgs: []string{"ES256"},
		HTTPClient:  jwks.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(store.New(v, 10000).Handler())
	t.Cleanup(api.Close)

	tokens := map[string]string{
		"none":            "",
		"viewer":          sign(t, key, "orders:read inventory:read refunds:read", []string{"viewer"}),
		"editor":          sign(t, key, "orders:read orders:write inventory:read inventory:write refunds:read refunds:write", []string{"editor"}),
		"admin":           sign(t, key, "orders:read orders:write orders:admin inventory:read inventory:write refunds:read refunds:write reports:read audit:read users:admin", []string{"admin"}),
		"auditor":         sign(t, key, "reports:read audit:read", []string{"auditor"}),
		"billing-service": sign(t, key, "orders:read refunds:read refunds:write", []string{"billing-service"}),
		"inventory-sync":  sign(t, key, "inventory:read inventory:write", []string{"inventory-sync"}),
		"orders-reader":   sign(t, key, "orders:read", nil),
	}

	type call struct {
		method string
		path   string
		body   string
	}
	calls := []call{
		{"GET", "/v1/orders", ""},
		{"POST", "/v1/orders", `{"item":"gadget"}`},
		{"GET", "/v1/inventory", ""},
		{"POST", "/v1/inventory", `{"sku":"widget","qty":9}`},
		{"GET", "/v1/refunds", ""},
		{"POST", "/v1/refunds", `{"order_id":"ord_1001","amount_cents":2500}`},
		{"POST", "/v1/refunds", `{"order_id":"ord_1001","amount_cents":25000}`},
		{"GET", "/v1/reports", ""},
		{"GET", "/v1/audit", ""},
		{"GET", "/v1/admin/users", ""},
		{"POST", "/v1/admin/users", `{"name":"demo-clerk"}`},
		{"GET", "/v1/admin/stats", ""},
	}
	want := map[string]map[string]int{
		"none": {
			"GET /v1/orders": 401, "POST /v1/orders": 401, "GET /v1/inventory": 401, "POST /v1/inventory": 401,
			"GET /v1/refunds": 401, "POST /v1/refunds": 401, "GET /v1/reports": 401, "GET /v1/audit": 401,
			"GET /v1/admin/users": 401, "POST /v1/admin/users": 401, "GET /v1/admin/stats": 401,
		},
		"viewer": {
			"GET /v1/orders": 200, "POST /v1/orders": 403, "GET /v1/inventory": 200, "POST /v1/inventory": 403,
			"GET /v1/refunds": 200, "POST /v1/refunds small": 403, "POST /v1/refunds large": 403,
			"GET /v1/reports": 403, "GET /v1/audit": 403, "GET /v1/admin/users": 403, "POST /v1/admin/users": 403,
			"GET /v1/admin/stats": 403,
		},
		"editor": {
			"GET /v1/orders": 200, "POST /v1/orders": 201, "GET /v1/inventory": 200, "POST /v1/inventory": 200,
			"GET /v1/refunds": 200, "POST /v1/refunds small": 201, "POST /v1/refunds large": 403,
			"GET /v1/reports": 403, "GET /v1/audit": 403, "GET /v1/admin/users": 403, "POST /v1/admin/users": 403,
			"GET /v1/admin/stats": 403,
		},
		"admin": {
			"GET /v1/orders": 200, "POST /v1/orders": 201, "GET /v1/inventory": 200, "POST /v1/inventory": 200,
			"GET /v1/refunds": 200, "POST /v1/refunds small": 201, "POST /v1/refunds large": 201,
			"GET /v1/reports": 200, "GET /v1/audit": 200, "GET /v1/admin/users": 200, "POST /v1/admin/users": 201,
			"GET /v1/admin/stats": 200,
		},
		"auditor": {
			"GET /v1/orders": 403, "POST /v1/orders": 403, "GET /v1/inventory": 403, "POST /v1/inventory": 403,
			"GET /v1/refunds": 403, "POST /v1/refunds small": 403, "POST /v1/refunds large": 403,
			"GET /v1/reports": 200, "GET /v1/audit": 200, "GET /v1/admin/users": 403, "POST /v1/admin/users": 403,
			"GET /v1/admin/stats": 403,
		},
		"billing-service": {
			"GET /v1/orders": 200, "POST /v1/orders": 403, "GET /v1/inventory": 403, "POST /v1/inventory": 403,
			"GET /v1/refunds": 200, "POST /v1/refunds small": 201, "POST /v1/refunds large": 403,
			"GET /v1/reports": 403, "GET /v1/audit": 403, "GET /v1/admin/users": 403, "POST /v1/admin/users": 403,
			"GET /v1/admin/stats": 403,
		},
		"inventory-sync": {
			"GET /v1/orders": 403, "POST /v1/orders": 403, "GET /v1/inventory": 200, "POST /v1/inventory": 200,
			"GET /v1/refunds": 403, "POST /v1/refunds small": 403, "POST /v1/refunds large": 403,
			"GET /v1/reports": 403, "GET /v1/audit": 403, "GET /v1/admin/users": 403, "POST /v1/admin/users": 403,
			"GET /v1/admin/stats": 403,
		},
		"orders-reader": {
			"GET /v1/orders": 200, "POST /v1/orders": 403, "GET /v1/inventory": 403, "POST /v1/inventory": 403,
			"GET /v1/refunds": 403, "POST /v1/refunds small": 403, "POST /v1/refunds large": 403,
			"GET /v1/reports": 403, "GET /v1/audit": 403, "GET /v1/admin/users": 403, "POST /v1/admin/users": 403,
			"GET /v1/admin/stats": 403,
		},
	}

	roles := []string{"none", "viewer", "editor", "admin", "auditor", "billing-service", "inventory-sync", "orders-reader"}
	for _, role := range roles {
		for _, c := range calls {
			name := c.method + " " + c.path
			if c.path == "/v1/refunds" && c.method == "POST" {
				if c.body == `{"order_id":"ord_1001","amount_cents":2500}` {
					name = "POST /v1/refunds small"
				} else {
					name = "POST /v1/refunds large"
				}
			}
			if role == "none" && c.path == "/v1/refunds" && c.method == "POST" {
				name = "POST /v1/refunds"
			}
			t.Run(role+" "+name, func(t *testing.T) {
				got := do(t, api.URL, c.method, c.path, tokens[role], c.body)
				if got != want[role][name] {
					t.Fatalf("status=%d want %d", got, want[role][name])
				}
			})
		}
	}
}

func TestProtectedResourceMetadata(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{ecJWK("kid-good", &key.PublicKey)},
		})
	}))
	t.Cleanup(jwks.Close)
	v, err := verify.New(verify.Config{
		Issuer:              "http://mint.test/oauth2/default",
		Audience:            "api://orders",
		JWKSURL:             jwks.URL,
		AllowedAlgs:         []string{"ES256"},
		HTTPClient:          jwks.Client(),
		ResourceMetadataURL: "http://store.test/.well-known/oauth-protected-resource",
	})
	if err != nil {
		t.Fatal(err)
	}
	api := store.New(v, 10000)
	api.SetMetadata(store.Metadata{
		Resource:             "http://store.test",
		AuthorizationServers: []string{"http://mint.test/oauth2/default"},
		Scopes:               []string{"orders:read"},
	})
	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/.well-known/oauth-protected-resource")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("metadata status=%d", resp.StatusCode)
	}
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc["resource"] != "http://store.test" {
		t.Fatalf("resource=%v", doc["resource"])
	}

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/orders", nil)
	unauth, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = unauth.Body.Close()
	if unauth.StatusCode != 401 {
		t.Fatalf("unauth status=%d", unauth.StatusCode)
	}
	if !strings.Contains(unauth.Header.Get("WWW-Authenticate"), `resource_metadata="http://store.test/.well-known/oauth-protected-resource"`) {
		t.Fatalf("www-authenticate=%s", unauth.Header.Get("WWW-Authenticate"))
	}

	idTok := signTyp(t, key, "orders:read", "JWT")
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/v1/orders", nil)
	req.Header.Set("Authorization", "Bearer "+idTok)
	confused, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = confused.Body.Close()
	if confused.StatusCode != 401 {
		t.Fatalf("typ jwt status=%d", confused.StatusCode)
	}
}

func TestAdminRoleWithoutScopeCannotRefund(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{ecJWK("kid-good", &key.PublicKey)},
		})
	}))
	t.Cleanup(jwks.Close)
	v, err := verify.New(verify.Config{
		Issuer:      "http://mint.test/oauth2/default",
		Audience:    "api://orders",
		JWKSURL:     jwks.URL,
		AllowedAlgs: []string{"ES256"},
		HTTPClient:  jwks.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(store.New(v, 10000).Handler())
	t.Cleanup(api.Close)

	tok := sign(t, key, "orders:read", []string{"admin"})
	got := do(t, api.URL, "POST", "/v1/refunds", tok, `{"order_id":"ord_1001","amount_cents":25000}`)
	if got != http.StatusForbidden {
		t.Fatalf("status=%d want 403", got)
	}
}

func do(t *testing.T, base, method, path, token, body string) int {
	t.Helper()
	var rdr *bytes.Reader
	if body != "" {
		rdr = bytes.NewReader([]byte(body))
	} else {
		rdr = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, base+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

type tokenClaims struct {
	jwt.RegisteredClaims
	ClientID string   `json:"client_id"`
	Scope    string   `json:"scope"`
	Roles    []string `json:"roles,omitempty"`
}

func sign(t *testing.T, key *ecdsa.PrivateKey, scope string, roles []string) string {
	t.Helper()
	now := time.Now()
	claims := tokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "http://mint.test/oauth2/default",
			Subject:   "store-client",
			Audience:  jwt.ClaimStrings{"api://orders"},
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ID:        "jti-1",
		},
		ClientID: "store-client",
		Scope:    scope,
		Roles:    roles,
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["typ"] = "at+jwt"
	tok.Header["kid"] = "kid-good"
	raw, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signTyp(t *testing.T, key *ecdsa.PrivateKey, scope, typ string) string {
	t.Helper()
	now := time.Now()
	claims := tokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "http://mint.test/oauth2/default",
			Subject:   "store-client",
			Audience:  jwt.ClaimStrings{"api://orders"},
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ID:        "jti-1",
		},
		ClientID: "store-client",
		Scope:    scope,
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["typ"] = typ
	tok.Header["kid"] = "kid-good"
	raw, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func ecJWK(kid string, pub *ecdsa.PublicKey) map[string]any {
	raw, err := pub.Bytes()
	if err != nil || len(raw) != 65 {
		panic("invalid test public key")
	}
	return map[string]any{
		"kty": "EC",
		"kid": kid,
		"use": "sig",
		"alg": "ES256",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(raw[1:33]),
		"y":   base64.RawURLEncoding.EncodeToString(raw[33:65]),
	}
}
