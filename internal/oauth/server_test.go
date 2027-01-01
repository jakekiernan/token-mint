package oauth_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jakekiernan/token-mint/internal/clock"
	"github.com/jakekiernan/token-mint/internal/config"
	"github.com/jakekiernan/token-mint/internal/keys"
	"github.com/jakekiernan/token-mint/internal/mint"
	"github.com/jakekiernan/token-mint/internal/secret"
	"github.com/jakekiernan/token-mint/pkg/verify"
)

type env struct {
	cfg    *config.Config
	rt     *mint.Runtime
	mint   *httptest.Server
	svcKey *ecdsa.PrivateKey
	clk    *clock.Adjustable
}

func setup(t *testing.T) *env {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := keys.MarshalPublicPEM(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	clk := &clock.Adjustable{T: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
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
			Scopes: []config.Scope{
				{Name: "orders:read"},
				{Name: "orders:write"},
			},
			Clients: []config.Client{
				{ID: "orders-reader", TokenEndpointAuthMethod: config.AuthBasic, ClientSecret: "orders-reader-secret"},
				{ID: "orders-writer", TokenEndpointAuthMethod: config.AuthPost, ClientSecret: "orders-writer-secret"},
				{ID: "orders-dpop", TokenEndpointAuthMethod: config.AuthBasic, ClientSecret: "orders-dpop-secret", DPoPBoundAccessTokens: true},
				{ID: "orders-svc", TokenEndpointAuthMethod: config.AuthPrivateKeyJWT, AssertionAlg: config.AlgES256, PublicKeyPEM: string(pemBytes)},
			},
			Policies: []config.Policy{
				{Name: "readers", Priority: 1, Clients: []string{"orders-reader", "orders-dpop"}, Rules: []config.Rule{{GrantTypes: []string{config.GrantClientCreds}, Scopes: []string{"orders:read"}}}},
				{Name: "writers", Priority: 1, Clients: []string{"orders-writer", "orders-svc"}, Rules: []config.Rule{{GrantTypes: []string{config.GrantClientCreds}, Scopes: []string{"orders:read", "orders:write"}}}},
			},
		}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rt, err := mint.Build(cfg, mint.Options{Clock: clk, HashParams: secret.FastParams(), AdminToken: "admin-token"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rt.Public)
	t.Cleanup(srv.Close)
	return &env{cfg: cfg, rt: rt, mint: srv, svcKey: priv, clk: clk}
}

func setupRoles(t *testing.T) *env {
	t.Helper()
	clk := &clock.Adjustable{T: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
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
			Scopes: []config.Scope{
				{Name: "orders:read"},
				{Name: "orders:write"},
				{Name: "inventory:read"},
			},
			Roles: []config.Role{
				{Name: "viewer", Scopes: []string{"orders:read", "inventory:read"}},
			},
			Clients: []config.Client{
				{ID: "store-viewer", TokenEndpointAuthMethod: config.AuthBasic, ClientSecret: "store-viewer-secret", Roles: []string{"viewer"}},
				{ID: "orders-reader", TokenEndpointAuthMethod: config.AuthBasic, ClientSecret: "orders-reader-secret"},
			},
			Policies: []config.Policy{
				{Name: "readers", Priority: 1, Clients: []string{"orders-reader"}, Rules: []config.Rule{{GrantTypes: []string{config.GrantClientCreds}, Scopes: []string{"orders:read"}}}},
			},
		}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rt, err := mint.Build(cfg, mint.Options{Clock: clk, HashParams: secret.FastParams()})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rt.Public)
	t.Cleanup(srv.Close)
	return &env{cfg: cfg, rt: rt, mint: srv, clk: clk}
}

func TestClientCredentialsBasicAndScopes(t *testing.T) {
	e := setup(t)
	tok := mustTokenBasic(t, e, "orders-reader", "orders-reader-secret", "orders:read")
	v := mustVerifier(t, e)
	claims, err := v.Verify(t.Context(), tok)
	if err != nil {
		t.Fatal(err)
	}
	if claims.ClientID != "orders-reader" || claims.Scope != "orders:read" {
		t.Fatalf("claims=%+v", claims)
	}
	if claims.Issuer != e.cfg.Servers[0].Issuer {
		t.Fatalf("iss=%s", claims.Issuer)
	}
}

func TestRoleTokenOmitsRolesOnScopeOnlyClient(t *testing.T) {
	e := setup(t)
	tok := mustTokenBasic(t, e, "orders-reader", "orders-reader-secret", "orders:read")
	v := mustVerifier(t, e)
	claims, err := v.Verify(t.Context(), tok)
	if err != nil {
		t.Fatal(err)
	}
	if len(claims.Roles) != 0 {
		t.Fatalf("scope-only token roles=%v", claims.Roles)
	}
}

func TestRoleClientMintsRolesAndScopes(t *testing.T) {
	e := setupRoles(t)
	status, body := postTokenBasic(t, e, "store-viewer", "store-viewer-secret", "")
	if status != 200 {
		t.Fatalf("status=%d %s", status, body)
	}
	var doc struct {
		AccessToken string `json:"access_token"`
		Scope       string `json:"scope"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Scope != "orders:read inventory:read" {
		t.Fatalf("scope=%s", doc.Scope)
	}
	v := mustVerifier(t, e)
	claims, err := v.Verify(t.Context(), doc.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Scope != "orders:read inventory:read" || len(claims.Roles) != 1 || claims.Roles[0] != "viewer" {
		t.Fatalf("claims=%+v", claims)
	}

	status, body = postTokenBasic(t, e, "store-viewer", "store-viewer-secret", "orders:write")
	if status != 400 || !strings.Contains(body, "invalid_scope") {
		t.Fatalf("escalation status=%d body=%s", status, body)
	}
}

func TestNegativeTokenEndpoint(t *testing.T) {
	e := setup(t)
	tests := []struct {
		name   string
		id     string
		secret string
		scope  string
		status int
		code   string
	}{
		{name: "bad secret", id: "orders-reader", secret: "nope", scope: "orders:read", status: 401, code: "invalid_client"},
		{name: "unknown client", id: "missing", secret: "orders-reader-secret", scope: "orders:read", status: 401, code: "invalid_client"},
		{name: "scope escalation", id: "orders-reader", secret: "orders-reader-secret", scope: "orders:write", status: 400, code: "invalid_scope"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, body := postTokenBasic(t, e, tt.id, tt.secret, tt.scope)
			if status != tt.status {
				t.Fatalf("status=%d body=%s", status, body)
			}
			if !strings.Contains(body, tt.code) {
				t.Fatalf("body=%s want %s", body, tt.code)
			}
		})
	}
}

func TestClientSecretPost(t *testing.T) {
	e := setup(t)
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"scope":         {"orders:write"},
		"client_id":     {"orders-writer"},
		"client_secret": {"orders-writer-secret"},
	}
	resp, err := http.Post(e.mint.URL+"/oauth2/default/v1/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d %s", resp.StatusCode, b)
	}
}

func TestPrivateKeyJWTAndReplay(t *testing.T) {
	e := setup(t)
	assertion := signAssertion(t, e, "jti-1")
	tok := postAssertion(t, e, assertion, 200)
	if tok == "" {
		t.Fatal("expected token")
	}
	postAssertion(t, e, assertion, 401)
}

func TestIntrospectAndRevoke(t *testing.T) {
	e := setup(t)
	tok := mustTokenBasic(t, e, "orders-reader", "orders-reader-secret", "orders:read")
	if !introspectActive(t, e, tok) {
		t.Fatal("expected active")
	}
	form := url.Values{"token": {tok}}
	req, _ := http.NewRequest(http.MethodPost, e.mint.URL+"/oauth2/default/v1/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("orders-reader", "orders-reader-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("revoke status %d", resp.StatusCode)
	}
	if introspectActive(t, e, tok) {
		t.Fatal("revoked token must be inactive")
	}
}

func TestExpiredTokenRejected(t *testing.T) {
	e := setup(t)
	tok := mustTokenBasic(t, e, "orders-reader", "orders-reader-secret", "orders:read")
	e.clk.Advance(10 * time.Minute)
	v := mustVerifier(t, e)
	if _, err := v.Verify(t.Context(), tok); err == nil {
		t.Fatal("expected expired token to fail")
	}
}

func TestTokenRequiresFormContentType(t *testing.T) {
	e := setup(t)
	req, _ := http.NewRequest(http.MethodPost, e.mint.URL+"/oauth2/default/v1/token", strings.NewReader("grant_type=client_credentials"))
	req.SetBasicAuth("orders-reader", "orders-reader-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}

func TestIntrospectRequiresToken(t *testing.T) {
	e := setup(t)
	req, _ := http.NewRequest(http.MethodPost, e.mint.URL+"/oauth2/default/v1/introspect", strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("orders-reader", "orders-reader-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}

func TestMetadataAndJWKS(t *testing.T) {
	e := setup(t)
	resp, err := http.Get(e.mint.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("metadata status %d", resp.StatusCode)
	}
	var meta map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		t.Fatal(err)
	}
	if meta["issuer"] != e.cfg.Servers[0].Issuer {
		t.Fatalf("issuer=%v", meta["issuer"])
	}
	jwks, err := http.Get(e.mint.URL + "/oauth2/default/v1/keys")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = jwks.Body.Close() }()
	raw, _ := io.ReadAll(jwks.Body)
	if strings.Contains(string(raw), `"d"`) {
		t.Fatal("jwks must not include private exponent")
	}
}

func TestAdminRotateRequiresToken(t *testing.T) {
	e := setup(t)
	admin := httptest.NewServer(e.rt.Admin)
	t.Cleanup(admin.Close)
	resp, err := http.Post(admin.URL+"/admin/v1/servers/default/keys/rotate", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPost, admin.URL+"/admin/v1/servers/default/keys/rotate", nil)
	req.Header.Set("Authorization", "Bearer admin-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("rotate status=%d %s", resp.StatusCode, b)
	}
}

func mustVerifier(t *testing.T, e *env) *verify.Verifier {
	t.Helper()
	v, err := verify.New(verify.Config{
		Issuer:      e.cfg.Servers[0].Issuer,
		Audience:    e.cfg.Servers[0].Audience,
		JWKSURL:     e.mint.URL + "/oauth2/default/v1/keys",
		AllowedAlgs: []string{"ES256"},
		Now:         e.clk.Now,
		HTTPClient:  e.mint.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mustTokenBasic(t *testing.T, e *env, id, secret, scope string) string {
	t.Helper()
	status, body := postTokenBasic(t, e, id, secret, scope)
	if status != 200 {
		t.Fatalf("token status=%d %s", status, body)
	}
	var doc struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.AccessToken
}

func postTokenBasic(t *testing.T, e *env, id, secret, scope string) (int, string) {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}
	req, _ := http.NewRequest(http.MethodPost, e.mint.URL+"/oauth2/default/v1/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(id, secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func signAssertion(t *testing.T, e *env, jti string) string {
	t.Helper()
	now := e.clk.Now()
	claims := jwt.RegisteredClaims{
		Issuer:    "orders-svc",
		Subject:   "orders-svc",
		Audience:  jwt.ClaimStrings{"http://mint.test/oauth2/default/v1/token"},
		ExpiresAt: jwt.NewNumericDate(now.Add(2 * time.Minute)),
		IssuedAt:  jwt.NewNumericDate(now),
		ID:        jti,
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	raw, err := tok.SignedString(e.svcKey)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func postAssertion(t *testing.T, e *env, assertion string, want int) string {
	t.Helper()
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_id":             {"orders-svc"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion},
		"scope":                 {"orders:read"},
	}
	resp, err := http.Post(e.mint.URL+"/oauth2/default/v1/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("assertion status=%d want %d body=%s", resp.StatusCode, want, b)
	}
	if want != 200 {
		return ""
	}
	var doc struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(b, &doc)
	return doc.AccessToken
}

func introspectActive(t *testing.T, e *env, tok string) bool {
	t.Helper()
	form := url.Values{"token": {tok}}
	req, _ := http.NewRequest(http.MethodPost, e.mint.URL+"/oauth2/default/v1/introspect", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("orders-reader", "orders-reader-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var doc struct {
		Active bool `json:"active"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return doc.Active
}
