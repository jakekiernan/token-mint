package oauth_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jakekiernan/token-mint/internal/clock"
	"github.com/jakekiernan/token-mint/internal/config"
	"github.com/jakekiernan/token-mint/internal/keys"
	"github.com/jakekiernan/token-mint/internal/mint"
	"github.com/jakekiernan/token-mint/internal/secret"
)

func TestPrivateKeyJWTRejectsBadAudExpAndMethod(t *testing.T) {
	e := setup(t)

	badAud := signAssertionClaims(t, e.svcKey, jwt.RegisteredClaims{
		Issuer:    "orders-svc",
		Subject:   "orders-svc",
		Audience:  jwt.ClaimStrings{"http://mint.test/oauth2/other/v1/token"},
		ExpiresAt: jwt.NewNumericDate(e.clk.Now().Add(2 * time.Minute)),
		IssuedAt:  jwt.NewNumericDate(e.clk.Now()),
		ID:        "jti-aud",
	})
	postAssertion(t, e, badAud, 401)

	expired := signAssertionClaims(t, e.svcKey, jwt.RegisteredClaims{
		Issuer:    "orders-svc",
		Subject:   "orders-svc",
		Audience:  jwt.ClaimStrings{"http://mint.test/oauth2/default/v1/token"},
		ExpiresAt: jwt.NewNumericDate(e.clk.Now().Add(-2 * time.Minute)),
		IssuedAt:  jwt.NewNumericDate(e.clk.Now().Add(-3 * time.Minute)),
		ID:        "jti-exp",
	})
	postAssertion(t, e, expired, 401)

	status, body := postTokenBasic(t, e, "orders-svc", "unused", "orders:read")
	if status != 401 || !strings.Contains(body, "invalid_client") {
		t.Fatalf("secret on jwt client status=%d body=%s", status, body)
	}

	assertion := signAssertion(t, e, "jti-secret-client")
	form := "grant_type=client_credentials&client_id=orders-reader&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion=" + assertion + "&scope=orders:read"
	resp, err := http.Post(e.mint.URL+"/oauth2/default/v1/token", "application/x-www-form-urlencoded", strings.NewReader(form))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("assertion on secret client status=%d", resp.StatusCode)
	}
}

func TestPrivateKeyJWTStaticJWKSAndURI(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwksJSON := mustJWKS(t, "svc-1", &priv.PublicKey)
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(jwksJSON))
	}))
	t.Cleanup(jwksSrv.Close)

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
			Scopes:         []config.Scope{{Name: "orders:read"}},
			Clients: []config.Client{
				{ID: "static-jwks", TokenEndpointAuthMethod: config.AuthPrivateKeyJWT, AssertionAlg: config.AlgES256, JWKSJSON: jwksJSON},
				{ID: "uri-jwks", TokenEndpointAuthMethod: config.AuthPrivateKeyJWT, AssertionAlg: config.AlgES256, JWKSURI: jwksSrv.URL},
				{
					ID:                       "dual",
					TokenEndpointAuthMethods: []string{config.AuthBasic, config.AuthPrivateKeyJWT},
					ClientSecret:             "dual-secret",
					AssertionAlg:             config.AlgES256,
					JWKSJSON:                 jwksJSON,
				},
			},
			Policies: []config.Policy{{
				Name:    "all",
				Clients: []string{"static-jwks", "uri-jwks", "dual"},
				Rules:   []config.Rule{{GrantTypes: []string{config.GrantClientCreds}, Scopes: []string{"orders:read"}}},
			}},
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
	e := &env{cfg: cfg, rt: rt, mint: srv, svcKey: priv, clk: clk}

	staticTok := postAssertionClient(t, e, "static-jwks", signAssertionFor(t, priv, clk, "static-jwks", "svc-1", "jti-static"), 200)
	if staticTok == "" {
		t.Fatal("static jwks")
	}
	uriTok := postAssertionClient(t, e, "uri-jwks", signAssertionFor(t, priv, clk, "uri-jwks", "svc-1", "jti-uri"), 200)
	if uriTok == "" {
		t.Fatal("jwks_uri")
	}

	status, body := postTokenBasic(t, e, "dual", "dual-secret", "orders:read")
	if status != 200 {
		t.Fatalf("dual secret status=%d %s", status, body)
	}
	if postAssertionClient(t, e, "dual", signAssertionFor(t, priv, clk, "dual", "svc-1", "jti-dual"), 200) == "" {
		t.Fatal("dual assertion")
	}
}

func TestIssuedTokenTypIsATJWT(t *testing.T) {
	e := setup(t)
	tok := mustTokenBasic(t, e, "orders-reader", "orders-reader-secret", "orders:read")
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("token=%s", tok)
	}
	hdr, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var h struct {
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(hdr, &h); err != nil {
		t.Fatal(err)
	}
	if h.Typ != "at+jwt" {
		t.Fatalf("typ=%s", h.Typ)
	}
}

func signAssertionClaims(t *testing.T, key *ecdsa.PrivateKey, claims jwt.RegisteredClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	raw, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signAssertionFor(t *testing.T, key *ecdsa.PrivateKey, clk *clock.Adjustable, clientID, kid, jti string) string {
	t.Helper()
	now := clk.Now()
	claims := jwt.RegisteredClaims{
		Issuer:    clientID,
		Subject:   clientID,
		Audience:  jwt.ClaimStrings{"http://mint.test/oauth2/default/v1/token"},
		ExpiresAt: jwt.NewNumericDate(now.Add(2 * time.Minute)),
		IssuedAt:  jwt.NewNumericDate(now),
		ID:        jti,
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["kid"] = kid
	raw, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func postAssertionClient(t *testing.T, e *env, clientID, assertion string, want int) string {
	t.Helper()
	form := "grant_type=client_credentials&client_id=" + clientID + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion=" + assertion + "&scope=orders:read"
	resp, err := http.Post(e.mint.URL+"/oauth2/default/v1/token", "application/x-www-form-urlencoded", strings.NewReader(form))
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

func mustJWKS(t *testing.T, kid string, pub *ecdsa.PublicKey) string {
	t.Helper()
	x, y, err := keys.P256XY(pub)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"keys": []map[string]any{{
			"kty": "EC",
			"kid": kid,
			"use": "sig",
			"alg": "ES256",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(x),
			"y":   base64.RawURLEncoding.EncodeToString(y),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
