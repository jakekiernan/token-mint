package verify_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jakekiernan/token-mint/pkg/verify"
)

func TestVerifierRejectsUnsafeTokens(t *testing.T) {
	good, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{ecJWK("kid-good", &good.PublicKey)},
		})
	}))
	t.Cleanup(jwks.Close)

	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	v, err := verify.New(verify.Config{
		Issuer:      "http://mint.test/oauth2/default",
		Audience:    "api://orders",
		JWKSURL:     jwks.URL,
		AllowedAlgs: []string{"ES256"},
		Now:         func() time.Time { return now },
		HTTPClient:  jwks.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}

	valid := signES256(t, good, "kid-good", now, "api://orders", "http://mint.test/oauth2/default")
	if _, err := v.Verify(t.Context(), valid); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}

	tests := []struct {
		name  string
		token string
	}{
		{name: "alg none", token: unsignedNone(t, now)},
		{name: "hs256 confusion", token: signHS256(t, now)},
		{name: "wrong audience", token: signES256(t, good, "kid-good", now, "api://other", "http://mint.test/oauth2/default")},
		{name: "wrong issuer", token: signES256(t, good, "kid-good", now, "api://orders", "http://evil.test/oauth2/default")},
		{name: "expired", token: signES256Exp(t, good, "kid-good", now.Add(-2*time.Minute), now.Add(-time.Minute), "api://orders", "http://mint.test/oauth2/default")},
		{name: "wrong key", token: signES256(t, other, "kid-good", now, "api://orders", "http://mint.test/oauth2/default")},
		{name: "unknown kid", token: signES256(t, good, "kid-other", now, "api://orders", "http://mint.test/oauth2/default")},
		{name: "tampered payload", token: tamper(valid)},
		{name: "typ jwt", token: signES256Typ(t, good, "kid-good", now, "JWT")},
		{name: "missing typ", token: signES256Typ(t, good, "kid-good", now, "")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := v.Verify(t.Context(), tt.token); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestRequireScopes(t *testing.T) {
	good, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{ecJWK("kid-good", &good.PublicKey)},
		})
	}))
	t.Cleanup(jwks.Close)
	now := time.Now()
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
	h := v.RequireScopes("orders:write")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	tok := signES256Scope(t, good, "kid-good", now, "orders:read")
	req := httptest.NewRequest(http.MethodPost, "/v1/orders", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status=%d want 403", rr.Code)
	}
}

func TestRequireRoles(t *testing.T) {
	good, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{ecJWK("kid-good", &good.PublicKey)},
		})
	}))
	t.Cleanup(jwks.Close)
	now := time.Now()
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
	h := v.RequireRoles("admin")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	admin := signES256Roles(t, good, "kid-good", now, "users:admin", []string{"admin"})
	req := httptest.NewRequest(http.MethodGet, "/v1/admin/users", nil)
	req.Header.Set("Authorization", "Bearer "+admin)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("admin status=%d", rr.Code)
	}

	viewer := signES256Roles(t, good, "kid-good", now, "orders:read", []string{"viewer"})
	req = httptest.NewRequest(http.MethodGet, "/v1/admin/users", nil)
	req.Header.Set("Authorization", "Bearer "+viewer)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("viewer status=%d want 403", rr.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/v1/admin/users", nil)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status=%d want 401", rr.Code)
	}
}

func TestMiddlewareRejectsMissingBearer(t *testing.T) {
	v, err := verify.New(verify.Config{
		Issuer:   "http://mint.test/oauth2/default",
		Audience: "api://orders",
		JWKSURL:  "http://127.0.0.1:1/keys",
	})
	if err != nil {
		t.Fatal(err)
	}
	h := v.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("handler should not run")
	}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/orders", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d", rr.Code)
	}
}

func TestRejectRemoteHTTPJWKS(t *testing.T) {
	_, err := verify.New(verify.Config{
		Issuer:   "https://mint.example/oauth2/default",
		Audience: "api://orders",
		JWKSURL:  "http://keys.example/jwks",
	})
	if err == nil {
		t.Fatal("expected remote http JWKS to be rejected")
	}
}

type tokenClaims struct {
	jwt.RegisteredClaims
	ClientID string   `json:"client_id"`
	Scope    string   `json:"scope"`
	Roles    []string `json:"roles,omitempty"`
}

func signES256(t *testing.T, key *ecdsa.PrivateKey, kid string, now time.Time, aud, iss string) string {
	t.Helper()
	return signES256Exp(t, key, kid, now, now.Add(5*time.Minute), aud, iss)
}

func signES256Scope(t *testing.T, key *ecdsa.PrivateKey, kid string, now time.Time, scope string) string {
	t.Helper()
	return signES256Roles(t, key, kid, now, scope, nil)
}

func signES256Roles(t *testing.T, key *ecdsa.PrivateKey, kid string, now time.Time, scope string, roles []string) string {
	t.Helper()
	claims := baseClaims(now, now.Add(5*time.Minute), "api://orders", "http://mint.test/oauth2/default", scope)
	claims.Roles = roles
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["typ"] = "at+jwt"
	tok.Header["kid"] = kid
	raw, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signES256Typ(t *testing.T, key *ecdsa.PrivateKey, kid string, now time.Time, typ string) string {
	t.Helper()
	claims := baseClaims(now, now.Add(5*time.Minute), "api://orders", "http://mint.test/oauth2/default", "orders:read")
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	if typ != "" {
		tok.Header["typ"] = typ
	} else {
		delete(tok.Header, "typ")
	}
	tok.Header["kid"] = kid
	raw, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signES256Exp(t *testing.T, key *ecdsa.PrivateKey, kid string, iat, exp time.Time, aud, iss string) string {
	t.Helper()
	claims := baseClaims(iat, exp, aud, iss, "orders:read")
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["typ"] = "at+jwt"
	tok.Header["kid"] = kid
	raw, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signHS256(t *testing.T, now time.Time) string {
	t.Helper()
	claims := baseClaims(now, now.Add(5*time.Minute), "api://orders", "http://mint.test/oauth2/default", "orders:read")
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tok.Header["typ"] = "at+jwt"
	tok.Header["kid"] = "kid-good"
	raw, err := tok.SignedString([]byte("not-a-real-hmac-secret"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func unsignedNone(t *testing.T, now time.Time) string {
	t.Helper()
	claims := baseClaims(now, now.Add(5*time.Minute), "api://orders", "http://mint.test/oauth2/default", "orders:read")
	tok := jwt.NewWithClaims(jwt.SigningMethodNone, claims)
	tok.Header["typ"] = "at+jwt"
	tok.Header["kid"] = "kid-good"
	raw, err := tok.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func baseClaims(iat, exp time.Time, aud, iss, scope string) tokenClaims {
	return tokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    iss,
			Subject:   "orders-reader",
			Audience:  jwt.ClaimStrings{aud},
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(iat),
			NotBefore: jwt.NewNumericDate(iat),
			ID:        "jti-1",
		},
		ClientID: "orders-reader",
		Scope:    scope,
	}
}

func tamper(raw string) string {
	b := []byte(raw)
	if len(b) < 10 {
		return raw + "x"
	}
	b[len(b)/2] ^= 0x01
	return string(b)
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
