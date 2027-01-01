package verify_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jakekiernan/token-mint/pkg/dpop"
	"github.com/jakekiernan/token-mint/pkg/verify"
)

func TestDPoPMiddlewareAcceptsBoundRequest(t *testing.T) {
	apiKey, dpopKey, _, h := dpopFixture(t)
	tok := signDPoPAccess(t, apiKey, dpopKey)
	proof, nonce := resourceProof(t, h, dpopKey, tok, "GET", "http://example.com/v1/orders", "jti-ok")
	req := httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
	req.Header.Set("Authorization", "DPoP "+tok)
	req.Header.Set("DPoP", proof)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("status=%d nonce=%s body=%s", rr.Code, nonce, rr.Body.String())
	}
}

func TestDPoPMiddlewareRejectsReplayMismatchATHAndBearer(t *testing.T) {
	apiKey, dpopKey, _, h := dpopFixture(t)
	tok := signDPoPAccess(t, apiKey, dpopKey)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
	req.Header.Set("Authorization", "DPoP "+tok)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("missing proof status=%d", rr.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("bearer presentation status=%d", rr.Code)
	}

	proof, _ := signedResourceProof(t, other, tok, "GET", "http://example.com/v1/orders", "jti-mismatch", "")
	req = httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
	req.Header.Set("Authorization", "DPoP "+tok)
	req.Header.Set("DPoP", proof)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("jkt mismatch status=%d", rr.Code)
	}

	badATH, _ := signedResourceProof(t, dpopKey, "other-token", "GET", "http://example.com/v1/orders", "jti-ath", "")
	req = httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
	req.Header.Set("Authorization", "DPoP "+tok)
	req.Header.Set("DPoP", badATH)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("ath status=%d", rr.Code)
	}
}

func TestDPoPMiddlewareNonceAndReplay(t *testing.T) {
	apiKey, dpopKey, _, h := dpopFixture(t)
	tok := signDPoPAccess(t, apiKey, dpopKey)

	proof, _ := signedResourceProof(t, dpopKey, tok, "GET", "http://example.com/v1/orders", "jti-nonce", "")
	req := httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
	req.Header.Set("Authorization", "DPoP "+tok)
	req.Header.Set("DPoP", proof)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("nonce challenge status=%d", rr.Code)
	}
	if rr.Header().Get("DPoP-Nonce") == "" || rr.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("expected DPoP-Nonce challenge")
	}
	if got := rr.Header().Get("WWW-Authenticate"); !strings.Contains(got, `error="use_dpop_nonce"`) {
		t.Fatalf("www-authenticate=%s", got)
	}

	nonce := rr.Header().Get("DPoP-Nonce")
	proof, err := dpop.Sign(dpopKey, "GET", "http://example.com/v1/orders", "jti-replay", nonce, dpop.AccessTokenHash(tok), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
	req.Header.Set("Authorization", "DPoP "+tok)
	req.Header.Set("DPoP", proof)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("accepted status=%d body=%s", rr.Code, rr.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
	req.Header.Set("Authorization", "DPoP "+tok)
	req.Header.Set("DPoP", proof)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("replay status=%d", rr.Code)
	}
}

func TestDPoPMiddlewareRejectsHTMHTUAndIAT(t *testing.T) {
	apiKey, dpopKey, _, h := dpopFixture(t)
	tok := signDPoPAccess(t, apiKey, dpopKey)
	_, nonce := resourceProof(t, h, dpopKey, tok, "GET", "http://example.com/v1/orders", "jti-setup")

	cases := []struct {
		name  string
		proof string
	}{
		{name: "htm", proof: mustProof(t, dpopKey, "POST", "http://example.com/v1/orders", "jti-htm", nonce, tok, time.Now())},
		{name: "htu", proof: mustProof(t, dpopKey, "GET", "http://example.com/v1/other", "jti-htu", nonce, tok, time.Now())},
		{name: "iat", proof: mustProof(t, dpopKey, "GET", "http://example.com/v1/orders", "jti-iat", nonce, tok, time.Now().Add(-5*time.Minute))},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
			req.Header.Set("Authorization", "DPoP "+tok)
			req.Header.Set("DPoP", tt.proof)
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("status=%d", rr.Code)
			}
		})
	}
}

func mustProof(t *testing.T, key *ecdsa.PrivateKey, method, htu, jti, nonce, tok string, iat time.Time) string {
	t.Helper()
	proof, err := dpop.Sign(key, method, htu, jti, nonce, dpop.AccessTokenHash(tok), iat)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func TestBearerStillAccepted(t *testing.T) {
	apiKey, _, _, h := dpopFixture(t)
	tok := signES256Scope(t, apiKey, "kid-good", time.Now(), "orders:read")
	req := httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("bearer status=%d", rr.Code)
	}
}

func dpopFixture(t *testing.T) (*ecdsa.PrivateKey, *ecdsa.PrivateKey, *verify.Verifier, http.Handler) {
	t.Helper()
	apiKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dpopKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{ecJWK("kid-good", &apiKey.PublicKey)},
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
	h := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	return apiKey, dpopKey, v, h
}

func signDPoPAccess(t *testing.T, apiKey, dpopKey *ecdsa.PrivateKey) string {
	t.Helper()
	jwk, _, err := dpop.PublicJWK(&dpopKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	jkt, err := dpop.Thumbprint(jwk)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims := baseClaims(now, now.Add(5*time.Minute), "api://orders", "http://mint.test/oauth2/default", "orders:read")
	type bound struct {
		tokenClaims
		Cnf map[string]string `json:"cnf"`
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, bound{tokenClaims: claims, Cnf: map[string]string{"jkt": jkt}})
	tok.Header["typ"] = "at+jwt"
	tok.Header["kid"] = "kid-good"
	raw, err := tok.SignedString(apiKey)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func resourceProof(t *testing.T, h http.Handler, key *ecdsa.PrivateKey, tok, method, htu, jti string) (string, string) {
	t.Helper()
	proof, _ := signedResourceProof(t, key, tok, method, htu, jti+"-challenge", "")
	req := httptest.NewRequest(method, "/v1/orders", nil)
	req.Header.Set("Authorization", "DPoP "+tok)
	req.Header.Set("DPoP", proof)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	nonce := rr.Header().Get("DPoP-Nonce")
	if nonce == "" {
		t.Fatalf("missing nonce status=%d", rr.Code)
	}
	proof, err := dpop.Sign(key, method, htu, jti, nonce, dpop.AccessTokenHash(tok), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return proof, nonce
}

func signedResourceProof(t *testing.T, key *ecdsa.PrivateKey, tok, method, htu, jti, nonce string) (string, string) {
	t.Helper()
	proof, err := dpop.Sign(key, method, htu, jti, nonce, dpop.AccessTokenHash(tok), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return proof, nonce
}
