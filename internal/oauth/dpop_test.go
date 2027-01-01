package oauth_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jakekiernan/token-mint/pkg/dpop"
)

func TestDPoPTokenBound(t *testing.T) {
	e := setup(t)
	key := mustDPoPKey(t)
	tok, jkt := dpopToken(t, e, key)
	v := mustVerifier(t, e)
	claims, err := v.Verify(t.Context(), tok)
	if err != nil {
		t.Fatal(err)
	}
	if claims.JKT != jkt {
		t.Fatalf("jkt=%s want %s", claims.JKT, jkt)
	}
}

func TestDPoPRequiredAndBackCompat(t *testing.T) {
	e := setup(t)
	status, body := postTokenBasic(t, e, "orders-dpop", "orders-dpop-secret", "orders:read")
	if status != 400 || !strings.Contains(body, "invalid_dpop_proof") {
		t.Fatalf("missing proof status=%d body=%s", status, body)
	}
	if mustTokenBasic(t, e, "orders-reader", "orders-reader-secret", "orders:read") == "" {
		t.Fatal("bearer client must still mint")
	}
	if postAssertion(t, e, signAssertion(t, e, "jti-dpop-compat"), 200) == "" {
		t.Fatal("private_key_jwt must still mint")
	}
}

func TestDPoPRejectsHTMHTUAndReplay(t *testing.T) {
	e := setup(t)
	key := mustDPoPKey(t)
	htu := e.mint.URL + "/oauth2/default/v1/token"

	status, body, nonce := postDPoP(t, e, key, "jti-htm", "")
	if status != 400 || nonce == "" {
		t.Fatalf("challenge status=%d body=%s", status, body)
	}
	status, body, _ = postDPoPMethod(t, e, key, "GET", htu, "jti-htm-2", nonce)
	if status != 400 || !strings.Contains(body, "invalid_dpop_proof") {
		t.Fatalf("htm status=%d body=%s", status, body)
	}

	status, body, nonce = postDPoP(t, e, key, "jti-htu", "")
	if status != 400 {
		t.Fatalf("challenge status=%d body=%s", status, body)
	}
	status, body, _ = postDPoPMethod(t, e, key, "POST", "http://evil.test/token", "jti-htu-2", nonce)
	if status != 400 || !strings.Contains(body, "invalid_dpop_proof") {
		t.Fatalf("htu status=%d body=%s", status, body)
	}

	status, body, nonce = postDPoP(t, e, key, "jti-replay", "")
	if status != 400 {
		t.Fatalf("challenge status=%d body=%s", status, body)
	}
	proof, err := dpop.Sign(key, "POST", htu, "jti-replay-ok", nonce, "", e.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	status, body = postDPoPRaw(t, e, proof)
	if status != 200 {
		t.Fatalf("first use status=%d body=%s", status, body)
	}
	status, body = postDPoPRaw(t, e, proof)
	if status != 400 || !strings.Contains(body, "invalid_dpop_proof") {
		t.Fatalf("replay status=%d body=%s", status, body)
	}
}

func TestDPoPRejectsStaleIAT(t *testing.T) {
	e := setup(t)
	key := mustDPoPKey(t)
	htu := e.mint.URL + "/oauth2/default/v1/token"
	_, _, nonce := postDPoP(t, e, key, "jti-iat-challenge", "")
	proof, err := dpop.Sign(key, "POST", htu, "jti-iat", nonce, "", e.clk.Now().Add(-5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	status, body := postDPoPRaw(t, e, proof)
	if status != 400 || !strings.Contains(body, "invalid_dpop_proof") {
		t.Fatalf("iat status=%d body=%s", status, body)
	}
}

func TestDPoPNonceRequired(t *testing.T) {
	e := setup(t)
	key := mustDPoPKey(t)
	status, body, nonce := postDPoP(t, e, key, "jti-nonce", "")
	if status != 400 || nonce == "" || !strings.Contains(body, "use_dpop_nonce") {
		t.Fatalf("nonce challenge status=%d body=%s nonce=%s", status, body, nonce)
	}
}

func dpopToken(t *testing.T, e *env, key *ecdsa.PrivateKey) (string, string) {
	t.Helper()
	status, body, nonce := postDPoP(t, e, key, "jti-nonce", "")
	if status != 400 || nonce == "" || !strings.Contains(body, "use_dpop_nonce") {
		t.Fatalf("nonce challenge status=%d body=%s nonce=%s", status, body, nonce)
	}
	proof, err := dpop.Sign(key, "POST", e.mint.URL+"/oauth2/default/v1/token", "jti-token", nonce, "", e.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	status, body = postDPoPRaw(t, e, proof)
	if status != 200 {
		t.Fatalf("dpop token status=%d body=%s", status, body)
	}
	var doc struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.TokenType != "DPoP" || doc.AccessToken == "" {
		t.Fatalf("token response=%s", body)
	}
	jwk, _, err := dpop.PublicJWK(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	jkt, err := dpop.Thumbprint(jwk)
	if err != nil {
		t.Fatal(err)
	}
	return doc.AccessToken, jkt
}

func postDPoP(t *testing.T, e *env, key *ecdsa.PrivateKey, jti, nonce string) (int, string, string) {
	t.Helper()
	return postDPoPMethod(t, e, key, "POST", e.mint.URL+"/oauth2/default/v1/token", jti, nonce)
}

func postDPoPMethod(t *testing.T, e *env, key *ecdsa.PrivateKey, method, htu, jti, nonce string) (int, string, string) {
	t.Helper()
	proof, err := dpop.Sign(key, method, htu, jti, nonce, "", e.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	return postDPoPRawNonce(t, e, proof)
}

func postDPoPRaw(t *testing.T, e *env, proof string) (int, string) {
	t.Helper()
	status, body, _ := postDPoPRawNonce(t, e, proof)
	return status, body
}

func postDPoPRawNonce(t *testing.T, e *env, proof string) (int, string, string) {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"orders:read"}}
	req, _ := http.NewRequest(http.MethodPost, e.mint.URL+"/oauth2/default/v1/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", proof)
	req.SetBasicAuth("orders-dpop", "orders-dpop-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header.Get("DPoP-Nonce")
}

func mustDPoPKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
