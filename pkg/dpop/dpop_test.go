package dpop_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"testing"
	"time"

	"github.com/jakekiernan/token-mint/pkg/dpop"
)

func TestVerifyAcceptsBoundProof(t *testing.T) {
	key := mustKey(t)
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	htu := "http://mint.test/oauth2/default/v1/token"
	raw, err := dpop.Sign(key, "POST", htu, "jti-1", "n1", "", now)
	if err != nil {
		t.Fatal(err)
	}
	p, err := dpop.Verify(raw, dpop.Check{
		Method: "POST", HTU: htu, Nonce: "n1", RequireNonce: true, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.JTI != "jti-1" || p.JKT == "" {
		t.Fatalf("proof=%+v", p)
	}
}

func TestVerifyRejectsHTMHTUIATAndATH(t *testing.T) {
	key := mustKey(t)
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	htu := "http://api.test/v1/orders"
	tok := "access-token"
	ath := dpop.AccessTokenHash(tok)

	good, err := dpop.Sign(key, "GET", htu, "jti-ok", "n1", ath, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dpop.Verify(good, dpop.Check{
		Method: "GET", HTU: htu, AccessToken: tok, Nonce: "n1", RequireNonce: true, Now: now,
	}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		raw  string
		chk  dpop.Check
	}{
		{name: "htm", raw: mustSign(t, key, "POST", htu, "jti-htm", "n1", ath, now), chk: dpop.Check{Method: "GET", HTU: htu, AccessToken: tok, Nonce: "n1", RequireNonce: true, Now: now}},
		{name: "htu", raw: mustSign(t, key, "GET", "http://api.test/v1/other", "jti-htu", "n1", ath, now), chk: dpop.Check{Method: "GET", HTU: htu, AccessToken: tok, Nonce: "n1", RequireNonce: true, Now: now}},
		{name: "iat old", raw: mustSign(t, key, "GET", htu, "jti-old", "n1", ath, now.Add(-5*time.Minute)), chk: dpop.Check{Method: "GET", HTU: htu, AccessToken: tok, Nonce: "n1", RequireNonce: true, Now: now}},
		{name: "ath", raw: mustSign(t, key, "GET", htu, "jti-ath", "n1", dpop.AccessTokenHash("other"), now), chk: dpop.Check{Method: "GET", HTU: htu, AccessToken: tok, Nonce: "n1", RequireNonce: true, Now: now}},
		{name: "nonce", raw: mustSign(t, key, "GET", htu, "jti-nonce", "", ath, now), chk: dpop.Check{Method: "GET", HTU: htu, AccessToken: tok, Nonce: "n1", RequireNonce: true, Now: now}},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := dpop.Verify(tt.raw, tt.chk); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestReplayCache(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	c := dpop.NewReplayCache(func() time.Time { return now })
	until := now.Add(time.Minute)
	if !c.Remember("jkt", "jti", until) {
		t.Fatal("first use")
	}
	if c.Remember("jkt", "jti", until) {
		t.Fatal("replay accepted")
	}
}

func TestHeaderValueRejectsMultiple(t *testing.T) {
	h := make(http.Header)
	h.Add(dpop.Header, "a")
	h.Add(dpop.Header, "b")
	if _, err := dpop.HeaderValue(h); err == nil {
		t.Fatal("accepted multiple proofs")
	}
}

func TestCanonicalHTUStripsQuery(t *testing.T) {
	got, err := dpop.CanonicalHTU("HTTP://API.TEST:80/v1/orders?x=1#f")
	if err != nil {
		t.Fatal(err)
	}
	if got != "http://api.test/v1/orders" {
		t.Fatalf("htu=%s", got)
	}
}

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func mustSign(t *testing.T, key *ecdsa.PrivateKey, htm, htu, jti, nonce, ath string, iat time.Time) string {
	t.Helper()
	raw, err := dpop.Sign(key, htm, htu, jti, nonce, ath, iat)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
