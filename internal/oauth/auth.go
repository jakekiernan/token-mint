package oauth

import (
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/jakekiernan/token-mint/internal/config"
	"github.com/jakekiernan/token-mint/internal/keys"
	"github.com/jakekiernan/token-mint/internal/secret"
)

const assertionTypeJWT = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

func (s *AS) authenticateClient(r *http.Request, form url.Values) (*config.Client, error) {
	basicID, basicSecret, hasBasic := parseBasic(r)
	postID := form.Get("client_id")
	postSecret := form.Get("client_secret")
	assertionType := form.Get("client_assertion_type")
	assertion := form.Get("client_assertion")

	methods := 0
	if hasBasic {
		methods++
	}
	if postSecret != "" {
		methods++
	}
	if assertion != "" || assertionType != "" {
		methods++
	}
	if methods != 1 {
		return nil, errInvalidClient
	}

	switch {
	case hasBasic:
		client := s.server.ClientByID(basicID)
		if client == nil || !client.AllowsAuth(config.AuthBasic) {
			secret.DummyVerify(basicSecret, s.hashParams)
			return nil, errInvalidClient
		}
		if !secret.Verify(basicSecret, client.ClientSecretHash) {
			return nil, errInvalidClient
		}
		return client, nil
	case postSecret != "":
		client := s.server.ClientByID(postID)
		if client == nil || !client.AllowsAuth(config.AuthPost) {
			secret.DummyVerify(postSecret, s.hashParams)
			return nil, errInvalidClient
		}
		if !secret.Verify(postSecret, client.ClientSecretHash) {
			return nil, errInvalidClient
		}
		return client, nil
	default:
		if assertionType != assertionTypeJWT || assertion == "" {
			return nil, errInvalidClient
		}
		clientID := postID
		if clientID == "" {
			clientID = unverifiedSubject(assertion)
		}
		client := s.server.ClientByID(clientID)
		if client == nil || !client.AllowsAuth(config.AuthPrivateKeyJWT) {
			return nil, errInvalidClient
		}
		if err := s.verifyAssertion(r.Context(), client, assertion); err != nil {
			return nil, errInvalidClient
		}
		return client, nil
	}
}

func (s *AS) verifyAssertion(ctx context.Context, client *config.Client, assertion string) error {
	kid, err := assertionKID(assertion)
	if err != nil {
		return err
	}
	pub, err := s.clientPublicKey(ctx, client, kid)
	if err != nil {
		return err
	}
	now := s.clock.Now()
	// RFC 7523 / OIDC: aud identifies this authorization server. Bind it to
	// the token endpoint so an assertion minted for another AS cannot be reused.
	claims, err := parseAssertion(assertion, pub, client.AssertionAlg, client.ID, []string{s.tokenEndpoint()}, now)
	if err != nil {
		return err
	}
	until := claims.ExpiresAt.Add(assertionLeeway)
	if !s.replay.Remember(client.ID+"|"+claims.ID, until) {
		return fmt.Errorf("assertion replay")
	}
	return nil
}

func (s *AS) clientPublicKey(ctx context.Context, client *config.Client, kid string) (crypto.PublicKey, error) {
	if client.JWKSJSON != "" {
		pub, err := selectJWKSPublic([]byte(client.JWKSJSON), client.AssertionAlg, kid)
		if err == nil {
			return pub, nil
		}
		if client.JWKSURI == "" && client.PublicKeyPEM == "" {
			return nil, err
		}
	}
	if client.JWKSURI != "" {
		raw, err := s.jwks.Fetch(ctx, client.JWKSURI, false)
		if err != nil {
			return nil, err
		}
		pub, err := selectJWKSPublic(raw, client.AssertionAlg, kid)
		if err == nil {
			return pub, nil
		}
		// A rotated client key may not be in the cached set yet.
		raw, err = s.jwks.Fetch(ctx, client.JWKSURI, true)
		if err != nil {
			return nil, err
		}
		pub, err = selectJWKSPublic(raw, client.AssertionAlg, kid)
		if err == nil {
			return pub, nil
		}
		if client.PublicKeyPEM == "" {
			return nil, err
		}
	}
	if client.PublicKeyPEM != "" {
		pub, alg, err := keys.ParsePublicPEM([]byte(client.PublicKeyPEM))
		if err != nil {
			return nil, err
		}
		if alg != client.AssertionAlg {
			return nil, fmt.Errorf("public key alg mismatch")
		}
		return pub, nil
	}
	return nil, fmt.Errorf("no client verification key")
}

func selectJWKSPublic(raw []byte, alg, kid string) (crypto.PublicKey, error) {
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Keys) == 0 {
		return nil, fmt.Errorf("empty jwks")
	}
	var matched []map[string]any
	for _, jwk := range doc.Keys {
		use, _ := jwk["use"].(string)
		if use != "" && use != "sig" {
			continue
		}
		jwkAlg, _ := jwk["alg"].(string)
		if jwkAlg != "" && jwkAlg != alg {
			continue
		}
		jwkKID, _ := jwk["kid"].(string)
		if kid != "" && jwkKID != kid {
			continue
		}
		matched = append(matched, jwk)
	}
	if kid == "" && len(matched) != 1 {
		return nil, fmt.Errorf("jwks kid required")
	}
	if len(matched) == 0 {
		return nil, fmt.Errorf("no matching jwk")
	}
	return jwkToPublic(matched[0], alg)
}

func assertionKID(raw string) (string, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("malformed assertion")
	}
	hdr, err := decodeSegment(parts[0])
	if err != nil {
		return "", err
	}
	var h struct {
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(hdr, &h); err != nil {
		return "", err
	}
	return h.KID, nil
}

func parseBasic(r *http.Request) (string, string, bool) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", "", false
	}
	if !strings.HasPrefix(strings.ToLower(h), "basic ") {
		return "", "", false
	}
	user, pass, ok := r.BasicAuth()
	if !ok {
		return "", "", false
	}
	id, err1 := url.QueryUnescape(user)
	secretVal, err2 := url.QueryUnescape(pass)
	if err1 != nil || err2 != nil {
		return "", "", false
	}
	return id, secretVal, true
}

func unverifiedSubject(raw string) string {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := decodeSegment(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Sub string `json:"sub"`
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return ""
	}
	if claims.Sub != "" {
		return claims.Sub
	}
	return claims.Iss
}
