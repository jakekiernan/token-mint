package oauth

import (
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
		if client == nil || client.TokenEndpointAuthMethod != config.AuthBasic {
			secret.DummyVerify(basicSecret, s.hashParams)
			return nil, errInvalidClient
		}
		if !secret.Verify(basicSecret, client.ClientSecretHash) {
			return nil, errInvalidClient
		}
		return client, nil
	case postSecret != "":
		client := s.server.ClientByID(postID)
		if client == nil || client.TokenEndpointAuthMethod != config.AuthPost {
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
		if client == nil || client.TokenEndpointAuthMethod != config.AuthPrivateKeyJWT {
			return nil, errInvalidClient
		}
		if err := s.verifyAssertion(client, assertion); err != nil {
			return nil, errInvalidClient
		}
		return client, nil
	}
}

func (s *AS) verifyAssertion(client *config.Client, assertion string) error {
	pub, err := clientPublicKey(client)
	if err != nil {
		return err
	}
	now := s.clock.Now()
	audiences := []string{s.tokenEndpoint(), s.server.Issuer}
	claims, err := parseAssertion(assertion, pub, client.AssertionAlg, client.ID, audiences, now)
	if err != nil {
		return err
	}
	if !s.replay.Remember(client.ID+"|"+claims.ID, claims.ExpiresAt.Time) {
		return fmt.Errorf("assertion replay")
	}
	return nil
}

func clientPublicKey(client *config.Client) (crypto.PublicKey, error) {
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
	return parseJWKSPublic(client.JWKSJSON, client.AssertionAlg)
}

func parseJWKSPublic(raw, alg string) (crypto.PublicKey, error) {
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, err
	}
	if len(doc.Keys) == 0 {
		return nil, fmt.Errorf("empty jwks")
	}
	return jwkToPublic(doc.Keys[0], alg)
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
