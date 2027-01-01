package oauth

import (
	"crypto"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jakekiernan/token-mint/internal/keys"
)

const tokenType = "at+jwt"

const assertionLeeway = 30 * time.Second

// AccessClaims is the RFC 9068 payload. sub is the client ID; there is no resource owner.
type AccessClaims struct {
	jwt.RegisteredClaims
	ClientID string        `json:"client_id"`
	Scope    string        `json:"scope"`
	Roles    []string      `json:"roles,omitempty"`
	Cnf      *Confirmation `json:"cnf,omitempty"`
}

// Confirmation is the RFC 7800 cnf claim. jkt is the RFC 7638 thumbprint of the DPoP key.
type Confirmation struct {
	JKT string `json:"jkt"`
}

func signAccessToken(key *keys.Key, claims AccessClaims) (string, error) {
	method, err := signingMethod(key.Alg)
	if err != nil {
		return "", err
	}
	tok := jwt.NewWithClaims(method, claims)
	tok.Header["typ"] = tokenType
	tok.Header["kid"] = key.KID
	return tok.SignedString(key.Signer)
}

func parseAccessToken(raw string, lookup func(kid string) *keys.Key, issuer, audience string, now time.Time, skew time.Duration) (*AccessClaims, error) {
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"ES256", "RS256"}),
		jwt.WithIssuer(issuer),
		jwt.WithAudience(audience),
		jwt.WithLeeway(skew),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(func() time.Time { return now }),
	)
	claims := &AccessClaims{}
	_, err := parser.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		typ, _ := t.Header["typ"].(string)
		if typ != tokenType && typ != "application/at+jwt" {
			return nil, fmt.Errorf("unexpected typ")
		}
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, fmt.Errorf("missing kid")
		}
		key := lookup(kid)
		if key == nil {
			return nil, fmt.Errorf("unknown kid")
		}
		if t.Method.Alg() != key.Alg {
			return nil, fmt.Errorf("alg does not match key")
		}
		return key.Public, nil
	})
	if err != nil {
		return nil, err
	}
	if claims.ClientID == "" || claims.ID == "" || claims.Subject == "" || claims.IssuedAt == nil {
		return nil, fmt.Errorf("missing required claims")
	}
	if claims.Subject != claims.ClientID {
		return nil, fmt.Errorf("sub must equal client_id")
	}
	return claims, nil
}

func signingMethod(alg string) (jwt.SigningMethod, error) {
	switch alg {
	case "ES256":
		return jwt.SigningMethodES256, nil
	case "RS256":
		return jwt.SigningMethodRS256, nil
	default:
		return nil, fmt.Errorf("unsupported alg")
	}
}

func parseAssertion(raw string, pub crypto.PublicKey, alg, clientID string, audiences []string, now time.Time) (*jwt.RegisteredClaims, error) {
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{alg}),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(func() time.Time { return now }),
		jwt.WithLeeway(assertionLeeway),
	)
	claims := &jwt.RegisteredClaims{}
	_, err := parser.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != alg {
			return nil, fmt.Errorf("unexpected assertion alg")
		}
		return pub, nil
	})
	if err != nil {
		return nil, err
	}
	if claims.Issuer != clientID || claims.Subject != clientID {
		return nil, fmt.Errorf("assertion iss/sub must equal client_id")
	}
	if claims.ID == "" {
		return nil, fmt.Errorf("assertion jti is required")
	}
	if claims.ExpiresAt == nil || claims.IssuedAt == nil {
		return nil, fmt.Errorf("assertion exp and iat are required")
	}
	if claims.ExpiresAt.Sub(claims.IssuedAt.Time) > 5*time.Minute+30*time.Second {
		return nil, fmt.Errorf("assertion lifetime too long")
	}
	if !audienceOK(claims.Audience, audiences) {
		return nil, fmt.Errorf("assertion audience mismatch")
	}
	return claims, nil
}

func audienceOK(got jwt.ClaimStrings, want []string) bool {
	for _, g := range got {
		for _, w := range want {
			if g == w {
				return true
			}
		}
	}
	return false
}
