package verify

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/jakekiernan/token-mint/pkg/dpop"
)

type ctxKey struct{}

func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(ctxKey{}).(*Claims)
	return c, ok
}

func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, scheme, ok := accessToken(r.Header.Get("Authorization"))
		if !ok {
			v.unauthorized(w, false)
			return
		}
		claims, err := v.Verify(r.Context(), raw)
		if err != nil {
			v.unauthorized(w, scheme == dpop.TokenType)
			return
		}
		if claims.JKT != "" {
			if scheme != dpop.TokenType {
				v.unauthorized(w, true)
				return
			}
			if err := v.checkDPoP(r, claims, raw); err != nil {
				if errors.Is(err, dpop.ErrUseNonce) {
					v.dpopNonceChallenge(w)
					return
				}
				v.unauthorized(w, true)
				return
			}
		} else if scheme != "Bearer" {
			v.unauthorized(w, false)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, claims)))
	})
}

func (v *Verifier) checkDPoP(r *http.Request, claims *Claims, accessToken string) error {
	raw, err := dpop.HeaderValue(r.Header)
	if err != nil {
		return err
	}
	proof, err := dpop.Verify(raw, dpop.Check{
		Method:      r.Method,
		HTU:         dpop.RequestHTU(r),
		AccessToken: accessToken,
		Now:         v.cfg.Now(),
		Skew:        v.cfg.ClockSkew,
	})
	if err != nil {
		return err
	}
	if proof.JKT != claims.JKT {
		return errors.New("dpop jkt mismatch")
	}
	if v.requireDPoPNonce() && !v.nonces.Check(proof.Nonce) {
		return dpop.ErrUseNonce
	}
	if !v.replay.Remember(proof.JKT, proof.JTI, dpop.ProofUntil(proof.IAT, v.cfg.ClockSkew)) {
		return errors.New("dpop proof replay")
	}
	return nil
}

func (v *Verifier) RequireScopes(scopes ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, _ := ClaimsFromContext(r.Context())
			if !HasAll(claims, scopes...) {
				w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"insufficient_scope"}`))
				return
			}
			next.ServeHTTP(w, r)
		}))
	}
}

func (v *Verifier) RequireRoles(roles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, _ := ClaimsFromContext(r.Context())
			if !HasAnyRole(claims, roles...) {
				forbiddenRole(w)
				return
			}
			next.ServeHTTP(w, r)
		}))
	}
}

func forbiddenRole(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_role"`)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`{"error":"insufficient_role"}`))
}

func accessToken(h string) (string, string, bool) {
	if tok, ok := schemeToken(h, "Bearer "); ok {
		return tok, "Bearer", true
	}
	if tok, ok := schemeToken(h, "DPoP "); ok {
		return tok, dpop.TokenType, true
	}
	return "", "", false
}

func schemeToken(h, prefix string) (string, bool) {
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", false
	}
	tok := strings.TrimSpace(h[len(prefix):])
	return tok, tok != ""
}

func (v *Verifier) unauthorized(w http.ResponseWriter, dpopBound bool) {
	challenge := `Bearer error="invalid_token"`
	if dpopBound {
		challenge = `DPoP error="invalid_token", algs="ES256 RS256"`
	}
	if v.cfg.ResourceMetadataURL != "" {
		challenge += `, resource_metadata="` + v.cfg.ResourceMetadataURL + `"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"invalid_token"}`))
}

func (v *Verifier) dpopNonceChallenge(w http.ResponseWriter) {
	w.Header().Set(dpop.NonceHeader, v.nonces.Issue())
	challenge := `DPoP error="use_dpop_nonce", algs="ES256 RS256"`
	if v.cfg.ResourceMetadataURL != "" {
		challenge += `, resource_metadata="` + v.cfg.ResourceMetadataURL + `"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"use_dpop_nonce"}`))
}
