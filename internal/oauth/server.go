package oauth

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jakekiernan/token-mint/internal/clock"
	"github.com/jakekiernan/token-mint/internal/config"
	"github.com/jakekiernan/token-mint/internal/keys"
	"github.com/jakekiernan/token-mint/internal/policy"
	"github.com/jakekiernan/token-mint/internal/secret"
	"github.com/jakekiernan/token-mint/pkg/dpop"
)

const maxBody = 64 << 10

var errInvalidClient = errors.New("invalid_client")

// AS is one authorization server: issuer, keys, revocation, and replay state.
type AS struct {
	server     *config.Server
	keys       *keys.Manager
	revoked    *RevocationList
	replay     *ReplayCache
	dpopReplay *dpop.ReplayCache
	dpopNonces *dpop.Nonces
	jwks       *clientJWKSCache
	clock      clock.Clock
	hashParams secret.Params
	skew       time.Duration
	log        *slog.Logger
}

type Options struct {
	DataDir    string
	Clock      clock.Clock
	HashParams secret.Params
	Logger     *slog.Logger
}

func NewAS(server *config.Server, opt Options) (*AS, error) {
	if opt.Clock == nil {
		opt.Clock = clock.Real{}
	}
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	if opt.HashParams.Memory == 0 {
		opt.HashParams = secret.DefaultParams()
	}
	retain := server.AccessTokenTTL.Duration() + config.DefaultClockSkew
	km, err := keys.NewManager(filepath.Join(opt.DataDir, "servers", server.ID), server.SigningAlg, opt.Clock, retain)
	if err != nil {
		return nil, err
	}
	rev, err := NewRevocationList(filepath.Join(opt.DataDir, "servers", server.ID, "revoked.json"), opt.Clock)
	if err != nil {
		return nil, err
	}
	nonces, err := dpop.NewNonces(opt.Clock.Now)
	if err != nil {
		return nil, err
	}
	return &AS{
		server:     server,
		keys:       km,
		revoked:    rev,
		replay:     NewReplayCache(opt.Clock),
		dpopReplay: dpop.NewReplayCache(opt.Clock.Now),
		dpopNonces: nonces,
		jwks:       newClientJWKSCache(opt.Clock),
		clock:      opt.Clock,
		hashParams: opt.HashParams,
		skew:       config.DefaultClockSkew,
		log:        opt.Logger,
	}, nil
}

func (s *AS) Server() *config.Server { return s.server }
func (s *AS) Keys() *keys.Manager    { return s.keys }

func (s *AS) tokenEndpoint() string {
	return strings.TrimRight(s.server.Issuer, "/") + "/v1/token"
}

func (s *AS) Register(mux *http.ServeMux) {
	id := s.server.ID
	mux.HandleFunc("GET /oauth2/"+id+"/v1/keys", s.handleJWKS)
	mux.HandleFunc("POST /oauth2/"+id+"/v1/token", s.handleToken)
	mux.HandleFunc("POST /oauth2/"+id+"/v1/introspect", s.handleIntrospect)
	mux.HandleFunc("POST /oauth2/"+id+"/v1/revoke", s.handleRevoke)
	mux.HandleFunc("GET /oauth2/"+id+"/.well-known/oauth-authorization-server", s.handleMetadata)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server/oauth2/"+id, s.handleMetadata)
}

func (s *AS) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	raw, err := s.keys.JWKS()
	if err != nil {
		http.Error(w, "jwks unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=60")
	_, _ = w.Write(raw)
}

func (s *AS) handleMetadata(w http.ResponseWriter, _ *http.Request) {
	issuer := strings.TrimRight(s.server.Issuer, "/")
	doc := map[string]any{
		"issuer":                                s.server.Issuer,
		"token_endpoint":                        issuer + "/v1/token",
		"jwks_uri":                              issuer + "/v1/keys",
		"introspection_endpoint":                issuer + "/v1/introspect",
		"revocation_endpoint":                   issuer + "/v1/revoke",
		"scopes_supported":                      s.server.ScopeNames(),
		"response_types_supported":              []string{},
		"grant_types_supported":                 []string{config.GrantClientCreds},
		"token_endpoint_auth_methods_supported": []string{config.AuthBasic, config.AuthPost, config.AuthPrivateKeyJWT},
		"introspection_endpoint_auth_methods_supported":    []string{config.AuthBasic, config.AuthPost, config.AuthPrivateKeyJWT},
		"revocation_endpoint_auth_methods_supported":       []string{config.AuthBasic, config.AuthPost, config.AuthPrivateKeyJWT},
		"token_endpoint_auth_signing_alg_values_supported": []string{config.AlgES256, config.AlgRS256},
		"dpop_signing_alg_values_supported":                []string{config.AlgES256, config.AlgRS256},
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *AS) handleToken(w http.ResponseWriter, r *http.Request) {
	form, err := readForm(w, r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed token request")
		return
	}
	client, err := s.authenticateClient(r, form)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="token-mint"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	grant := form.Get("grant_type")
	decision := policy.Evaluate(s.server, client.ID, grant, form.Get("scope"))
	if !decision.Allowed {
		status := http.StatusBadRequest
		if decision.Code == "unauthorized_client" {
			status = http.StatusUnauthorized
		}
		writeOAuthError(w, status, decision.Code, decision.Reason)
		s.log.Info("token denied", "server", s.server.ID, "client_id", client.ID, "error", decision.Code)
		return
	}

	jkt, handled := s.bindDPoP(w, r, client)
	if handled {
		return
	}

	now := s.clock.Now().UTC()
	ttl := s.server.AccessTokenTTL.Duration()
	jti, err := randomID()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "could not mint token")
		return
	}
	scope := policy.JoinScopes(decision.Scopes)
	claims := AccessClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    s.server.Issuer,
			Subject:   client.ID,
			Audience:  jwt.ClaimStrings{s.server.Audience},
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ID:        jti,
		},
		ClientID: client.ID,
		Scope:    scope,
		Roles:    decision.Roles,
	}
	tokenType := "Bearer"
	if jkt != "" {
		claims.Cnf = &Confirmation{JKT: jkt}
		tokenType = dpop.TokenType
	}
	raw, err := signAccessToken(s.keys.Active(), claims)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "could not mint token")
		return
	}
	s.log.Info("token issued", "server", s.server.ID, "client_id", client.ID, "scope", scope)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": raw,
		"token_type":   tokenType,
		"expires_in":   int(ttl.Seconds()),
		"scope":        scope,
	})
}

// bindDPoP validates an optional DPoP proof. handled is true when a response was written.
func (s *AS) bindDPoP(w http.ResponseWriter, r *http.Request, client *config.Client) (string, bool) {
	proofs := r.Header.Values(dpop.Header)
	if len(proofs) == 0 {
		if client.DPoPBoundAccessTokens {
			writeOAuthError(w, http.StatusBadRequest, "invalid_dpop_proof", "dpop proof required")
			return "", true
		}
		return "", false
	}
	raw, err := dpop.HeaderValue(r.Header)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_dpop_proof", "invalid dpop proof")
		return "", true
	}
	now := s.clock.Now()
	proof, err := dpop.Verify(raw, dpop.Check{
		Method: r.Method,
		HTU:    dpop.RequestHTU(r),
		Now:    now,
		Skew:   s.skew,
	})
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_dpop_proof", "invalid dpop proof")
		return "", true
	}
	if s.server.RequireDPoPNonce() && !s.dpopNonces.Check(proof.Nonce) {
		s.writeDPoPNonce(w)
		return "", true
	}
	if !s.dpopReplay.Remember(proof.JKT, proof.JTI, dpop.ProofUntil(proof.IAT, s.skew)) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_dpop_proof", "dpop proof replay")
		return "", true
	}
	return proof.JKT, false
}

func (s *AS) writeDPoPNonce(w http.ResponseWriter) {
	w.Header().Set(dpop.NonceHeader, s.dpopNonces.Issue())
	writeOAuthError(w, http.StatusBadRequest, "use_dpop_nonce", "authorization server requires nonce in dpop proof")
}

func (s *AS) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	form, err := readForm(w, r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed introspection request")
		return
	}
	if _, err := s.authenticateClient(r, form); err != nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="token-mint"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	raw := form.Get("token")
	if raw == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	claims, err := parseAccessToken(raw, s.lookup, s.server.Issuer, s.server.Audience, s.clock.Now(), s.skew)
	if err != nil || claims == nil || s.revoked.IsRevoked(claims.ID) {
		writeJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	tokenType := "Bearer"
	if claims.Cnf != nil && claims.Cnf.JKT != "" {
		tokenType = dpop.TokenType
	}
	out := map[string]any{
		"active":     true,
		"scope":      claims.Scope,
		"client_id":  claims.ClientID,
		"token_type": tokenType,
		"exp":        claims.ExpiresAt.Unix(),
		"iat":        claims.IssuedAt.Unix(),
		"nbf":        claims.NotBefore.Unix(),
		"sub":        claims.Subject,
		"aud":        s.server.Audience,
		"iss":        claims.Issuer,
		"jti":        claims.ID,
	}
	if len(claims.Roles) > 0 {
		out["roles"] = claims.Roles
	}
	if claims.Cnf != nil && claims.Cnf.JKT != "" {
		out["cnf"] = map[string]string{"jkt": claims.Cnf.JKT}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *AS) handleRevoke(w http.ResponseWriter, r *http.Request) {
	form, err := readForm(w, r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed revocation request")
		return
	}
	client, err := s.authenticateClient(r, form)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="token-mint"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	raw := form.Get("token")
	if raw != "" {
		claims, err := parseAccessToken(raw, s.lookup, s.server.Issuer, s.server.Audience, s.clock.Now(), s.skew)
		if err == nil && claims.ClientID == client.ID && claims.ExpiresAt != nil {
			if revErr := s.revoked.Revoke(claims.ID, claims.ExpiresAt.Time); revErr != nil {
				s.log.Error("revoke persist failed", "server", s.server.ID, "err", revErr)
			} else {
				s.log.Info("token revoked", "server", s.server.ID, "client_id", client.ID)
			}
		}
	}
	w.WriteHeader(http.StatusOK)
}

func (s *AS) lookup(kid string) *keys.Key {
	return s.keys.Lookup(kid)
}

func readForm(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	// RFC 6749 §4.4.2: token requests are application/x-www-form-urlencoded.
	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		return nil, errors.New("unsupported content type")
	}
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	return r.PostForm, nil
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(v)
}

func randomID() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
