package verify

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jakekiernan/token-mint/pkg/dpop"
)

const defaultSkew = 60 * time.Second

// Claims is a verified RFC 9068 access token.
type Claims struct {
	Issuer    string
	Subject   string
	Audience  []string
	ExpiresAt time.Time
	IssuedAt  time.Time
	NotBefore time.Time
	ID        string
	ClientID  string
	Scope     string
	Scopes    []string
	Roles     []string
	JKT       string
}

type Config struct {
	Issuer              string
	Audience            string
	JWKSURL             string
	AllowedAlgs         []string
	ClockSkew           time.Duration
	HTTPClient          *http.Client
	AllowInsecureHTTP   bool
	Now                 func() time.Time
	ResourceMetadataURL string
	RequireDPoPNonce    *bool
}

// Verifier checks RFC 9068 tokens against a JWKS. It pins alg, iss, and aud.
type Verifier struct {
	cfg     Config
	client  *http.Client
	mu      sync.Mutex
	keys    map[string]cachedKey
	fetched time.Time
	replay  *dpop.ReplayCache
	nonces  *dpop.Nonces
}

type cachedKey struct {
	alg string
	pub crypto.PublicKey
}

type accessClaims struct {
	jwt.RegisteredClaims
	ClientID string   `json:"client_id"`
	Scope    string   `json:"scope"`
	Roles    []string `json:"roles"`
	Cnf      *struct {
		JKT string `json:"jkt"`
	} `json:"cnf"`
}

func New(cfg Config) (*Verifier, error) {
	if cfg.Issuer == "" || cfg.Audience == "" || cfg.JWKSURL == "" {
		return nil, fmt.Errorf("issuer, audience, and jwks URL are required")
	}
	if len(cfg.AllowedAlgs) == 0 {
		cfg.AllowedAlgs = []string{"ES256"}
	}
	for _, alg := range cfg.AllowedAlgs {
		if alg != "ES256" && alg != "RS256" {
			return nil, fmt.Errorf("allowed alg %q is not an accepted asymmetric algorithm", alg)
		}
	}
	if cfg.ClockSkew == 0 {
		cfg.ClockSkew = defaultSkew
	}
	if err := checkJWKSURL(cfg.JWKSURL, cfg.AllowInsecureHTTP); err != nil {
		return nil, err
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	nonces, err := dpop.NewNonces(cfg.Now)
	if err != nil {
		return nil, err
	}
	return &Verifier{
		cfg:    cfg,
		client: client,
		keys:   map[string]cachedKey{},
		replay: dpop.NewReplayCache(cfg.Now),
		nonces: nonces,
	}, nil
}

func (v *Verifier) requireDPoPNonce() bool {
	if v.cfg.RequireDPoPNonce == nil {
		return true
	}
	return *v.cfg.RequireDPoPNonce
}

func (v *Verifier) Verify(ctx context.Context, raw string) (*Claims, error) {
	parser := jwt.NewParser(
		jwt.WithValidMethods(v.cfg.AllowedAlgs),
		jwt.WithIssuer(v.cfg.Issuer),
		jwt.WithAudience(v.cfg.Audience),
		jwt.WithLeeway(v.cfg.ClockSkew),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(v.cfg.Now),
	)
	payload := &accessClaims{}
	_, err := parser.ParseWithClaims(raw, payload, func(t *jwt.Token) (any, error) {
		typ, _ := t.Header["typ"].(string)
		if typ != "at+jwt" && typ != "application/at+jwt" {
			return nil, fmt.Errorf("unexpected typ")
		}
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, fmt.Errorf("missing kid")
		}
		key, err := v.key(ctx, kid)
		if err != nil {
			return nil, err
		}
		if t.Method.Alg() != key.alg {
			return nil, fmt.Errorf("algorithm does not match jwk")
		}
		return key.pub, nil
	})
	if err != nil {
		return nil, err
	}
	if payload.ClientID == "" || payload.ID == "" || payload.Subject == "" || payload.IssuedAt == nil {
		return nil, fmt.Errorf("missing required claims")
	}
	if payload.Subject != payload.ClientID {
		return nil, fmt.Errorf("sub must equal client_id")
	}
	out := &Claims{
		Issuer:   payload.Issuer,
		Subject:  payload.Subject,
		Audience: []string(payload.Audience),
		ID:       payload.ID,
		ClientID: payload.ClientID,
		Scope:    payload.Scope,
		Scopes:   strings.Fields(payload.Scope),
		Roles:    append([]string(nil), payload.Roles...),
	}
	if payload.Cnf != nil {
		if payload.Cnf.JKT == "" {
			return nil, fmt.Errorf("cnf.jkt is required")
		}
		out.JKT = payload.Cnf.JKT
	}
	if payload.ExpiresAt != nil {
		out.ExpiresAt = payload.ExpiresAt.Time
	}
	if payload.IssuedAt != nil {
		out.IssuedAt = payload.IssuedAt.Time
	}
	if payload.NotBefore != nil {
		out.NotBefore = payload.NotBefore.Time
	}
	return out, nil
}

// JWKS is cached so a retired kid disappears after rotation. The minimum
// refresh interval stops unknown-kid traffic from stampeding the mint.
const (
	jwksTTL        = 5 * time.Minute
	jwksMinRefresh = 5 * time.Second
)

func (v *Verifier) key(ctx context.Context, kid string) (cachedKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.cfg.Now()
	fresh := !v.fetched.IsZero() && now.Sub(v.fetched) < jwksTTL
	if k, ok := v.keys[kid]; ok && fresh {
		return k, nil
	}
	if !v.fetched.IsZero() && now.Sub(v.fetched) < jwksMinRefresh {
		if k, ok := v.keys[kid]; ok {
			return k, nil
		}
		return cachedKey{}, fmt.Errorf("unknown kid")
	}
	if err := v.refreshLocked(ctx); err != nil {
		return cachedKey{}, err
	}
	k, ok := v.keys[kid]
	if !ok {
		return cachedKey{}, fmt.Errorf("unknown kid")
	}
	return k, nil
}

func (v *Verifier) refreshLocked(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.JWKSURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return err
	}
	next := map[string]cachedKey{}
	for _, jwk := range doc.Keys {
		kid, _ := jwk["kid"].(string)
		alg, _ := jwk["alg"].(string)
		use, _ := jwk["use"].(string)
		if kid == "" || (use != "" && use != "sig") {
			continue
		}
		if !allowed(v.cfg.AllowedAlgs, alg) {
			continue
		}
		pub, err := jwkPublic(jwk, alg)
		if err != nil {
			continue
		}
		next[kid] = cachedKey{alg: alg, pub: pub}
	}
	v.keys = next
	v.fetched = v.cfg.Now()
	return nil
}

func allowed(list []string, alg string) bool {
	for _, a := range list {
		if a == alg {
			return true
		}
	}
	return false
}

func jwkPublic(jwk map[string]any, alg string) (crypto.PublicKey, error) {
	kty, _ := jwk["kty"].(string)
	switch {
	case alg == "ES256" && kty == "EC":
		x, err := decodeB64(jwk["x"])
		if err != nil {
			return nil, err
		}
		y, err := decodeB64(jwk["y"])
		if err != nil {
			return nil, err
		}
		return parseP256(x, y)
	case alg == "RS256" && kty == "RSA":
		n, err := decodeB64(jwk["n"])
		if err != nil {
			return nil, err
		}
		e, err := decodeB64(jwk["e"])
		if err != nil {
			return nil, err
		}
		exp := 0
		for _, b := range e {
			exp = exp<<8 + int(b)
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exp}
		if pub.N.BitLen() < 2048 || pub.E < 3 {
			return nil, fmt.Errorf("rsa key too weak")
		}
		return pub, nil
	default:
		return nil, fmt.Errorf("unsupported jwk")
	}
}

func decodeB64(v any) ([]byte, error) {
	s, ok := v.(string)
	if !ok {
		return nil, fmt.Errorf("missing jwk field")
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func parseP256(x, y []byte) (*ecdsa.PublicKey, error) {
	if len(x) == 0 || len(y) == 0 || len(x) > 32 || len(y) > 32 {
		return nil, fmt.Errorf("invalid P-256 coordinate length")
	}
	raw := make([]byte, 65)
	raw[0] = 0x04
	copy(raw[1+32-len(x):33], x)
	copy(raw[33+32-len(y):], y)
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
}

func checkJWKSURL(raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && (allowHTTP || isLoopback(u.Hostname())) {
		return nil
	}
	return fmt.Errorf("jwks URL must be https, or http on loopback")
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func HasAll(claims *Claims, required ...string) bool {
	if claims == nil {
		return false
	}
	set := map[string]struct{}{}
	for _, s := range claims.Scopes {
		set[s] = struct{}{}
	}
	for _, r := range required {
		if _, ok := set[r]; !ok {
			return false
		}
	}
	return true
}

func HasRole(claims *Claims, role string) bool {
	if claims == nil {
		return false
	}
	for _, r := range claims.Roles {
		if r == role {
			return true
		}
	}
	return false
}

func HasAnyRole(claims *Claims, required ...string) bool {
	for _, role := range required {
		if HasRole(claims, role) {
			return true
		}
	}
	return false
}
