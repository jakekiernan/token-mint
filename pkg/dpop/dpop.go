package dpop

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	Header      = "DPoP"
	NonceHeader = "DPoP-Nonce"
	Type        = "dpop+jwt"
	TokenType   = "DPoP"
	maxProof    = 8 << 10
	maxAge      = 60 * time.Second
	defaultSkew = 60 * time.Second
)

// Proof is a verified RFC 9449 DPoP JWT.
type Proof struct {
	JKT   string
	JTI   string
	HTM   string
	HTU   string
	IAT   time.Time
	Nonce string
	ATH   string
	Alg   string
}

// Check is the request-bound input for proof verification.
type Check struct {
	Method       string
	HTU          string
	AccessToken  string
	Nonce        string
	RequireNonce bool
	Now          time.Time
	Skew         time.Duration
}

type proofClaims struct {
	jwt.RegisteredClaims
	HTM   string `json:"htm"`
	HTU   string `json:"htu"`
	ATH   string `json:"ath,omitempty"`
	Nonce string `json:"nonce,omitempty"`
}

// HeaderValue returns the single DPoP proof. RFC 9449 §4.3 forbids more than one.
func HeaderValue(h http.Header) (string, error) {
	vals := h.Values(Header)
	if len(vals) == 0 {
		return "", fmt.Errorf("missing dpop proof")
	}
	if len(vals) != 1 {
		return "", fmt.Errorf("multiple dpop proofs")
	}
	raw := strings.TrimSpace(vals[0])
	if raw == "" || len(raw) > maxProof {
		return "", fmt.Errorf("invalid dpop proof")
	}
	return raw, nil
}

// Verify checks typ, alg, embedded jwk, signature, htm, htu, iat, nonce, and ath.
func Verify(raw string, chk Check) (*Proof, error) {
	if chk.Now.IsZero() {
		chk.Now = time.Now()
	}
	if chk.Skew == 0 {
		chk.Skew = defaultSkew
	}
	hdr, err := parseHeader(raw)
	if err != nil {
		return nil, err
	}
	if hdr.Typ != Type && hdr.Typ != "application/"+Type {
		return nil, fmt.Errorf("dpop typ must be dpop+jwt")
	}
	if hdr.Alg != "ES256" && hdr.Alg != "RS256" {
		return nil, fmt.Errorf("unsupported dpop alg")
	}
	if err := rejectPrivateJWK(hdr.JWK); err != nil {
		return nil, err
	}
	pub, err := jwkPublic(hdr.JWK, hdr.Alg)
	if err != nil {
		return nil, err
	}
	jkt, err := Thumbprint(hdr.JWK)
	if err != nil {
		return nil, err
	}

	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{hdr.Alg}),
		jwt.WithTimeFunc(func() time.Time { return chk.Now }),
		jwt.WithLeeway(chk.Skew),
	)
	claims := &proofClaims{}
	_, err = parser.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != hdr.Alg {
			return nil, fmt.Errorf("dpop alg mismatch")
		}
		return pub, nil
	})
	if err != nil {
		return nil, err
	}
	if claims.ID == "" || claims.HTM == "" || claims.HTU == "" || claims.IssuedAt == nil {
		return nil, fmt.Errorf("dpop jti, htm, htu, and iat are required")
	}
	if !strings.EqualFold(claims.HTM, chk.Method) {
		return nil, fmt.Errorf("dpop htm mismatch")
	}
	gotHTU, err := CanonicalHTU(claims.HTU)
	if err != nil {
		return nil, err
	}
	wantHTU, err := CanonicalHTU(chk.HTU)
	if err != nil {
		return nil, err
	}
	if gotHTU != wantHTU {
		return nil, fmt.Errorf("dpop htu mismatch")
	}
	iat := claims.IssuedAt.Time
	if iat.After(chk.Now.Add(chk.Skew)) {
		return nil, fmt.Errorf("dpop iat in the future")
	}
	if chk.Now.Sub(iat) > maxAge+chk.Skew {
		return nil, fmt.Errorf("dpop iat too old")
	}
	if chk.RequireNonce {
		if claims.Nonce == "" || chk.Nonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(chk.Nonce)) != 1 {
			return nil, ErrUseNonce
		}
	} else if chk.Nonce != "" && claims.Nonce != "" {
		if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(chk.Nonce)) != 1 {
			return nil, ErrUseNonce
		}
	}
	if chk.AccessToken != "" {
		wantATH := AccessTokenHash(chk.AccessToken)
		if claims.ATH == "" || subtle.ConstantTimeCompare([]byte(claims.ATH), []byte(wantATH)) != 1 {
			return nil, fmt.Errorf("dpop ath mismatch")
		}
	}
	return &Proof{
		JKT:   jkt,
		JTI:   claims.ID,
		HTM:   claims.HTM,
		HTU:   gotHTU,
		IAT:   iat,
		Nonce: claims.Nonce,
		ATH:   claims.ATH,
		Alg:   hdr.Alg,
	}, nil
}

// ErrUseNonce means the proof is otherwise well-formed but the nonce is missing or stale.
var ErrUseNonce = fmt.Errorf("use_dpop_nonce")

type joseHeader struct {
	Typ string         `json:"typ"`
	Alg string         `json:"alg"`
	JWK map[string]any `json:"jwk"`
}

func parseHeader(raw string) (*joseHeader, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("malformed dpop proof")
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("malformed dpop header")
	}
	var hdr joseHeader
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return nil, fmt.Errorf("malformed dpop header")
	}
	if hdr.JWK == nil {
		return nil, fmt.Errorf("dpop jwk is required")
	}
	return &hdr, nil
}

func rejectPrivateJWK(jwk map[string]any) error {
	for _, k := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
		if _, ok := jwk[k]; ok {
			return fmt.Errorf("dpop jwk must be public")
		}
	}
	return nil
}

// Thumbprint is the RFC 7638 SHA-256 JWK thumbprint, base64url-encoded.
func Thumbprint(jwk map[string]any) (string, error) {
	kty, _ := jwk["kty"].(string)
	var canonical []byte
	switch kty {
	case "EC":
		crv, _ := jwk["crv"].(string)
		x, _ := jwk["x"].(string)
		y, _ := jwk["y"].(string)
		if crv == "" || x == "" || y == "" {
			return "", fmt.Errorf("incomplete ec jwk")
		}
		canonical = []byte(fmt.Sprintf(`{"crv":"%s","kty":"EC","x":"%s","y":"%s"}`, crv, x, y))
	case "RSA":
		e, _ := jwk["e"].(string)
		n, _ := jwk["n"].(string)
		if e == "" || n == "" {
			return "", fmt.Errorf("incomplete rsa jwk")
		}
		canonical = []byte(fmt.Sprintf(`{"e":"%s","kty":"RSA","n":"%s"}`, e, n))
	default:
		return "", fmt.Errorf("unsupported jwk kty")
	}
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// AccessTokenHash is base64url(SHA-256(ASCII(access_token))) per RFC 9449 §4.2.
func AccessTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// CanonicalHTU strips query and fragment and normalizes scheme, host, and default ports.
func CanonicalHTU(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid htu")
	}
	scheme := strings.ToLower(u.Scheme)
	hostname := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	host := hostname
	if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	}
	if port != "" {
		host += ":" + port
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path, nil
}

// RequestHTU is the URI the server uses for htu: scheme, host, and path only.
func RequestHTU(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	htu, err := CanonicalHTU(scheme + "://" + host + path)
	if err != nil {
		return scheme + "://" + host + path
	}
	return htu
}

// PublicJWK exports the public members of an asymmetric key for a DPoP header.
func PublicJWK(pub crypto.PublicKey) (map[string]any, string, error) {
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		raw, err := p.Bytes()
		if err != nil || len(raw) != 65 || raw[0] != 0x04 {
			return nil, "", fmt.Errorf("invalid P-256 key")
		}
		return map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(raw[1:33]),
			"y":   base64.RawURLEncoding.EncodeToString(raw[33:65]),
		}, "ES256", nil
	case *rsa.PublicKey:
		if p.N.BitLen() < 2048 || p.E < 3 {
			return nil, "", fmt.Errorf("rsa key too weak")
		}
		return map[string]any{
			"kty": "RSA",
			"n":   base64.RawURLEncoding.EncodeToString(p.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.E)).Bytes()),
		}, "RS256", nil
	default:
		return nil, "", fmt.Errorf("unsupported dpop key")
	}
}

// Sign creates a DPoP proof. Callers supply htm, htu, and optional nonce/ath.
func Sign(key crypto.Signer, htm, htu, jti, nonce, ath string, iat time.Time) (string, error) {
	jwk, alg, err := PublicJWK(key.Public())
	if err != nil {
		return "", err
	}
	if jti == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		jti = base64.RawURLEncoding.EncodeToString(b[:])
	}
	method, err := signingMethod(alg)
	if err != nil {
		return "", err
	}
	claims := proofClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:       jti,
			IssuedAt: jwt.NewNumericDate(iat),
		},
		HTM:   htm,
		HTU:   htu,
		Nonce: nonce,
		ATH:   ath,
	}
	tok := jwt.NewWithClaims(method, claims)
	tok.Header["typ"] = Type
	tok.Header["jwk"] = jwk
	return tok.SignedString(key)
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

func jwkPublic(jwk map[string]any, alg string) (crypto.PublicKey, error) {
	kty, _ := jwk["kty"].(string)
	switch {
	case alg == "ES256" && kty == "EC":
		crv, _ := jwk["crv"].(string)
		if crv != "P-256" {
			return nil, fmt.Errorf("unsupported curve")
		}
		x, err := b64raw(jwk["x"])
		if err != nil {
			return nil, err
		}
		y, err := b64raw(jwk["y"])
		if err != nil {
			return nil, err
		}
		return parseP256(x, y)
	case alg == "RS256" && kty == "RSA":
		n, err := b64raw(jwk["n"])
		if err != nil {
			return nil, err
		}
		eBytes, err := b64raw(jwk["e"])
		if err != nil {
			return nil, err
		}
		e := 0
		for _, b := range eBytes {
			e = e<<8 + int(b)
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: e}
		if pub.N.BitLen() < 2048 || pub.E < 3 {
			return nil, fmt.Errorf("rsa key too weak")
		}
		return pub, nil
	default:
		return nil, fmt.Errorf("jwk does not match dpop alg")
	}
}

func b64raw(v any) ([]byte, error) {
	s, ok := v.(string)
	if !ok || s == "" {
		return nil, fmt.Errorf("missing jwk parameter")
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
