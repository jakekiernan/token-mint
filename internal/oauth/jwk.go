package oauth

import (
	"crypto"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"

	"github.com/jakekiernan/token-mint/internal/config"
	"github.com/jakekiernan/token-mint/internal/keys"
)

func jwkToPublic(jwk map[string]any, alg string) (crypto.PublicKey, error) {
	kty, _ := jwk["kty"].(string)
	switch {
	case alg == config.AlgES256 && kty == "EC":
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
		return keys.ParseP256(x, y)
	case alg == config.AlgRS256 && kty == "RSA":
		n, err := b64uint(jwk["n"])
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
		if e < 3 {
			return nil, fmt.Errorf("invalid rsa exponent")
		}
		return &rsa.PublicKey{N: n, E: e}, nil
	default:
		return nil, fmt.Errorf("jwk does not match assertion alg")
	}
}

func b64uint(v any) (*big.Int, error) {
	raw, err := b64raw(v)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(raw), nil
}

func b64raw(v any) ([]byte, error) {
	s, ok := v.(string)
	if !ok || s == "" {
		return nil, fmt.Errorf("missing jwk parameter")
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func decodeSegment(seg string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(seg)
}
