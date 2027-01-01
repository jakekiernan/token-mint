package keys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"fmt"
)

// P256XY returns the 32-byte affine coordinates of a P-256 public key.
func P256XY(pub *ecdsa.PublicKey) (x, y []byte, err error) {
	raw, err := pub.Bytes()
	if err != nil {
		return nil, nil, err
	}
	if len(raw) != 65 || raw[0] != 0x04 {
		return nil, nil, fmt.Errorf("unexpected P-256 encoding")
	}
	return raw[1:33], raw[33:65], nil
}

// ParseP256 builds a P-256 public key from JWK coordinates.
func ParseP256(x, y []byte) (*ecdsa.PublicKey, error) {
	if len(x) == 0 || len(y) == 0 || len(x) > 32 || len(y) > 32 {
		return nil, fmt.Errorf("invalid P-256 coordinate length")
	}
	raw := make([]byte, 65)
	raw[0] = 0x04
	copy(raw[1+32-len(x):33], x)
	copy(raw[33+32-len(y):], y)
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
}
