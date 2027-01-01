package secret

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonVersion = 19
	saltLen      = 16
	keyLen       = 32
)

// Params are Argon2id cost parameters.
type Params struct {
	Memory  uint32
	Time    uint32
	Threads uint8
}

// DefaultParams follows a conservative interactive profile.
func DefaultParams() Params {
	return Params{Memory: 19 * 1024, Time: 2, Threads: 1}
}

// FastParams is for tests and local demos where hashing cost would dominate.
func FastParams() Params {
	return Params{Memory: 8 * 1024, Time: 1, Threads: 1}
}

// Hash returns an encoded Argon2id hash of password.
func Hash(password string, p Params) (string, error) {
	if password == "" {
		return "", errors.New("empty secret")
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, keyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argonVersion, p.Memory, p.Time, p.Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(sum),
	), nil
}

// Verify reports whether password matches encoded. The comparison is constant time
// for a well-formed hash. A malformed hash returns false.
func Verify(password, encoded string) bool {
	p, salt, want, err := parse(encoded)
	if err != nil {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// DummyVerify performs a hash computation so unknown-client paths take similar time
// to a real verification. The result is discarded.
func DummyVerify(password string, p Params) {
	salt := make([]byte, saltLen)
	_, _ = rand.Read(salt)
	_ = argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, keyLen)
}

func parse(encoded string) (Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return Params{}, nil, nil, errors.New("invalid hash encoding")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argonVersion {
		return Params{}, nil, nil, errors.New("unsupported argon2 version")
	}
	var p Params
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Time, &p.Threads); err != nil {
		return Params{}, nil, nil, errors.New("invalid argon2 parameters")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return Params{}, nil, nil, err
	}
	sum, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return Params{}, nil, nil, err
	}
	return p, salt, sum, nil
}
