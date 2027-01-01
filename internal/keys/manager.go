package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jakekiernan/token-mint/internal/clock"
	"github.com/jakekiernan/token-mint/internal/config"
)

const rsaBits = 2048

// Record is a persisted signing key. PrivatePEM is never published.
type Record struct {
	KID        string     `json:"kid"`
	Alg        string     `json:"alg"`
	CreatedAt  time.Time  `json:"created_at"`
	RetiredAt  *time.Time `json:"retired_at,omitempty"`
	PrivatePEM string     `json:"private_pem"`
}

type fileState struct {
	ActiveKID string   `json:"active_kid"`
	Keys      []Record `json:"keys"`
}

// Key is a loaded signing key.
type Key struct {
	KID       string
	Alg       string
	CreatedAt time.Time
	RetiredAt *time.Time
	Signer    crypto.Signer
	Public    crypto.PublicKey
}

// Manager owns signing keys for one authorization server.
type Manager struct {
	mu     sync.RWMutex
	dir    string
	alg    string
	clock  clock.Clock
	retain time.Duration
	active *Key
	keys   []*Key
}

func NewManager(dir, alg string, clk clock.Clock, retain time.Duration) (*Manager, error) {
	if clk == nil {
		clk = clock.Real{}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	m := &Manager{dir: dir, alg: alg, clock: clk, retain: retain}
	if err := m.loadOrCreate(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Manager) Active() *Key {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.active
}

func (m *Manager) Lookup(kid string) *Key {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, k := range m.keys {
		if k.KID == kid {
			return k
		}
	}
	return nil
}

func (m *Manager) Published() []*Key {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeLocked()
	out := make([]*Key, len(m.keys))
	copy(out, m.keys)
	return out
}

// Rotate generates a new active key and retires the previous one.
func (m *Manager) Rotate() (*Key, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock.Now().UTC()
	if m.active != nil {
		retired := now
		m.active.RetiredAt = &retired
	}
	next, err := generate(m.alg, now)
	if err != nil {
		return nil, err
	}
	m.active = next
	m.keys = append(m.keys, next)
	m.purgeLocked()
	if err := m.persistLocked(); err != nil {
		return nil, err
	}
	return next, nil
}

func (m *Manager) JWKS() ([]byte, error) {
	keys := m.Published()
	type jwk struct {
		Kty string `json:"kty"`
		Kid string `json:"kid"`
		Use string `json:"use"`
		Alg string `json:"alg"`
		Crv string `json:"crv,omitempty"`
		X   string `json:"x,omitempty"`
		Y   string `json:"y,omitempty"`
		N   string `json:"n,omitempty"`
		E   string `json:"e,omitempty"`
	}
	doc := struct {
		Keys []jwk `json:"keys"`
	}{}
	for _, k := range keys {
		item := jwk{Kid: k.KID, Use: "sig", Alg: k.Alg}
		switch pub := k.Public.(type) {
		case *ecdsa.PublicKey:
			x, y, err := P256XY(pub)
			if err != nil {
				return nil, err
			}
			item.Kty = "EC"
			item.Crv = "P-256"
			item.X = base64.RawURLEncoding.EncodeToString(x)
			item.Y = base64.RawURLEncoding.EncodeToString(y)
		case *rsa.PublicKey:
			item.Kty = "RSA"
			item.N = base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
			item.E = base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
		default:
			return nil, fmt.Errorf("unsupported public key type")
		}
		doc.Keys = append(doc.Keys, item)
	}
	return json.Marshal(doc)
}

func (m *Manager) loadOrCreate() error {
	path := m.statePath()
	info, statErr := os.Stat(path)
	if statErr == nil && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("refusing to load %s: permissions %o are too open", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		k, err := generate(m.alg, m.clock.Now().UTC())
		if err != nil {
			return err
		}
		m.active = k
		m.keys = []*Key{k}
		return m.persistLocked()
	}
	var st fileState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	for _, rec := range st.Keys {
		k, err := parseRecord(rec)
		if err != nil {
			return err
		}
		m.keys = append(m.keys, k)
		if rec.KID == st.ActiveKID {
			m.active = k
		}
	}
	if m.active == nil {
		return fmt.Errorf("active signing key %q missing", st.ActiveKID)
	}
	before := len(m.keys)
	m.purgeLocked()
	if len(m.keys) != before {
		return m.persistLocked()
	}
	return nil
}

func (m *Manager) persistLocked() error {
	st := fileState{ActiveKID: m.active.KID}
	for _, k := range m.keys {
		pemBytes, err := marshalPrivate(k.Signer)
		if err != nil {
			return err
		}
		st.Keys = append(st.Keys, Record{
			KID:        k.KID,
			Alg:        k.Alg,
			CreatedAt:  k.CreatedAt,
			RetiredAt:  k.RetiredAt,
			PrivatePEM: string(pemBytes),
		})
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.statePath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.statePath())
}

func (m *Manager) purgeLocked() {
	now := m.clock.Now()
	kept := m.keys[:0]
	for _, k := range m.keys {
		if k.RetiredAt != nil && now.After(k.RetiredAt.Add(m.retain)) {
			continue
		}
		kept = append(kept, k)
	}
	m.keys = kept
}

func (m *Manager) statePath() string {
	return filepath.Join(m.dir, "keys.json")
}

func generate(alg string, now time.Time) (*Key, error) {
	var signer crypto.Signer
	var pub crypto.PublicKey
	switch alg {
	case config.AlgES256:
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		signer = priv
		pub = &priv.PublicKey
	case config.AlgRS256:
		priv, err := rsa.GenerateKey(rand.Reader, rsaBits)
		if err != nil {
			return nil, err
		}
		signer = priv
		pub = &priv.PublicKey
	default:
		return nil, fmt.Errorf("unsupported alg %q", alg)
	}
	kid, err := thumbprint(pub, alg)
	if err != nil {
		return nil, err
	}
	return &Key{KID: kid, Alg: alg, CreatedAt: now, Signer: signer, Public: pub}, nil
}

func parseRecord(rec Record) (*Key, error) {
	block, _ := pem.Decode([]byte(rec.PrivatePEM))
	if block == nil {
		return nil, fmt.Errorf("invalid private key pem for kid %s", rec.KID)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("private key is not a signer")
	}
	return &Key{
		KID:       rec.KID,
		Alg:       rec.Alg,
		CreatedAt: rec.CreatedAt,
		RetiredAt: rec.RetiredAt,
		Signer:    signer,
		Public:    signer.Public(),
	}, nil
}

func marshalPrivate(signer crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func thumbprint(pub crypto.PublicKey, alg string) (string, error) {
	var canonical []byte
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		x, y, err := P256XY(p)
		if err != nil {
			return "", err
		}
		canonical = []byte(fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`,
			base64.RawURLEncoding.EncodeToString(x), base64.RawURLEncoding.EncodeToString(y)))
	case *rsa.PublicKey:
		canonical = []byte(fmt.Sprintf(`{"e":"%s","kty":"RSA","n":"%s"}`,
			base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.E)).Bytes()),
			base64.RawURLEncoding.EncodeToString(p.N.Bytes())))
	default:
		return "", fmt.Errorf("unsupported key")
	}
	sum := sha256.Sum256(canonical)
	_ = alg
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// ParsePublicPEM loads an ECDSA or RSA public key from PEM.
func ParsePublicPEM(pemBytes []byte) (crypto.PublicKey, string, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, "", fmt.Errorf("invalid public key pem")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, "", err
	}
	switch pub.(type) {
	case *ecdsa.PublicKey:
		return pub, config.AlgES256, nil
	case *rsa.PublicKey:
		return pub, config.AlgRS256, nil
	default:
		return nil, "", fmt.Errorf("unsupported public key type")
	}
}

// MarshalPublicPEM encodes a public key as PKIX PEM.
func MarshalPublicPEM(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}
