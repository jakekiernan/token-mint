package dpop

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"time"
)

const nonceWindow = 5 * time.Minute

// Nonces issues HMAC time-window values so a stolen proof cannot be replayed
// after the window without a fresh server nonce (RFC 9449 §8).
type Nonces struct {
	secret []byte
	now    func() time.Time
}

func NewNonces(now func() time.Time) (*Nonces, error) {
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &Nonces{secret: secret[:], now: now}, nil
}

func (n *Nonces) Issue() string {
	return n.sign(n.window(n.now()))
}

// Check accepts the current window and the previous one so a client can retry
// across a boundary without a second challenge.
func (n *Nonces) Check(nonce string) bool {
	if nonce == "" {
		return false
	}
	w := n.window(n.now())
	return hmac.Equal([]byte(nonce), []byte(n.sign(w))) || hmac.Equal([]byte(nonce), []byte(n.sign(w-1)))
}

func (n *Nonces) window(t time.Time) int64 {
	return t.UTC().Unix() / int64(nonceWindow.Seconds())
}

func (n *Nonces) sign(window int64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(window))
	mac := hmac.New(sha256.New, n.secret)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	return fmt.Sprintf("%d.%s", window, base64.RawURLEncoding.EncodeToString(sum))
}
