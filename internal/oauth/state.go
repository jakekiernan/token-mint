package oauth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jakekiernan/token-mint/internal/clock"
)

// RevocationList keeps jti values until the corresponding token exp.
type RevocationList struct {
	mu    sync.Mutex
	path  string
	clock clock.Clock
	items map[string]int64
}

func NewRevocationList(path string, clk clock.Clock) (*RevocationList, error) {
	if clk == nil {
		clk = clock.Real{}
	}
	r := &RevocationList{path: path, clock: clk, items: map[string]int64{}}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return r, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(raw, &r.items); err != nil {
		return nil, err
	}
	r.purgeLocked()
	return r, nil
}

func (r *RevocationList) Revoke(jti string, exp time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.purgeLocked()
	r.items[jti] = exp.Unix()
	return r.persistLocked()
}

func (r *RevocationList) IsRevoked(jti string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.purgeLocked()
	_, ok := r.items[jti]
	return ok
}

func (r *RevocationList) persistLocked() error {
	raw, err := json.Marshal(r.items)
	if err != nil {
		return err
	}
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.path)
}

func (r *RevocationList) purgeLocked() {
	now := r.clock.Now().Unix()
	for jti, exp := range r.items {
		if exp <= now {
			delete(r.items, jti)
		}
	}
}

// ReplayCache rejects reused private_key_jwt jti values. It is in-memory;
// a restart forgets entries, which is acceptable because assertions expire quickly.
type ReplayCache struct {
	mu    sync.Mutex
	clock clock.Clock
	items map[string]time.Time
}

func NewReplayCache(clk clock.Clock) *ReplayCache {
	if clk == nil {
		clk = clock.Real{}
	}
	return &ReplayCache{clock: clk, items: map[string]time.Time{}}
}

func (c *ReplayCache) Remember(jti string, until time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock.Now()
	for id, exp := range c.items {
		if !exp.After(now) {
			delete(c.items, id)
		}
	}
	if exp, ok := c.items[jti]; ok && exp.After(now) {
		return false
	}
	c.items[jti] = until
	return true
}
