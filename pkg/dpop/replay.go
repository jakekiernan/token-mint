package dpop

import (
	"sync"
	"time"
)

// ReplayCache rejects reused DPoP jti values for one proof key. In-memory;
// a restart forgets entries, which is acceptable because proofs expire quickly.
type ReplayCache struct {
	mu    sync.Mutex
	now   func() time.Time
	items map[string]time.Time
}

func NewReplayCache(now func() time.Time) *ReplayCache {
	if now == nil {
		now = time.Now
	}
	return &ReplayCache{now: now, items: map[string]time.Time{}}
}

func (c *ReplayCache) Remember(jkt, jti string, until time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for id, exp := range c.items {
		if !exp.After(now) {
			delete(c.items, id)
		}
	}
	key := jkt + "|" + jti
	if exp, ok := c.items[key]; ok && exp.After(now) {
		return false
	}
	c.items[key] = until
	return true
}

// ProofUntil is how long a jti must stay in the cache after iat.
func ProofUntil(iat time.Time, skew time.Duration) time.Time {
	if skew == 0 {
		skew = defaultSkew
	}
	return iat.Add(maxAge + skew)
}
