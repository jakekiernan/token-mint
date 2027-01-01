package oauth

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/jakekiernan/token-mint/internal/clock"
)

const (
	clientJWKSMaxBody = 1 << 20
	clientJWKSTTL     = 5 * time.Minute
)

// clientJWKSCache fetches registered client jwks_uri documents. Redirects
// are refused so a compromised JWKS host cannot bounce the mint elsewhere.
type clientJWKSCache struct {
	mu      sync.Mutex
	client  *http.Client
	clock   clock.Clock
	entries map[string]clientJWKSEntry
}

type clientJWKSEntry struct {
	raw     []byte
	fetched time.Time
}

func newClientJWKSCache(clk clock.Clock) *clientJWKSCache {
	if clk == nil {
		clk = clock.Real{}
	}
	return &clientJWKSCache{
		client: &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		clock:   clk,
		entries: map[string]clientJWKSEntry{},
	}
}

func (c *clientJWKSCache) Fetch(ctx context.Context, rawURL string, force bool) ([]byte, error) {
	if err := checkFetchJWKSURL(rawURL); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock.Now()
	if !force {
		if ent, ok := c.entries[rawURL]; ok && now.Sub(ent.fetched) < clientJWKSTTL {
			return append([]byte(nil), ent.raw...), nil
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks_uri status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, clientJWKSMaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > clientJWKSMaxBody {
		return nil, fmt.Errorf("jwks_uri body too large")
	}
	c.entries[rawURL] = clientJWKSEntry{raw: append([]byte(nil), body...), fetched: now}
	return body, nil
}

func checkFetchJWKSURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && loopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("jwks_uri must be https, or http on loopback")
}

func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
