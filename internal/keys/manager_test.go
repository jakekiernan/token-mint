package keys

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jakekiernan/token-mint/internal/clock"
	"github.com/jakekiernan/token-mint/internal/config"
)

func TestRotateKeepsRetiredKeyUntilRetainWindow(t *testing.T) {
	clk := &clock.Adjustable{T: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	dir := t.TempDir()
	m, err := NewManager(filepath.Join(dir, "keys"), config.AlgES256, clk, 6*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	first := m.Active().KID
	if _, err := m.Rotate(); err != nil {
		t.Fatal(err)
	}
	if m.Active().KID == first {
		t.Fatal("expected a new active kid")
	}
	if m.Lookup(first) == nil {
		t.Fatal("retired key should remain published")
	}
	raw, err := m.JWKS()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Keys) != 2 {
		t.Fatalf("jwks keys=%d want 2", len(doc.Keys))
	}
	clk.Advance(7 * time.Minute)
	if m.Lookup(first) != nil && len(m.Published()) != 1 {
		t.Fatalf("retired key should be purged after retain window, published=%d", len(m.Published()))
	}
}

func TestJWKSOmitsPrivateMaterial(t *testing.T) {
	m, err := NewManager(t.TempDir(), config.AlgES256, clock.Real{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := m.JWKS()
	if err != nil {
		t.Fatal(err)
	}
	if json.Valid(raw) && (strings.Contains(string(raw), "PRIVATE") || strings.Contains(string(raw), `"d"`)) {
		t.Fatalf("jwks leaked private material: %s", raw)
	}
}
