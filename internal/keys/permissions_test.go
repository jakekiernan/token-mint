package keys

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jakekiernan/token-mint/internal/clock"
	"github.com/jakekiernan/token-mint/internal/config"
)

func TestLoadRejectsWorldReadableKeyFile(t *testing.T) {
	dir := t.TempDir()
	m, err := NewManager(dir, config.AlgES256, clock.Real{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_ = m
	path := filepath.Join(dir, "keys.json")
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManager(dir, config.AlgES256, clock.Real{}, time.Minute); err == nil {
		t.Fatal("expected world-readable key file to be rejected")
	}
}
