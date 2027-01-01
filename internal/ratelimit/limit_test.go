package ratelimit

import (
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	l := New(2, time.Minute)
	if !l.Allow("a") {
		t.Fatal("first request should pass")
	}
	if !l.Allow("a") {
		t.Fatal("second request should pass")
	}
	if l.Allow("a") {
		t.Fatal("third request should be limited")
	}
	if !l.Allow("b") {
		t.Fatal("different key should pass")
	}
}
