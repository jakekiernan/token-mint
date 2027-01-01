package clock

import "time"

// Clock supplies the current time. Tests inject a fake clock.
type Clock interface {
	Now() time.Time
}

// Real uses the system clock.
type Real struct{}

func (Real) Now() time.Time { return time.Now() }

// Fixed returns a constant instant. Useful in tests.
type Fixed struct {
	T time.Time
}

func (f Fixed) Now() time.Time { return f.T }

// Adjustable is a mutable clock for tests that need to expire tokens.
type Adjustable struct {
	T time.Time
}

func (a *Adjustable) Now() time.Time { return a.T }

func (a *Adjustable) Advance(d time.Duration) { a.T = a.T.Add(d) }
