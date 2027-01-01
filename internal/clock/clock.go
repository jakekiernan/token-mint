package clock

import "time"

// Clock is the time source. Tests replace it to expire tokens.
type Clock interface {
	Now() time.Time
}

type Real struct{}

func (Real) Now() time.Time { return time.Now() }

type Adjustable struct {
	T time.Time
}

func (a *Adjustable) Now() time.Time { return a.T }

func (a *Adjustable) Advance(d time.Duration) { a.T = a.T.Add(d) }
