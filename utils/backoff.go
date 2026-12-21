package utils

import "time"

// Backoff provides retry delays that double after each consecutive failure,
// from Min up to Max.
type Backoff struct {
	Min, Max time.Duration
	next     time.Duration
}

// Failed returns the delay to wait before retrying after a failure, and
// doubles the delay for the next consecutive failure.
func (b *Backoff) Failed() time.Duration {
	d := max(b.next, b.Min)
	b.next = min(2*d, b.Max)
	return d
}

// Reset returns the minimum delay, and resets the backoff so that the next
// failure waits for the minimum delay.
func (b *Backoff) Reset() time.Duration {
	b.next = 0
	return b.Min
}
