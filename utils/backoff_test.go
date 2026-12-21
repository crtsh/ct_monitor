package utils

import (
	"slices"
	"testing"
	"time"
)

func TestBackoff(t *testing.T) {
	b := Backoff{Min: 2 * time.Second, Max: 32 * time.Second}
	var got []time.Duration
	for range 7 {
		got = append(got, b.Failed()/time.Second)
	}
	if want := []time.Duration{2, 4, 8, 16, 32, 32, 32}; !slices.Equal(got, want) {
		t.Errorf("Failed() delays = %v, want %v", got, want)
	}

	if d := b.Reset(); d != 2*time.Second {
		t.Errorf("Reset() = %v, want 2s", d)
	}
	if d := b.Failed(); d != 2*time.Second {
		t.Errorf("Failed() after Reset() = %v, want 2s", d)
	}
}
