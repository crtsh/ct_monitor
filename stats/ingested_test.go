package stats

import (
	"slices"
	"testing"
	"time"
)

func TestIngestedWindows(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	RecordIngested(now, 1, 1, 0)
	RecordIngested(now.Add(-30*time.Second), 1, 2, 0)
	RecordIngested(now.Add(-4*time.Minute), 1, 4, 0)
	RecordIngested(now.Add(-10*time.Minute), 2, 8, 0)
	RecordIngested(now.Add(-59*time.Minute), 2, 16, 0)
	RecordIngested(now.Add(-61*time.Minute), 2, 32, 0) // Outside every window.

	got := Ingested(now)
	if want := []int64{3, 7, 7, 7}; !slices.Equal(got[1], want) {
		t.Errorf("log 1 = %v, want %v", got[1], want)
	}
	if want := []int64{0, 0, 8, 24}; !slices.Equal(got[2], want) {
		t.Errorf("log 2 = %v, want %v", got[2], want)
	}
}
