package msg

import (
	"context"
	"testing"
	"time"
)

func TestWriterDispatcherPrioritizesOlderLogs(t *testing.T) {
	early := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	late := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

	// Queue batches before starting the dispatcher, so that ordering is
	// determined solely by priority.
	var dispatched []<-chan struct{}
	for _, b := range []struct {
		endExclusive *time.Time
		entryID      int64
	}{
		{nil, 1},
		{&late, 2},
		{&early, 3},
		{&late, 4},
		{nil, 5},
		{&early, 6},
	} {
		dispatched = append(dispatched, EnqueueForWriter(b.endExclusive, []NewLogEntry{{EntryID: b.entryID}}))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go WriterDispatcher(ctx)

	var got []int64
	for range dispatched {
		got = append(got, (<-WriterChan).EntryID)
	}
	want := []int64{3, 6, 2, 4, 1, 5}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("dispatch order = %v, want %v", got, want)
		}
	}

	for _, d := range dispatched {
		select {
		case <-d:
		case <-time.After(time.Second):
			t.Fatal("batch not marked as dispatched")
		}
	}
	if n := WriterQueueLen(); n != 0 {
		t.Fatalf("WriterQueueLen() = %d, want 0", n)
	}
}
