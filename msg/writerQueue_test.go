package msg

import (
	"context"
	"slices"
	"testing"
	"time"
)

func TestWriterDispatcherOrder(t *testing.T) {
	// Queue batches before starting the dispatcher, so that ordering is
	// determined solely by priority.
	var dispatched []<-chan struct{}
	for _, b := range []struct {
		ctLogID  int
		priority int64
		entryID  int64
	}{
		{1, 30, 1},
		{2, 20, 2},
		{3, 10, 3},
		{2, 20, 4},
		{1, 30, 5},
		{3, 10, 6},
		{1, 5, 7}, // Log 1's priority improved, but it must not overtake log 1's earlier batches.
		{4, 5, 8},
	} {
		dispatched = append(dispatched, EnqueueForWriter(b.ctLogID, b.priority, []NewLogEntry{{EntryID: b.entryID}}))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go WriterDispatcher(ctx)

	var got []int64
	for range dispatched {
		got = append(got, (<-WriterChan).EntryID)
	}
	if want := []int64{8, 3, 6, 2, 4, 1, 5, 7}; !slices.Equal(got, want) {
		t.Fatalf("dispatch order = %v, want %v", got, want)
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
	writerQueueMutex.Lock()
	defer writerQueueMutex.Unlock()
	if n := len(writerQueuePending); n != 0 {
		t.Fatalf("len(writerQueuePending) = %d, want 0", n)
	}
}
