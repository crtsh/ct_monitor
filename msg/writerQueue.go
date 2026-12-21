package msg

import (
	"container/heap"
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// writerBatch is one get-entries call's worth of entries, queued for delivery
// to WriterChan.
type writerBatch struct {
	endExclusive *time.Time // nil means the log has no END_EXCLUSIVE (lowest priority).
	seq          uint64
	entries      []NewLogEntry
	dispatched   chan struct{}
}

// less reports whether a should be dispatched before b.  Logs with earlier
// END_EXCLUSIVE timestamps ("older" logs) take priority; ties (including
// batches from the same log) are dispatched in FIFO order.
func (a *writerBatch) less(b *writerBatch) bool {
	switch {
	case a.endExclusive != nil && b.endExclusive == nil:
		return true
	case a.endExclusive == nil && b.endExclusive != nil:
		return false
	case a.endExclusive != nil && !a.endExclusive.Equal(*b.endExclusive):
		return a.endExclusive.Before(*b.endExclusive)
	}
	return a.seq < b.seq
}

type writerBatchHeap []*writerBatch

func (h writerBatchHeap) Len() int           { return len(h) }
func (h writerBatchHeap) Less(i, j int) bool { return h[i].less(h[j]) }
func (h writerBatchHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *writerBatchHeap) Push(x any)        { *h = append(*h, x.(*writerBatch)) }
func (h *writerBatchHeap) Pop() any {
	old := *h
	n := len(old)
	b := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return b
}

var (
	writerQueueMutex   sync.Mutex
	writerQueue        writerBatchHeap
	writerQueueSeq     uint64
	writerQueueNotify  = make(chan struct{}, 1)
	writerQueueEntries atomic.Int64
)

// EnqueueForWriter queues a batch of entries for delivery to WriterChan.
// Batches from logs with earlier END_EXCLUSIVE timestamps are delivered first;
// batches with equal priority are delivered in the order they were enqueued.
// The returned channel is closed once every entry has been sent to WriterChan.
func EnqueueForWriter(endExclusive *time.Time, entries []NewLogEntry) <-chan struct{} {
	b := &writerBatch{
		endExclusive: endExclusive,
		entries:      entries,
		dispatched:   make(chan struct{}),
	}
	if len(entries) == 0 {
		close(b.dispatched)
		return b.dispatched
	}

	writerQueueMutex.Lock()
	b.seq = writerQueueSeq
	writerQueueSeq++
	heap.Push(&writerQueue, b)
	writerQueueEntries.Add(int64(len(entries)))
	writerQueueMutex.Unlock()

	select {
	case writerQueueNotify <- struct{}{}:
	default:
	}
	return b.dispatched
}

// WriterQueueLen returns the number of entries queued but not yet sent to
// WriterChan.
func WriterQueueLen() int {
	return int(writerQueueEntries.Load())
}

func popWriterBatch() *writerBatch {
	writerQueueMutex.Lock()
	defer writerQueueMutex.Unlock()
	if len(writerQueue) == 0 {
		return nil
	}
	return heap.Pop(&writerQueue).(*writerBatch)
}

// WriterDispatcher feeds WriterChan from the priority queue, one batch at a
// time, until ctx is canceled.
func WriterDispatcher(ctx context.Context) {
	for {
		b := popWriterBatch()
		if b == nil {
			select {
			case <-writerQueueNotify:
				continue
			case <-ctx.Done():
				return
			}
		}

		for _, entry := range b.entries {
			select {
			case WriterChan <- entry:
				writerQueueEntries.Add(-1)
			case <-ctx.Done():
				return
			}
		}
		close(b.dispatched)
	}
}
