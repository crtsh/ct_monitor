package msg

import (
	"container/heap"
	"context"
	"sync"
	"sync/atomic"
)

// writerBatch is one get-entries call's worth of entries, queued for delivery
// to WriterChan.
type writerBatch struct {
	ctLogID    int
	priority   int64 // Lower values are dispatched first.
	seq        uint64
	entries    []NewLogEntry
	dispatched chan struct{}
}

// less reports whether a should be dispatched before b.  Lower priority values
// take precedence; ties are dispatched in FIFO order.
func (a *writerBatch) less(b *writerBatch) bool {
	if a.priority != b.priority {
		return a.priority < b.priority
	}
	return a.seq < b.seq
}

// pendingLog tracks a log's batches that are queued or being dispatched.
type pendingLog struct {
	nBatches int
	priority int64 // Of the most recently enqueued batch.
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
	writerQueuePending = make(map[int]*pendingLog) // ct_log_id -> pending batches.
)

// EnqueueForWriter queues a batch of entries from ct_log_id ctLogID for
// delivery to WriterChan.  Batches with lower priority values are delivered
// first; batches with equal priority are delivered in the order they were
// enqueued.  A log's batches are always delivered in the order they were
// enqueued, even if the log's priority improves while earlier batches are
// pending, because the max(entry_id) per log on the DB is the resume point on
// restart.  The returned channel is closed once every entry has been sent to
// WriterChan.
func EnqueueForWriter(ctLogID int, priority int64, entries []NewLogEntry) <-chan struct{} {
	b := &writerBatch{
		ctLogID:    ctLogID,
		priority:   priority,
		entries:    entries,
		dispatched: make(chan struct{}),
	}
	if len(entries) == 0 {
		close(b.dispatched)
		return b.dispatched
	}

	writerQueueMutex.Lock()
	if p := writerQueuePending[ctLogID]; p == nil {
		writerQueuePending[ctLogID] = &pendingLog{nBatches: 1, priority: priority}
	} else {
		// Don't let this batch overtake the log's earlier batches.
		b.priority = max(priority, p.priority)
		p.priority = b.priority
		p.nBatches++
	}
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
		writerQueueMutex.Lock()
		p := writerQueuePending[b.ctLogID]
		if p.nBatches--; p.nBatches == 0 {
			delete(writerQueuePending, b.ctLogID)
		}
		writerQueueMutex.Unlock()
		close(b.dispatched)
	}
}
