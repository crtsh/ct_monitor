package ct

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crtsh/ct_monitor/config"
	"github.com/crtsh/ct_monitor/logger"
	"github.com/crtsh/ct_monitor/msg"
	"github.com/crtsh/ct_monitor/utils"
)

type getEntries struct {
	ctx            context.Context
	ctLogID        int
	start          int64
	end            int64
	chan_serialize chan struct{}
	isBuffered     bool // Whether this call is counted in bufferedEntries.
}

// getEntriesWG tracks all in-flight callRFC6962GetEntries /
// callStaticGetEntries goroutines so that GetEntriesLauncher can wait for
// them to finish before signalling shutdown.  Without this, child goroutines
// can still be mid-call on pgx connections (notably connIssuerFetcher via
// certwatch.FetchIssuer) when certwatch.Close() runs, which trips pgconn's
// "slow write timer already active" assertion.
var getEntriesWG sync.WaitGroup

func GetEntriesLauncher(ctx context.Context) {
	logger.Logger.Info("Started GetEntriesLauncher")

	for {
		select {
		// Launch get-entries calls as required, then fire a timer when it's time to do it again.
		case <-time.After(launchGetEntries(ctx)):
		// Respond to graceful shutdown requests.
		case <-ctx.Done():
			// Wait for all in-flight child goroutines to exit before signalling
			// shutdown, so that certwatch.Close() can close pgx connections
			// without racing in-flight DB calls.
			getEntriesWG.Wait()
			msg.ShutdownWG.Done()
			logger.Logger.Info("Stopped GetEntriesLauncher")
			return
		}
	}
}

// bufferedEntries is the number of log entries covered by get-entries calls
// that have been launched but whose entries have not yet been dispatched to
// the newEntriesWriter.  It is bounded by config.CTLogs.MaxBufferedEntries, so
// that memory use does not grow with the number of logs.
var bufferedEntries atomic.Int64

// BufferedEntries returns the number of log entries that have been (or are
// being) fetched but not yet dispatched to the newEntriesWriter.
func BufferedEntries() int64 {
	return bufferedEntries.Load()
}

func launchGetEntries(ctx context.Context) time.Duration {
	syncMutex.Lock()
	// Launch get-entries calls in ingestion priority order (see
	// msg.EnqueueForWriter), so that when the buffered entries budget is
	// constrained it goes to older logs first.
	ids := make([]int, 0, len(ctlog))
	for id := range ctlog {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b int) int {
		ea, eb := ctlog[a].EndExclusive, ctlog[b].EndExclusive
		switch {
		case ea.Valid && !eb.Valid:
			return -1
		case !ea.Valid && eb.Valid:
			return 1
		case ea.Valid && !ea.Time.Equal(eb.Time):
			return ea.Time.Compare(eb.Time)
		}
		return cmp.Compare(a, b)
	})

launchLoop:
	for _, id := range ids {
		ctl := ctlog[id]
		if ctl.isActive && !ctl.isTestLog {
			for j := ctl.httpInFlight; (j < ctl.RequestsConcurrent) && (len(ctl.getEntries) < 2*ctl.RequestsConcurrent) && (ctl.latestQueuedEntryID < (ctl.TreeSize - 1)); j++ {
				// Prepare a new get-entries call.
				ge := getEntries{
					ctx:            ctx,
					ctLogID:        id,
					start:          ctl.latestQueuedEntryID + 1,
					end:            ctl.latestQueuedEntryID + ctl.BatchSize, // ctl.BatchSize is hard-coded to 256 for Static logs.
					chan_serialize: make(chan struct{}, 1),
				}
				if ge.end%ctl.BatchSize != ctl.BatchSize-1 {
					ge.end -= (ge.end%ctl.BatchSize + 1)
					if ge.end-ge.start <= 0 {
						ge.end += ctl.BatchSize
					}
				}
				if ge.end > ctl.TreeSize-1 {
					ge.end = ctl.TreeSize - 1
				}
				// Stop launching (for this and all lower priority logs) once the buffered entries budget is exhausted.
				nEntries := ge.end - ge.start + 1
				if buffered := bufferedEntries.Load(); buffered > 0 && buffered+nEntries > config.Config.CTLogs.MaxBufferedEntries {
					break launchLoop
				}
				bufferedEntries.Add(nEntries)
				ge.isBuffered = true
				ctl.getEntries[ge.start] = &ge
				ctl.latestQueuedEntryID = ge.end

				// Signal the first get-entries goroutine to proceed to entry writing.
				if !ctl.anyQueuedYet {
					ctl.anyQueuedYet = true // Each subsequent get-entries goroutine will need to wait to be signaled by the preceding one.
					ge.chan_serialize <- struct{}{}
				}
				getEntriesWG.Add(1)
				ctl.httpInFlight++
				if ctl.Type == "static" || strings.Contains(ctl.Url, "trustasia.com/log2026") {
					go ge.callStaticGetEntries()
				} else {
					go ge.callRFC6962GetEntries()
				}
			}
		}
	}
	syncMutex.Unlock()

	return config.Config.CTLogs.GetEntriesLauncherFrequency
}

// writeEntries waits for serialized access for this log, queues the processed
// entries for the newEntriesWriter (prioritized by the log's END_EXCLUSIVE),
// passes serialized access to the next get-entries call, then waits for the
// entries to be dispatched before releasing this call's slot.  Signalling the
// next call before waiting keeps the log's subsequent batches queued at the
// same priority; holding the slot until dispatch stops deprioritized logs
// from downloading (and buffering) an unbounded number of entries.
func (ge *getEntries) writeEntries(processedEntries []msg.NewLogEntry) {
	select {
	case <-ge.chan_serialize:
	case <-ge.ctx.Done():
		return
	}

	syncMutex.RLock()
	var endExclusive *time.Time
	if ee := ctlog[ge.ctLogID].EndExclusive; ee.Valid {
		endExclusive = &ee.Time
	}
	syncMutex.RUnlock()
	dispatched := msg.EnqueueForWriter(endExclusive, processedEntries)

	// Signal the next get-entries call to proceed with serialized access.
	for {
		syncMutex.RLock()
		if geNext := ctlog[ge.ctLogID].getEntries[ge.end+1]; geNext != nil {
			geNext.chan_serialize <- struct{}{}
			syncMutex.RUnlock()
			break
		} else if !ctlog[ge.ctLogID].isActive && len(ctlog[ge.ctLogID].getEntries) == 1 {
			// This is the last goroutine for a log that has just been deactivated, so we don't need to signal another get-entries call.
			syncMutex.RUnlock()
			break
		} else { // Next get-entries call not yet launched, so wait then retry.
			syncMutex.RUnlock()
			if !ctxSleep(ge.ctx, config.Config.CTLogs.GetEntriesLauncherFrequency) {
				return
			}
		}
	}

	select {
	case <-dispatched:
	case <-ge.ctx.Done():
		return
	}

	// Remove this get-entries call from the map, so that further get-entries calls can be launched.
	syncMutex.Lock()
	delete(ctlog[ge.ctLogID].getEntries, ge.start)
	syncMutex.Unlock()
	ge.releaseBufferedEntries()
}

// releaseBufferedEntries stops counting this call in bufferedEntries.
func (ge *getEntries) releaseBufferedEntries() {
	if ge.isBuffered {
		bufferedEntries.Add(-(ge.end - ge.start + 1))
		ge.isBuffered = false
	}
}

// reserveBufferedEntries (re)starts counting this call in bufferedEntries.
// This happens unconditionally (i.e., it may exceed the budget), because a
// call that previously failed may be blocking later calls for the same log
// that already hold some of the budget.
func (ge *getEntries) reserveBufferedEntries() {
	if !ge.isBuffered {
		bufferedEntries.Add(ge.end - ge.start + 1)
		ge.isBuffered = true
	}
}

// newGetEntriesBackoff returns the retry backoff used for failed get-entries
// and tile data requests: 2s, doubling after each consecutive failure, up to
// 32s.
func newGetEntriesBackoff() utils.Backoff {
	return utils.Backoff{Min: 2 * time.Second, Max: 32 * time.Second}
}

// ctxSleep sleeps for d or until ctx is canceled.  It returns true if the
// full duration elapsed, false if ctx was canceled first.
func ctxSleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
