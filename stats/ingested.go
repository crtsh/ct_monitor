package stats

import (
	"sync"
	"time"
)

// Windows are the periods over which ingestion statistics are reported.
var Windows = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}

const ringSeconds = 3600 // Must cover the longest window.

type bucket struct {
	second int64
	counts map[int]int64 // ct_log_id -> number of entries.
}

var (
	ingestedMutex  sync.Mutex
	ingested       [ringSeconds]bucket
	latestEntryIDs = make(map[int]int64) // ct_log_id -> highest entry_id written.
)

// RecordIngested records that n entries from ct_log_id ctLogID, the highest of
// which has entry_id latestEntryID, have been written to the database at time t.
func RecordIngested(t time.Time, ctLogID int, n int64, latestEntryID int64) {
	sec := t.Unix()
	ingestedMutex.Lock()
	b := &ingested[sec%ringSeconds]
	if b.second != sec || b.counts == nil {
		b.second = sec
		b.counts = make(map[int]int64)
	}
	b.counts[ctLogID] += n
	if latest, ok := latestEntryIDs[ctLogID]; !ok || latestEntryID > latest {
		latestEntryIDs[ctLogID] = latestEntryID
	}
	ingestedMutex.Unlock()
}

// LatestIngestedEntryID returns the highest entry_id from ct_log_id ctLogID
// that has been written to the database since startup, if any.
func LatestIngestedEntryID(ctLogID int) (int64, bool) {
	ingestedMutex.Lock()
	defer ingestedMutex.Unlock()
	latest, ok := latestEntryIDs[ctLogID]
	return latest, ok
}

// Ingested returns, for each ct_log_id, the number of entries written to the
// database during each of Windows (ending at now), in the same order as
// Windows.
func Ingested(now time.Time) map[int][]int64 {
	nowSec := now.Unix()
	result := make(map[int][]int64)
	ingestedMutex.Lock()
	defer ingestedMutex.Unlock()
	for i := range ingested {
		b := &ingested[i]
		age := nowSec - b.second
		if b.counts == nil || age < 0 || age >= ringSeconds {
			continue
		}
		for ctLogID, n := range b.counts {
			counts := result[ctLogID]
			if counts == nil {
				counts = make([]int64, len(Windows))
				result[ctLogID] = counts
			}
			for w, window := range Windows {
				if age < int64(window/time.Second) {
					counts[w] += n
				}
			}
		}
	}
	return result
}
