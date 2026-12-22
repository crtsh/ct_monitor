package ct

import (
	"cmp"
	"math"
	"slices"
	"time"
)

// NoPriorityGroup is the priority group of logs that have no START_INCLUSIVE;
// these are ingested last.
const NoPriorityGroup = math.MaxInt64

// assignPriorityGroups sets each (non-test) log's priorityGroup, which
// determines ingestion priority (lower values first).  Logs are grouped by
// START_INCLUSIVE: a group starts with the log that has the earliest
// START_INCLUSIVE not already grouped, and includes every log whose
// START_INCLUSIVE is less than 1 month later.  ("Less than 1 month apart" is
// not transitive, so it can't be used directly as a sort comparison.)  A
// group's value is the UnixNano of its earliest START_INCLUSIVE.
//
// syncMutex must be held for writing.
func assignPriorityGroups() {
	ids := make([]int, 0, len(ctlog))
	for id, ctl := range ctlog {
		ctl.priorityGroup = NoPriorityGroup
		if !ctl.isTestLog && ctl.StartInclusive.Valid {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a, b int) int {
		if c := ctlog[a].StartInclusive.Time.Compare(ctlog[b].StartInclusive.Time); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})

	var groupStart, groupEnd time.Time
	for i, id := range ids {
		si := ctlog[id].StartInclusive.Time
		if i == 0 || !si.Before(groupEnd) {
			groupStart = si
			groupEnd = si.AddDate(0, 1, 0)
		}
		ctlog[id].priorityGroup = groupStart.UnixNano()
	}
}
