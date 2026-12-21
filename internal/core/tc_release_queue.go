//go:build with_ebpf && (linux || android)

package core

import "time"

// tcReleasedBusyGrace replaces the release graces of return routes and
// assignments once a quarter of the map is waiting for them. At thousands of
// new flows a second the records of finished flows filled the maps within the
// full grace, and new flows were refused until it had passed. Packets refresh
// their record at most once a second, so the grace stays above that: a record
// in use never looks quiet.
const (
	tcReleasedBusyGrace       = 1250 * time.Millisecond
	tcReleasedBusyDenominator = 4
)

// tcReleaseGrace returns the grace for a queue of pending released records.
func tcReleaseGrace(grace time.Duration, pending int, capacity uint32) time.Duration {
	if capacity >= tcReleasedBusyDenominator && uint64(pending) >= uint64(capacity/tcReleasedBusyDenominator) {
		return min(grace, tcReleasedBusyGrace)
	}
	return grace
}

// tcReleaseQueue lists released records in release order, so maintenance finds
// those whose grace has passed without a map traversal. Entries from
// releasedHead on are pending. The owner's lock guards it.
type tcReleaseQueue[T interface{ releasedAt() uint64 }] struct {
	released     []T
	releasedHead int
}

func (q *tcReleaseQueue[T]) pendingLocked() int {
	return len(q.released) - q.releasedHead
}

// queueReleasedLocked records a record whose last consumer is gone. The queue
// holds at most limit entries; the oldest is dropped first and is still
// reclaimed by the map scan.
func (q *tcReleaseQueue[T]) queueReleasedLocked(entry T, limit uint32) {
	if limit == 0 {
		return
	}
	var zero T
	if q.pendingLocked() >= int(limit) {
		q.released[q.releasedHead] = zero
		q.releasedHead++
	}
	if q.releasedHead > 0 && q.releasedHead*2 >= len(q.released) {
		pending := copy(q.released, q.released[q.releasedHead:])
		clear(q.released[pending:])
		q.released = q.released[:pending]
		q.releasedHead = 0
	}
	q.released = append(q.released, entry)
}

// nextDueReleasedLocked pops the oldest released record once its grace has
// passed. An empty queue drops its backing array so a burst of short flows
// does not keep the memory.
func (q *tcReleaseQueue[T]) nextDueReleasedLocked(now, grace uint64) (T, bool) {
	var zero T
	if q.pendingLocked() == 0 {
		if cap(q.released) > 64 {
			q.released = nil
		} else {
			q.released = q.released[:0]
		}
		q.releasedHead = 0
		return zero, false
	}
	entry := q.released[q.releasedHead]
	if entry.releasedAt()+grace > now {
		return zero, false
	}
	q.released[q.releasedHead] = zero
	q.releasedHead++
	return entry, true
}

func (q *tcReleaseQueue[T]) releasedDueLocked(now, grace uint64) bool {
	return q.pendingLocked() != 0 && q.released[q.releasedHead].releasedAt()+grace <= now
}

// oldestDueLocked returns how long the oldest pending record still has to
// wait, zero when it is due.
func (q *tcReleaseQueue[T]) oldestDueLocked(now, grace uint64) time.Duration {
	if q.pendingLocked() == 0 {
		return 0
	}
	if due := q.released[q.releasedHead].releasedAt() + grace; due > now {
		return time.Duration(due - now)
	}
	return 0
}

// recordReleased adds one queue to the result: the longer queue, and the
// earlier deadline.
func (r *TCFlowSweepResult) recordReleased(pending int, due time.Duration) {
	if pending == 0 {
		return
	}
	if r.ReleasedPending == 0 || due < r.ReleasedDue {
		r.ReleasedDue = due
	}
	r.ReleasedPending = max(r.ReleasedPending, uint32(pending))
}
