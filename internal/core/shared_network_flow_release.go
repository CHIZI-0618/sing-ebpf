//go:build with_ebpf && (linux || android)

package core

import (
	"time"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// sharedFlowState is userspace's record of a flow it has looked up: how many
// sessions hold it, and, once none does, when its last release was. The
// record stays until the release grace ends, so one map serves both live
// flows and released flows waiting to be deleted.
type sharedFlowState struct {
	references uint32
	// releasedNS is the monotonic time of the last release while references
	// is zero, the clock of the kernel's last_seen_ns; a later last_seen_ns
	// means the flow was reused after the release.
	releasedNS uint64
}

// sharedFlowRelease is one release waiting out its grace in the queue, which
// ends sharedNetworkFlowReleaseGrace after releasedNS. A queued release that a
// retain or a later release superseded no longer matches the flow's state and
// is skipped.
type sharedFlowRelease struct {
	flow       SharedPacketRewriteFlowHandle
	releasedNS uint64
}

func (r *sharedFlowRelease) dueNS() uint64 {
	return r.releasedNS + uint64(sharedNetworkFlowReleaseGrace)
}

// monotonicNS places now on the monotonic clock of releasedNS. Callers pass
// the current time, or a later one to process releases ahead of time.
func monotonicNS(now time.Time) uint64 {
	return monotonicNowNS() + uint64(max(time.Until(now), 0))
}

// sharedFlowReleaseQueue holds releases in deadline order, which is release
// order because they share a grace. It is a list of fixed-size chunks: the
// queue holds every release of the last grace, thousands after a burst, and
// chunks are freed as they are consumed, where a growing slice would keep up
// to twice its peak and copy itself on every growth.
type sharedFlowReleaseQueue struct {
	head      *sharedFlowReleaseChunk
	tail      *sharedFlowReleaseChunk
	headIndex int
	spare     *sharedFlowReleaseChunk
}

const sharedFlowReleaseChunkSize = 256

type sharedFlowReleaseChunk struct {
	releases [sharedFlowReleaseChunkSize]sharedFlowRelease
	length   int
	next     *sharedFlowReleaseChunk
}

func (q *sharedFlowReleaseQueue) idle() bool {
	return q.head == nil || (q.head == q.tail && q.headIndex == q.head.length)
}

func (q *sharedFlowReleaseQueue) push(release sharedFlowRelease) {
	if q.tail == nil || q.tail.length == sharedFlowReleaseChunkSize {
		chunk := q.spare
		if chunk != nil {
			q.spare = nil
		} else {
			chunk = new(sharedFlowReleaseChunk)
		}
		if q.tail == nil {
			q.head = chunk
			q.headIndex = 0
		} else {
			q.tail.next = chunk
		}
		q.tail = chunk
	}
	q.tail.releases[q.tail.length] = release
	q.tail.length++
}

func (q *sharedFlowReleaseQueue) peek() *sharedFlowRelease {
	if q.idle() {
		return nil
	}
	return &q.head.releases[q.headIndex]
}

func (q *sharedFlowReleaseQueue) pop() sharedFlowRelease {
	chunk := q.head
	release := chunk.releases[q.headIndex]
	chunk.releases[q.headIndex] = sharedFlowRelease{}
	q.headIndex++
	if q.headIndex == chunk.length {
		// Keep one consumed chunk for the next push; let the rest go.
		next := chunk.next
		*chunk = sharedFlowReleaseChunk{}
		if q.spare == nil {
			q.spare = chunk
		}
		q.head, q.headIndex = next, 0
		if next == nil {
			q.tail = nil
		}
	}
	return release
}

// sharedFlowBookkeepingShrink is the size from which an emptied flow map is
// dropped instead of kept: a Go map keeps its peak allocation, so a burst of
// short flows would otherwise pin its memory.
const sharedFlowBookkeepingShrink = 1024

// sharedFlowUsageWakeSteps divides the flow map capacity into the steps at
// which a rising known usage wakes the janitor to check for pressure. Waking
// on every flow instead costs the janitor two wakes per connection.
const sharedFlowUsageWakeSteps = 64

// ReleaseFlow drops one userspace reference. The last release keeps the
// flow's kernel state for sharedNetworkFlowReleaseGrace before deleting it.
// TCP needs the grace for a client that reopens from the tuple of a connection
// that just closed. UDP needs it for a datagram the ingress program already
// rewrote with the flow's token while its session was evicted or timed out:
// that datagram reaches the token listener after the release, and deleting
// the flow first would leave it without an original destination. When the
// listener's reader falls behind, such a datagram can wait hundreds of
// milliseconds in the socket queue.
func (b *SharedPacketRewriteBackend) ReleaseFlow(flow *SharedPacketRewriteFlowHandle) error {
	if b == nil || flow == nil {
		return nil
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil {
		return nil
	}
	b.flowAccess.Lock()
	defer b.flowAccess.Unlock()
	if !b.releaseFlowReferenceLocked(*flow) {
		return nil
	}
	b.deferFlowReleaseLocked(*flow, time.Now())
	return nil
}

func (b *SharedPacketRewriteBackend) retainFlowLocked(flow SharedPacketRewriteFlowHandle) {
	if b.flows == nil {
		b.flows = make(map[SharedPacketRewriteFlowHandle]sharedFlowState)
	}
	// Any queued release of the flow is superseded and skipped when popped.
	state := b.flows[flow]
	state.references++
	state.releasedNS = 0
	b.flows[flow] = state
	b.flowsPeak = max(b.flowsPeak, len(b.flows))
	b.noteFlowUsageLocked()
}

// releaseFlowReferenceLocked drops one reference and reports whether it was
// the last. The flow's record stays, with no references, for its release.
func (b *SharedPacketRewriteBackend) releaseFlowReferenceLocked(flow SharedPacketRewriteFlowHandle) bool {
	state, loaded := b.flows[flow]
	if !loaded || state.references == 0 {
		return false
	}
	state.references--
	b.flows[flow] = state
	return state.references == 0
}

func (b *SharedPacketRewriteBackend) deferFlowReleaseLocked(flow SharedPacketRewriteFlowHandle, now time.Time) {
	releasedNS := monotonicNS(now)
	b.flows[flow] = sharedFlowState{releasedNS: releasedNS}
	idle := b.flowReleaseQueue.idle()
	b.flowReleaseQueue.push(sharedFlowRelease{flow: flow, releasedNS: releasedNS})
	// Later releases have later deadlines, so only the first release of an
	// idle queue can move the janitor's timer earlier.
	if idle {
		b.signalFlowWake()
	}
}

// forgetFlowLocked drops a flow's record once its release is processed.
func (b *SharedPacketRewriteBackend) forgetFlowLocked(flow SharedPacketRewriteFlowHandle) {
	delete(b.flows, flow)
	if len(b.flows) == 0 && b.flowsPeak > sharedFlowBookkeepingShrink {
		b.flows = nil
		b.flowsPeak = 0
	}
	b.noteFlowUsageLocked()
}

// supersededReleaseLocked reports whether a queued release no longer stands:
// the flow was retained again, or released again later.
func (b *SharedPacketRewriteBackend) supersededReleaseLocked(release *sharedFlowRelease) bool {
	state, loaded := b.flows[release.flow]
	return !loaded || state.references != 0 || state.releasedNS != release.releasedNS
}

// nextReleaseLocked drops superseded releases off the queue head and returns
// the next release that stands, or nil when none is queued.
func (b *SharedPacketRewriteBackend) nextReleaseLocked() *sharedFlowRelease {
	for release := b.flowReleaseQueue.peek(); release != nil; release = b.flowReleaseQueue.peek() {
		if !b.supersededReleaseLocked(release) {
			return release
		}
		b.flowReleaseQueue.pop()
	}
	return nil
}

func (b *SharedPacketRewriteBackend) noteFlowUsageLocked() {
	step := max(b.mapCapacity.Proxy/sharedFlowUsageWakeSteps, 1)
	level := uint32(len(b.flows)) / step
	switch {
	case level > b.flowUsageWakeLevel:
		b.flowUsageWakeLevel = level
		b.signalFlowWake()
	case level+1 < b.flowUsageWakeLevel:
		// Lower the mark with one step of hysteresis, so usage hovering at
		// a step boundary does not wake the janitor on every flow.
		b.flowUsageWakeLevel = level + 1
	}
}

func (b *SharedPacketRewriteBackend) signalFlowWake() {
	select {
	case b.flowWake <- struct{}{}:
	default:
	}
}

// FlowWake signals the shared flow janitor: the release queue got its first
// release, known usage rose by a step, or maintenance was requested.
func (b *SharedPacketRewriteBackend) FlowWake() <-chan struct{} {
	if b == nil {
		return nil
	}
	return b.flowWake
}

// NextFlowReleaseDelay returns how long until the next queued release is due.
func (b *SharedPacketRewriteBackend) NextFlowReleaseDelay(now time.Time) (time.Duration, bool) {
	if b == nil {
		return 0, false
	}
	b.flowAccess.Lock()
	defer b.flowAccess.Unlock()
	next := b.nextReleaseLocked()
	if next == nil {
		return 0, false
	}
	nowNS := monotonicNS(now)
	if due := next.dueNS(); due > nowNS {
		return time.Duration(due - nowNS), true
	}
	return 0, true
}

// FlushReleasedFlows deletes the kernel state of flows whose release grace has
// expired, in release order, processing at most budget releases. It takes the
// flow lock per release rather than for the whole pass: a pass can delete
// thousands of flows after a burst, and holding the lock throughout would
// stall every new flow's lookup on the packet path behind it.
func (b *SharedPacketRewriteBackend) FlushReleasedFlows(now time.Time, budget uint32) (uint32, error) {
	if b == nil {
		return 0, errBackendClosed
	}
	if budget == 0 {
		return 0, unix.EINVAL
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil {
		return 0, errBackendClosed
	}
	nowNS := monotonicNS(now)
	var removed uint32
	var flushErr error
	for processed := uint32(0); processed < budget; processed++ {
		flowRemoved, more, err := b.flushNextReleaseLocked(nowNS)
		if err != nil {
			flushErr = E.Errors(flushErr, err)
		}
		if flowRemoved {
			removed++
		}
		if !more {
			break
		}
	}
	return removed, flushErr
}

// flushNextReleaseLocked processes the next release if it is due. more is
// false once no due release is queued. Caller holds b.access for reading.
func (b *SharedPacketRewriteBackend) flushNextReleaseLocked(nowNS uint64) (removed bool, more bool, err error) {
	b.flowAccess.Lock()
	defer b.flowAccess.Unlock()
	next := b.nextReleaseLocked()
	if next == nil || next.dueNS() > nowNS {
		return false, false, nil
	}
	release := b.flowReleaseQueue.pop()
	b.forgetFlowLocked(release.flow)
	removed, err = b.deleteReleasedFlowLocked(release.flow, release.releasedNS)
	return removed, true, err
}
