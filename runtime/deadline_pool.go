//go:build with_ebpf && (linux || android)

package runtime

import (
	"container/heap"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrDeadlinePoolCapacity = errors.New("deadline pool is at capacity")
	ErrDeadlinePoolClosed   = errors.New("deadline pool is closed")
)

type DeadlinePoolConfig[K comparable, V any] struct {
	Capacity    int64
	Shards      int
	IdleTimeout time.Duration
	InUseRetry  time.Duration
	Shard       func(K, int) int
	Close       func(V) error
}

type DeadlinePoolSnapshot struct {
	Count            int64
	Peak             int64
	Evicted          int64
	CapacityRejected int64
}

// DeadlinePool is a capacity-bounded, sharded resource pool. Acquire returns
// a lease that protects its value from idle and pressure eviction until
// Release. Reset and Close are deliberate whole-pool lifecycle events and may
// close values with outstanding leases.
type DeadlinePool[K comparable, V any] struct {
	config       DeadlinePoolConfig[K, V]
	shards       []deadlinePoolShard[K, V]
	createAccess sync.Mutex
	closed       atomic.Bool
	count        atomic.Int64
	peak         atomic.Int64
	evicted      atomic.Int64
	rejected     atomic.Int64
	sweepAccess  sync.Mutex
	sweepCancel  context.CancelFunc
	sweepWake    chan struct{}
	sweepDone    chan struct{}
}

type deadlinePoolShard[K comparable, V any] struct {
	access    sync.Mutex
	values    map[K]*deadlinePoolEntry[K, V]
	deadlines deadlinePoolHeap[K, V]
}

type deadlinePoolEntry[K comparable, V any] struct {
	key               K
	value             V
	lastUsed          atomic.Int64
	scheduledLastUsed int64
	heapIndex         int
	inUse             atomic.Int32
}

type deadlinePoolHeap[K comparable, V any] []*deadlinePoolEntry[K, V]

func (h deadlinePoolHeap[K, V]) Len() int { return len(h) }
func (h deadlinePoolHeap[K, V]) Less(left, right int) bool {
	return h[left].scheduledLastUsed < h[right].scheduledLastUsed
}
func (h deadlinePoolHeap[K, V]) Swap(left, right int) {
	h[left], h[right] = h[right], h[left]
	h[left].heapIndex = left
	h[right].heapIndex = right
}
func (h *deadlinePoolHeap[K, V]) Push(value any) {
	entry := value.(*deadlinePoolEntry[K, V])
	entry.heapIndex = len(*h)
	*h = append(*h, entry)
}
func (h *deadlinePoolHeap[K, V]) Pop() any {
	items := *h
	last := len(items) - 1
	entry := items[last]
	items[last] = nil
	entry.heapIndex = -1
	*h = items[:last]
	return entry
}

type DeadlinePoolLease[V any] struct {
	value   V
	entry   interface{ release() }
	release sync.Once
}

type deadlinePoolRelease[K comparable, V any] struct {
	entry *deadlinePoolEntry[K, V]
}

func (r deadlinePoolRelease[K, V]) release() {
	r.entry.inUse.Add(-1)
}

// Value returns the borrowed value. Finish using it before Release, Reset or Close.
func (l *DeadlinePoolLease[V]) Value() V {
	return l.value
}

// Release ends the lease once. It is safe to call again.
func (l *DeadlinePoolLease[V]) Release() {
	if l == nil {
		return
	}
	l.release.Do(l.entry.release)
}

// NewDeadlinePool creates a bounded pool without starting a sweeper. Capacity
// and IdleTimeout must be positive. Callbacks must not reenter the pool.
func NewDeadlinePool[K comparable, V any](config DeadlinePoolConfig[K, V]) *DeadlinePool[K, V] {
	if config.Capacity <= 0 {
		panic("deadline pool capacity must be positive")
	}
	if config.Shards <= 0 {
		config.Shards = 1
	}
	if config.IdleTimeout <= 0 {
		panic("deadline pool idle timeout must be positive")
	}
	if config.InUseRetry <= 0 {
		config.InUseRetry = min(config.IdleTimeout, time.Second)
	} else {
		config.InUseRetry = min(config.InUseRetry, config.IdleTimeout)
	}
	return &DeadlinePool[K, V]{
		config: config,
		shards: make([]deadlinePoolShard[K, V], config.Shards),
	}
}

func (p *DeadlinePool[K, V]) Snapshot() DeadlinePoolSnapshot {
	return DeadlinePoolSnapshot{
		Count:            p.count.Load(),
		Peak:             p.peak.Load(),
		Evicted:          p.evicted.Load(),
		CapacityRejected: p.rejected.Load(),
	}
}

// Acquire borrows a value until Release. At capacity it may evict an idle
// entry or return ErrDeadlinePoolCapacity if all values are in use.
func (p *DeadlinePool[K, V]) Acquire(key K, create func(K) (V, error)) (*DeadlinePoolLease[V], error) {
	if p.closed.Load() {
		return nil, ErrDeadlinePoolClosed
	}
	shard := p.shard(key)
	shard.access.Lock()
	if entry := shard.values[key]; entry != nil {
		lease := acquireDeadlinePoolEntry(entry)
		shard.access.Unlock()
		return lease, nil
	}
	shard.access.Unlock()

	p.createAccess.Lock()
	defer p.createAccess.Unlock()
	if p.closed.Load() {
		return nil, ErrDeadlinePoolClosed
	}
	shard.access.Lock()
	if entry := shard.values[key]; entry != nil {
		lease := acquireDeadlinePoolEntry(entry)
		shard.access.Unlock()
		return lease, nil
	}
	shard.access.Unlock()
	if p.count.Load() >= p.config.Capacity && !p.evictOldestIdle() {
		p.rejected.Add(1)
		return nil, ErrDeadlinePoolCapacity
	}
	value, err := create(key)
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixNano()
	entry := &deadlinePoolEntry[K, V]{
		key:               key,
		value:             value,
		scheduledLastUsed: now,
		heapIndex:         -1,
	}
	entry.lastUsed.Store(now)
	entry.inUse.Store(1)
	if p.closed.Load() {
		_ = p.closeValue(value)
		return nil, ErrDeadlinePoolClosed
	}
	shard.access.Lock()
	if shard.values == nil {
		shard.values = make(map[K]*deadlinePoolEntry[K, V])
	}
	shard.values[key] = entry
	heap.Push(&shard.deadlines, entry)
	shard.access.Unlock()
	p.addCount(1)
	p.requestSweep()
	return newDeadlinePoolLease(entry), nil
}

func acquireDeadlinePoolEntry[K comparable, V any](entry *deadlinePoolEntry[K, V]) *DeadlinePoolLease[V] {
	entry.lastUsed.Store(time.Now().UnixNano())
	entry.inUse.Add(1)
	return newDeadlinePoolLease(entry)
}

func newDeadlinePoolLease[K comparable, V any](entry *deadlinePoolEntry[K, V]) *DeadlinePoolLease[V] {
	return &DeadlinePoolLease[V]{value: entry.value, entry: deadlinePoolRelease[K, V]{entry: entry}}
}

func (p *DeadlinePool[K, V]) shard(key K) *deadlinePoolShard[K, V] {
	index := 0
	if p.config.Shard != nil {
		index = p.config.Shard(key, len(p.shards))
		if index < 0 {
			index = -index
		}
		index %= len(p.shards)
	}
	return &p.shards[index]
}

func (p *DeadlinePool[K, V]) addCount(delta int64) {
	updated := p.count.Add(delta)
	for {
		peak := p.peak.Load()
		if updated <= peak || p.peak.CompareAndSwap(peak, updated) {
			return
		}
	}
}

func (p *DeadlinePool[K, V]) evictOldestIdle() bool {
	for attempt := 0; attempt < 2; attempt++ {
		var selectedShard *deadlinePoolShard[K, V]
		var selectedEntry *deadlinePoolEntry[K, V]
		var selectedLastUsed int64
		for index := range p.shards {
			shard := &p.shards[index]
			shard.access.Lock()
			for _, entry := range shard.deadlines {
				lastUsed := entry.lastUsed.Load()
				if entry.inUse.Load() == 0 && (selectedEntry == nil || lastUsed < selectedLastUsed) {
					selectedShard = shard
					selectedEntry = entry
					selectedLastUsed = lastUsed
				}
			}
			shard.access.Unlock()
		}
		if selectedEntry == nil {
			return false
		}
		selectedShard.access.Lock()
		if selectedShard.values[selectedEntry.key] != selectedEntry || selectedEntry.inUse.Load() != 0 ||
			selectedEntry.lastUsed.Load() != selectedLastUsed || selectedEntry.heapIndex < 0 {
			selectedShard.access.Unlock()
			continue
		}
		heap.Remove(&selectedShard.deadlines, selectedEntry.heapIndex)
		delete(selectedShard.values, selectedEntry.key)
		_ = p.closeValue(selectedEntry.value)
		selectedShard.access.Unlock()
		p.count.Add(-1)
		p.evicted.Add(1)
		return true
	}
	return false
}

// Start launches idle sweeping until cancellation or Stop.
func (p *DeadlinePool[K, V]) Start(ctx context.Context) {
	p.sweepAccess.Lock()
	if p.sweepCancel != nil {
		p.sweepAccess.Unlock()
		return
	}
	sweepCtx, cancel := context.WithCancel(ctx)
	wake := make(chan struct{}, 1)
	done := make(chan struct{})
	p.sweepCancel = cancel
	p.sweepWake = wake
	p.sweepDone = done
	p.sweepAccess.Unlock()
	go p.runSweeper(sweepCtx, wake, done)
	p.requestSweep()
}

// Stop joins the sweeper. Entries remain available until Reset or Close.
func (p *DeadlinePool[K, V]) Stop() {
	p.sweepAccess.Lock()
	cancel := p.sweepCancel
	done := p.sweepDone
	p.sweepCancel = nil
	p.sweepWake = nil
	p.sweepDone = nil
	p.sweepAccess.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

func (p *DeadlinePool[K, V]) requestSweep() {
	p.sweepAccess.Lock()
	wake := p.sweepWake
	p.sweepAccess.Unlock()
	if wake == nil {
		return
	}
	select {
	case wake <- struct{}{}:
	default:
	}
}

func (p *DeadlinePool[K, V]) runSweeper(ctx context.Context, wake <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	timer := time.NewTimer(time.Hour)
	if !timer.Stop() {
		<-timer.C
	}
	defer timer.Stop()
	var timerChannel <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-timerChannel:
		}
		next, available := p.sweepIdleAt(time.Now())
		if !available {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timerChannel = nil
			continue
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(max(time.Duration(0), time.Until(next)))
		timerChannel = timer.C
	}
}

func (p *DeadlinePool[K, V]) sweepIdleAt(now time.Time) (time.Time, bool) {
	if p.closed.Load() {
		return time.Time{}, false
	}
	var next time.Time
	for index := range p.shards {
		shard := &p.shards[index]
		shard.access.Lock()
		for len(shard.deadlines) > 0 {
			entry := shard.deadlines[0]
			expires := time.Unix(0, entry.scheduledLastUsed).Add(p.config.IdleTimeout)
			if expires.After(now) {
				if next.IsZero() || expires.Before(next) {
					next = expires
				}
				break
			}
			lastUsed := entry.lastUsed.Load()
			if lastUsed != entry.scheduledLastUsed {
				entry.scheduledLastUsed = lastUsed
				heap.Fix(&shard.deadlines, entry.heapIndex)
				continue
			}
			if entry.inUse.Load() > 0 {
				entry.scheduledLastUsed = now.Add(p.config.InUseRetry - p.config.IdleTimeout).UnixNano()
				heap.Fix(&shard.deadlines, entry.heapIndex)
				continue
			}
			heap.Pop(&shard.deadlines)
			delete(shard.values, entry.key)
			_ = p.closeValue(entry.value)
			p.count.Add(-1)
			p.evicted.Add(1)
		}
		if len(shard.deadlines) > 0 {
			expires := time.Unix(0, shard.deadlines[0].scheduledLastUsed).Add(p.config.IdleTimeout)
			if next.IsZero() || expires.Before(next) {
				next = expires
			}
		}
		shard.access.Unlock()
	}
	return next, !next.IsZero()
}

// Reset closes all entries, including leased values, and permits reuse.
// Quiesce borrowers first.
func (p *DeadlinePool[K, V]) Reset() error {
	if p == nil || p.closed.Load() {
		return nil
	}
	return p.closeValues()
}

// Close rejects new acquisitions and closes all entries without waiting for
// leases. Stop the sweeper and quiesce borrowers separately.
func (p *DeadlinePool[K, V]) Close() error {
	if !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	return p.closeValues()
}

func (p *DeadlinePool[K, V]) closeValues() error {
	p.createAccess.Lock()
	defer p.createAccess.Unlock()
	var closeErr error
	for index := range p.shards {
		shard := &p.shards[index]
		shard.access.Lock()
		for key, entry := range shard.values {
			closeErr = errors.Join(closeErr, p.closeValue(entry.value))
			delete(shard.values, key)
			p.count.Add(-1)
		}
		for _, entry := range shard.deadlines {
			entry.heapIndex = -1
		}
		clear(shard.deadlines)
		shard.deadlines = shard.deadlines[:0]
		shard.access.Unlock()
	}
	p.requestSweep()
	return closeErr
}

func (p *DeadlinePool[K, V]) closeValue(value V) error {
	if p.config.Close == nil {
		return nil
	}
	return p.config.Close(value)
}
