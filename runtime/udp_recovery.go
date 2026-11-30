//go:build with_ebpf && (linux || android)

package runtime

import (
	"container/heap"
	"context"
	"net/netip"
	"sync"
	"time"

	core "github.com/CHIZI-0618/sing-ebpf"
)

// UDPRecoveryBackend is the mechanism-level recovery surface required by the
// scheduler. CgroupBackend implements it directly.
type UDPRecoveryBackend interface {
	SweepUDPRecovery(maxIdle time.Duration, budget uint32) (core.UDPRecoverySweepResult, error)
	DeleteUDPRecovery(listener netip.AddrPort, socketCookie uint64, networkGeneration uint32, releasedAtNS uint64) (bool, error)
	UDPReleaseNotificationDrops() (uint64, error)
	IsClosed() bool
}

// UDPRecoverySchedule configures bounded recovery work. Zero values select
// conservative defaults suitable for Android and ordinary Linux hosts.
type UDPRecoverySchedule struct {
	MaxIdle          time.Duration
	SweepBudget      uint32
	QueueSize        int
	Continuation     time.Duration
	FallbackInterval time.Duration
	WatchdogInterval time.Duration
}

// UDPRecoveryHooks report scheduler outcomes without coupling the runtime to
// an application logger or diagnostics model.
type UDPRecoveryHooks struct {
	Debug         func(operation string, err error)
	QueueOverflow func(at time.Time)
}

// UDPRecoveryScheduler owns release-event buffering, deadline cleanup and
// bounded loss recovery. Ring-buffer events are an acceleration path; map
// state remains the source of truth after an observed loss or reader failure.
type UDPRecoveryScheduler struct {
	backend UDPRecoveryBackend
	config  UDPRecoverySchedule
	hooks   UDPRecoveryHooks

	access        sync.Mutex
	cancel        context.CancelFunc
	done          chan struct{}
	events        chan core.UDPReleaseEvent
	sweepWake     chan struct{}
	expiryWake    chan struct{}
	readerError   chan struct{}
	pendingExpiry bool
	stopped       bool
}

const (
	defaultUDPRecoveryMaxIdle          = 30 * time.Second
	defaultUDPRecoverySweepBudget      = 1024
	defaultUDPRecoveryQueueSize        = 1024
	defaultUDPRecoveryContinuation     = 100 * time.Millisecond
	defaultUDPRecoveryFallbackInterval = 10 * time.Second
	defaultUDPRecoveryWatchdogInterval = 10 * time.Second
)

func NewUDPRecoveryScheduler(backend UDPRecoveryBackend, config UDPRecoverySchedule, hooks UDPRecoveryHooks) *UDPRecoveryScheduler {
	if config.MaxIdle <= 0 {
		config.MaxIdle = defaultUDPRecoveryMaxIdle
	}
	if config.SweepBudget == 0 {
		config.SweepBudget = defaultUDPRecoverySweepBudget
	}
	if config.QueueSize <= 0 {
		config.QueueSize = defaultUDPRecoveryQueueSize
	}
	if config.Continuation <= 0 {
		config.Continuation = defaultUDPRecoveryContinuation
	}
	if config.FallbackInterval <= 0 {
		config.FallbackInterval = defaultUDPRecoveryFallbackInterval
	}
	if config.WatchdogInterval <= 0 {
		config.WatchdogInterval = defaultUDPRecoveryWatchdogInterval
	}
	return &UDPRecoveryScheduler{backend: backend, config: config, hooks: hooks}
}

// Start begins scheduling once. eventDriven selects the release-ring path;
// false retains the bounded periodic compatibility scan. A stopped scheduler
// cannot restart; create a new owner for a replacement backend.
func (s *UDPRecoveryScheduler) Start(parent context.Context, eventDriven bool) bool {
	if s == nil || s.backend == nil {
		return false
	}
	s.access.Lock()
	defer s.access.Unlock()
	if s.cancel != nil || s.stopped {
		return false
	}
	ctx, cancel := context.WithCancel(parent)
	s.cancel = cancel
	s.done = make(chan struct{})
	if eventDriven {
		s.events = make(chan core.UDPReleaseEvent, s.config.QueueSize)
		s.sweepWake = make(chan struct{}, 1)
		s.expiryWake = make(chan struct{}, 1)
		s.readerError = make(chan struct{}, 1)
		if s.pendingExpiry {
			s.pendingExpiry = false
			s.expiryWake <- struct{}{}
		}
	} else {
		s.pendingExpiry = false
	}
	go s.run(ctx, s.done)
	return true
}

func (s *UDPRecoveryScheduler) Stop() {
	if s == nil {
		return
	}
	s.access.Lock()
	s.stopped = true
	if s.cancel == nil {
		s.pendingExpiry = false
		s.access.Unlock()
		return
	}
	cancel, done := s.cancel, s.done
	s.access.Unlock()
	cancel()
	<-done
	s.access.Lock()
	s.events, s.sweepWake, s.expiryWake, s.readerError = nil, nil, nil, nil
	s.pendingExpiry = false
	s.access.Unlock()
}

// Enqueue adds one release event without blocking the ring-buffer reader. A
// full queue requests a bounded map recovery pass and reports the userspace
// loss separately from kernel ring-buffer drops.
func (s *UDPRecoveryScheduler) Enqueue(event core.UDPReleaseEvent) bool {
	if s == nil {
		return false
	}
	s.access.Lock()
	queue := s.events
	if s.stopped {
		s.access.Unlock()
		return false
	}
	if queue != nil {
		select {
		case queue <- event:
			s.access.Unlock()
			return true
		default:
		}
	}
	s.access.Unlock()
	if queue == nil {
		return false
	}
	if s.hooks.QueueOverflow != nil {
		s.hooks.QueueOverflow(time.Now())
	}
	s.RequestSweep()
	return false
}

func (s *UDPRecoveryScheduler) RequestSweep() { s.wake(func() chan struct{} { return s.sweepWake }) }

func (s *UDPRecoveryScheduler) ReaderFailed() { s.wake(func() chan struct{} { return s.readerError }) }

// RequestExpirySweep survives calls made before Start, which occur when a
// listener rejects startup traffic before the cgroup backend is attached.
func (s *UDPRecoveryScheduler) RequestExpirySweep() {
	if s == nil {
		return
	}
	s.access.Lock()
	if s.stopped {
		s.access.Unlock()
		return
	}
	wake := s.expiryWake
	if wake == nil {
		s.pendingExpiry = true
		s.access.Unlock()
		return
	}
	s.access.Unlock()
	coalescedWake(wake)
}

func (s *UDPRecoveryScheduler) wake(channel func() chan struct{}) {
	if s == nil {
		return
	}
	s.access.Lock()
	wake := channel()
	s.access.Unlock()
	if wake != nil {
		coalescedWake(wake)
	}
}

func coalescedWake(wake chan struct{}) {
	select {
	case wake <- struct{}{}:
	default:
	}
}

type udpRecoveryDeadline struct {
	event    core.UDPReleaseEvent
	deadline time.Time
}

type udpRecoveryDeadlineHeap []udpRecoveryDeadline

func (h udpRecoveryDeadlineHeap) Len() int           { return len(h) }
func (h udpRecoveryDeadlineHeap) Less(i, j int) bool { return h[i].deadline.Before(h[j].deadline) }
func (h udpRecoveryDeadlineHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *udpRecoveryDeadlineHeap) Push(value any)    { *h = append(*h, value.(udpRecoveryDeadline)) }
func (h *udpRecoveryDeadlineHeap) Pop() any {
	items := *h
	last := len(items) - 1
	entry := items[last]
	items[last] = udpRecoveryDeadline{}
	*h = items[:last]
	return entry
}

func (s *UDPRecoveryScheduler) debug(operation string, err error) {
	if s.hooks.Debug != nil {
		s.hooks.Debug(operation, err)
	}
}

func (s *UDPRecoveryScheduler) run(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	s.access.Lock()
	events, sweepWake := s.events, s.sweepWake
	expiryWake, readerError := s.expiryWake, s.readerError
	s.access.Unlock()
	if events == nil {
		s.runFallback(ctx)
		return
	}
	s.runEventDriven(ctx, events, sweepWake, expiryWake, readerError)
}

func (s *UDPRecoveryScheduler) runFallback(ctx context.Context) {
	timer := time.NewTimer(s.config.FallbackInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		result, err := s.backend.SweepUDPRecovery(s.config.MaxIdle, s.config.SweepBudget)
		if err != nil && !s.backend.IsClosed() {
			s.debug("sweep stale UDP recovery entries", err)
		}
		delay := s.config.FallbackInterval
		if err == nil && !result.Complete {
			delay = s.config.Continuation
		}
		timer.Reset(delay)
	}
}

func (s *UDPRecoveryScheduler) runEventDriven(ctx context.Context, events <-chan core.UDPReleaseEvent, sweepWake, expiryWake, readerError <-chan struct{}) {
	deadlines := make(udpRecoveryDeadlineHeap, 0, s.config.QueueSize)
	heap.Init(&deadlines)
	timer := time.NewTimer(time.Hour)
	stopUDPRecoveryTimer(timer)
	defer timer.Stop()
	watchdog := time.NewTicker(s.config.WatchdogInterval)
	defer watchdog.Stop()
	continuation := time.NewTimer(time.Hour)
	stopUDPRecoveryTimer(continuation)
	defer continuation.Stop()
	lossFollowup := time.NewTimer(time.Hour)
	stopUDPRecoveryTimer(lossFollowup)
	defer lossFollowup.Stop()

	var timerC, continuationC, lossFollowupC, fallbackC <-chan time.Time
	var fallbackTicker *time.Ticker
	defer func() {
		if fallbackTicker != nil {
			fallbackTicker.Stop()
		}
	}()
	var latestFollowupDue, passStartedAt time.Time
	var followupPending bool
	armLossFollowup := func(delay time.Duration) {
		stopUDPRecoveryTimer(lossFollowup)
		lossFollowup.Reset(max(delay, time.Millisecond))
		lossFollowupC = lossFollowup.C
	}
	scheduleLossFollowup := func() {
		due := time.Now().Add(s.config.MaxIdle)
		armDue := due
		if !latestFollowupDue.IsZero() && latestFollowupDue.Before(armDue) &&
			(passStartedAt.IsZero() || latestFollowupDue.After(passStartedAt)) {
			armDue = latestFollowupDue
		}
		if due.After(latestFollowupDue) {
			latestFollowupDue = due
		}
		if lossFollowupC == nil {
			armLossFollowup(time.Until(armDue))
		}
	}
	resetContinuation := func(delay time.Duration) {
		stopUDPRecoveryTimer(continuation)
		continuation.Reset(delay)
		continuationC = continuation.C
	}
	clearContinuation := func() {
		stopUDPRecoveryTimer(continuation)
		continuationC = nil
	}
	runSweep := func(reason string) {
		if passStartedAt.IsZero() {
			passStartedAt = time.Now()
		}
		result, err := s.backend.SweepUDPRecovery(s.config.MaxIdle, s.config.SweepBudget)
		if err != nil {
			if !s.backend.IsClosed() {
				s.debug("sweep UDP recovery after "+reason, err)
				resetContinuation(s.config.FallbackInterval)
			} else {
				clearContinuation()
				passStartedAt, latestFollowupDue = time.Time{}, time.Time{}
				followupPending = false
				stopUDPRecoveryTimer(lossFollowup)
				lossFollowupC = nil
			}
			return
		}
		if !result.Complete {
			resetContinuation(s.config.Continuation)
			return
		}
		clearContinuation()
		completedPassAt := passStartedAt
		passStartedAt = time.Time{}
		if !latestFollowupDue.IsZero() && latestFollowupDue.After(completedPassAt) {
			if followupPending {
				followupPending = false
				armLossFollowup(time.Millisecond)
			} else if lossFollowupC == nil {
				armLossFollowup(time.Until(latestFollowupDue))
			}
			return
		}
		followupPending = false
		latestFollowupDue = time.Time{}
		stopUDPRecoveryTimer(lossFollowup)
		lossFollowupC = nil
	}
	resetTimer := func() {
		if len(deadlines) == 0 {
			timerC = nil
			return
		}
		stopUDPRecoveryTimer(timer)
		timer.Reset(max(time.Until(deadlines[0].deadline), time.Duration(0)))
		timerC = timer.C
	}
	var lastKernelDrops uint64
	for {
		select {
		case <-ctx.Done():
			return
		case event := <-events:
			heap.Push(&deadlines, udpRecoveryDeadline{event: event, deadline: time.Now().Add(s.config.MaxIdle)})
			resetTimer()
		case <-sweepWake:
			scheduleLossFollowup()
			runSweep("userspace release queue overflow")
		case <-expiryWake:
			scheduleLossFollowup()
		case <-continuationC:
			continuationC = nil
			runSweep("partial scan continuation")
		case <-lossFollowupC:
			lossFollowupC = nil
			if passStartedAt.IsZero() {
				runSweep("UDP recovery deadline")
			} else {
				followupPending = true
			}
		case <-readerError:
			if fallbackTicker == nil {
				fallbackTicker = time.NewTicker(s.config.FallbackInterval)
				fallbackC = fallbackTicker.C
			}
			runSweep("release event reader failure")
		case <-fallbackC:
			runSweep("release event reader fallback")
		case <-timerC:
			now := time.Now()
			for len(deadlines) > 0 && !deadlines[0].deadline.After(now) {
				entry := heap.Pop(&deadlines).(udpRecoveryDeadline)
				_, err := s.backend.DeleteUDPRecovery(entry.event.Listener, entry.event.SocketCookie, entry.event.NetworkGeneration, entry.event.ReleasedAtNS)
				if err != nil && !s.backend.IsClosed() {
					s.debug("delete expired UDP recovery entry", err)
					resetContinuation(s.config.Continuation)
				}
			}
			resetTimer()
		case <-watchdog.C:
			drops, err := s.backend.UDPReleaseNotificationDrops()
			if err != nil {
				if !s.backend.IsClosed() {
					s.debug("read UDP release drop counter", err)
				}
				continue
			}
			if drops != lastKernelDrops {
				lastKernelDrops = drops
				scheduleLossFollowup()
				runSweep("kernel release notification loss")
			}
		}
	}
}

func stopUDPRecoveryTimer(timer *time.Timer) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}
