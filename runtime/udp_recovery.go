//go:build with_ebpf && (linux || android)

package runtime

import (
	"container/heap"
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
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

type udpReleasedSocketReclaimer interface {
	ReclaimReleasedUDPSockets(budget uint32) (core.UDPSocketReclaimResult, error)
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
	PressureInterval time.Duration
	// EnableDestroyNotifications enables an experimental namespace-wide UDP
	// observer only for the compatibility reclaim path. It is off by default:
	// notification cost applies to other applications' UDP sockets as well.
	EnableDestroyNotifications bool
	// DestroyWatchdogInterval is the reconciliation interval after the actual
	// notification path is verified. Reader failure restores FallbackInterval.
	DestroyWatchdogInterval time.Duration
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

	access            sync.Mutex
	cancel            context.CancelFunc
	done              chan struct{}
	events            chan core.UDPReleaseEvent
	sweepWake         chan struct{}
	expiryWake        chan struct{}
	readerError       chan struct{}
	pendingExpiry     bool
	stopped           bool
	kernelDrops       atomic.Uint64
	kernelDropsKnown  atomic.Bool
	queueOverflows    atomic.Uint64
	deadlineOverflows atomic.Uint64
	readerFailures    atomic.Uint64
	sweeps            atomic.Uint64
	partialSweeps     atomic.Uint64
	sweepFailures     atomic.Uint64
	reclaimScans      atomic.Uint64
	reclaimScanned    atomic.Uint64
	reclaimedSockets  atomic.Uint64
	reclaimDuplicates atomic.Uint64
	reclaimSkips      atomic.Uint64
	reclaimSkipReason atomic.Value
	reclaimFailures   atomic.Uint64
	reclaimPressure   atomic.Bool
	pressureEntries   atomic.Uint64
	namespaceChecks   atomic.Uint64
	livenessDumps     atomic.Uint64
	livenessCookies   atomic.Uint64
	namespaceTimeNS   atomic.Uint64
	dumpTimeNS        atomic.Uint64
	reclaimBackend    atomic.Value
	destroyFallback   atomic.Value
	watchdogNS        atomic.Int64
	destroyEvents     atomic.Uint64
	destroyReclaimed  atomic.Uint64
	destroyLosses     atomic.Uint64
	destroyOverflows  atomic.Uint64
	destroyFailures   atomic.Uint64
	pressureRounds    uint32
	traversalStarted  time.Time
	traversalReclaims uint64
	reclaimRetryAt    time.Time
	reclaimRetryDelay time.Duration
}

// UDPRecoveryDiagnostics separates kernel notification loss from bounded
// userspace buffers. Reading it performs no map access or recovery work.
type UDPRecoveryDiagnostics struct {
	KernelEventDropsKnown        bool   `json:"kernel_event_drops_known"`
	KernelEventDrops             uint64 `json:"kernel_event_drops"`
	UserspaceQueueOverflows      uint64 `json:"userspace_queue_overflows"`
	DeadlineOverflows            uint64 `json:"deadline_overflows"`
	ReaderFailures               uint64 `json:"reader_failures"`
	Sweeps                       uint64 `json:"sweeps"`
	PartialSweeps                uint64 `json:"partial_sweeps"`
	SweepFailures                uint64 `json:"sweep_failures"`
	ReleasedSocketScans          uint64 `json:"released_socket_scans"`
	ReleasedSocketEntriesScanned uint64 `json:"released_socket_entries_scanned"`
	ReleasedSocketsReclaimed     uint64 `json:"released_sockets_reclaimed"`
	ReleasedSocketDuplicates     uint64 `json:"released_socket_candidate_duplicates"`
	ReleasedSocketScanSkips      uint64 `json:"released_socket_scan_skips"`
	ReleasedSocketSkipReason     string `json:"released_socket_skip_reason,omitempty"`
	ReleasedSocketScanFailures   uint64 `json:"released_socket_scan_failures"`
	ReleasedSocketPressure       bool   `json:"released_socket_pressure"`
	ReleasedSocketPressures      uint64 `json:"released_socket_pressures"`
	LivenessNamespaceChecks      uint64 `json:"liveness_namespace_checks"`
	LivenessDumps                uint64 `json:"liveness_dumps"`
	LivenessCookies              uint64 `json:"liveness_cookies"`
	LivenessNamespaceTimeNS      uint64 `json:"liveness_namespace_time_ns"`
	LivenessDumpTimeNS           uint64 `json:"liveness_dump_time_ns"`
	ReclaimBackend               string `json:"reclaim_backend,omitempty"`
	DestroyFallbackReason        string `json:"destroy_fallback_reason,omitempty"`
	ReconcileIntervalNS          int64  `json:"reconcile_interval_ns"`
	DestroyEvents                uint64 `json:"destroy_events"`
	DestroyReclaimed             uint64 `json:"destroy_reclaimed"`
	DestroyLossIncidents         uint64 `json:"destroy_loss_incidents"`
	DestroyQueueOverflows        uint64 `json:"destroy_queue_overflows"`
	DestroyReaderFailures        uint64 `json:"destroy_reader_failures"`
}

func (s *UDPRecoveryScheduler) Diagnostics() UDPRecoveryDiagnostics {
	if s == nil {
		return UDPRecoveryDiagnostics{}
	}
	skipReason, _ := s.reclaimSkipReason.Load().(string)
	backend, _ := s.reclaimBackend.Load().(string)
	fallback, _ := s.destroyFallback.Load().(string)
	return UDPRecoveryDiagnostics{
		KernelEventDropsKnown: s.kernelDropsKnown.Load(),
		KernelEventDrops:      s.kernelDrops.Load(), UserspaceQueueOverflows: s.queueOverflows.Load(),
		DeadlineOverflows: s.deadlineOverflows.Load(), ReaderFailures: s.readerFailures.Load(),
		Sweeps: s.sweeps.Load(), PartialSweeps: s.partialSweeps.Load(), SweepFailures: s.sweepFailures.Load(),
		ReleasedSocketScans: s.reclaimScans.Load(), ReleasedSocketsReclaimed: s.reclaimedSockets.Load(),
		ReleasedSocketEntriesScanned: s.reclaimScanned.Load(),
		ReleasedSocketDuplicates:     s.reclaimDuplicates.Load(),
		ReleasedSocketScanSkips:      s.reclaimSkips.Load(), ReleasedSocketSkipReason: skipReason,
		ReleasedSocketScanFailures: s.reclaimFailures.Load(),
		ReleasedSocketPressure:     s.reclaimPressure.Load(), ReleasedSocketPressures: s.pressureEntries.Load(),
		LivenessNamespaceChecks: s.namespaceChecks.Load(), LivenessDumps: s.livenessDumps.Load(),
		LivenessCookies: s.livenessCookies.Load(), LivenessNamespaceTimeNS: s.namespaceTimeNS.Load(),
		LivenessDumpTimeNS: s.dumpTimeNS.Load(),
		ReclaimBackend:     backend, DestroyFallbackReason: fallback, ReconcileIntervalNS: s.watchdogNS.Load(),
		DestroyEvents: s.destroyEvents.Load(), DestroyReclaimed: s.destroyReclaimed.Load(),
		DestroyLossIncidents: s.destroyLosses.Load(), DestroyQueueOverflows: s.destroyOverflows.Load(),
		DestroyReaderFailures: s.destroyFailures.Load(),
	}
}

func (s *UDPRecoveryScheduler) sweep() (core.UDPRecoverySweepResult, error) {
	s.sweeps.Add(1)
	result, err := s.backend.SweepUDPRecovery(s.config.MaxIdle, s.config.SweepBudget)
	if err != nil {
		s.sweepFailures.Add(1)
	} else if !result.Complete {
		s.partialSweeps.Add(1)
	}
	return result, err
}

func (s *UDPRecoveryScheduler) reclaim(backend udpReleasedSocketReclaimer) (core.UDPSocketReclaimResult, error) {
	if time.Now().Before(s.reclaimRetryAt) {
		reason, _ := s.reclaimSkipReason.Load().(string)
		return core.UDPSocketReclaimResult{Complete: true, Skipped: reason}, nil
	}
	result, err := backend.ReclaimReleasedUDPSockets(s.config.SweepBudget)
	// Account partial work even when namespace checks skip a dump or a dump
	// fails. Diagnostics never initiate procfs inspection or netlink I/O.
	s.namespaceChecks.Add(uint64(result.Liveness.NamespaceChecks))
	s.livenessDumps.Add(uint64(result.Liveness.Dumps))
	s.livenessCookies.Add(uint64(result.Liveness.Cookies))
	s.namespaceTimeNS.Add(uint64(result.Liveness.NamespaceTime))
	s.dumpTimeNS.Add(uint64(result.Liveness.DumpTime))
	s.reclaimScanned.Add(uint64(result.Scanned))
	switch {
	case err != nil:
		s.reclaimFailures.Add(1)
	case result.Skipped == core.UDPSocketReclaimNotRequired:
		s.reclaimRetryAt, s.reclaimRetryDelay = time.Time{}, 0
		s.leaveReclaimPressure()
	case result.Skipped != "":
		s.reclaimSkips.Add(1)
		s.reclaimSkipReason.Store(result.Skipped)
		// Repeated absence-based scans cannot help while liveness coverage
		// is unavailable. Back off before touching maps or procfs, but keep
		// the last pressure observation. Positive destroy events remain active.
		s.reclaimRetryDelay = min(max(s.config.FallbackInterval, 2*s.reclaimRetryDelay),
			max(s.config.FallbackInterval, 5*time.Minute))
		s.reclaimRetryAt = time.Now().Add(s.reclaimRetryDelay)
		s.traversalStarted = time.Now()
		s.traversalReclaims = 0
	default:
		s.reclaimRetryAt, s.reclaimRetryDelay = time.Time{}, 0
		s.reclaimScans.Add(1)
		s.reclaimedSockets.Add(uint64(result.Reclaimed))
		s.reclaimDuplicates.Add(uint64(result.Duplicates))
		s.updateReclaimPressure(result)
	}
	return result, err
}

func (s *UDPRecoveryScheduler) updateReclaimPressure(result core.UDPSocketReclaimResult) {
	s.traversalReclaims += uint64(result.Reclaimed)
	if result.Usage.Capacity == 0 {
		return
	}
	now := time.Now()
	elapsed := now.Sub(s.traversalStarted)
	projected := uint64(result.Usage.Entries)
	if elapsed > 0 {
		interval := time.Duration(s.watchdogNS.Load())
		if interval <= 0 {
			interval = s.config.FallbackInterval
		}
		projected += s.traversalReclaims * uint64(interval) / uint64(elapsed)
	}
	s.traversalStarted = now
	s.traversalReclaims = 0
	usage := core.MapUsage{Entries: uint32(min(projected, uint64(result.Usage.Capacity))), Capacity: result.Usage.Capacity}
	active, rounds, entered, _ := UpdateMapPressure(s.reclaimPressure.Load(), s.pressureRounds, usage, udpReclaimPressure)
	s.reclaimPressure.Store(active)
	s.pressureRounds = rounds
	if entered {
		s.pressureEntries.Add(1)
	}
}

func (s *UDPRecoveryScheduler) leaveReclaimPressure() {
	s.reclaimPressure.Store(false)
	s.pressureRounds = 0
	s.traversalStarted = time.Now()
	s.traversalReclaims = 0
}

var udpReclaimPressure = MapPressureHysteresis{EnterPercent: 70, ExitPercent: 50, ExitRounds: 3}

const (
	defaultUDPRecoveryMaxIdle          = 30 * time.Second
	defaultUDPRecoverySweepBudget      = 1024
	defaultUDPRecoveryQueueSize        = 1024
	defaultUDPRecoveryContinuation     = 100 * time.Millisecond
	defaultUDPRecoveryFallbackInterval = 10 * time.Second
	defaultUDPRecoveryWatchdogInterval = 10 * time.Second
	defaultUDPRecoveryPressureInterval = time.Second
)

// NewUDPRecoveryScheduler borrows the backend. The caller owns the release
// event reader and must stop it before shutting down the scheduler.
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
	if config.PressureInterval <= 0 {
		config.PressureInterval = defaultUDPRecoveryPressureInterval
	}
	if config.DestroyWatchdogInterval <= 0 {
		config.DestroyWatchdogInterval = 30 * time.Second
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
		s.reclaimBackend.Store("cgroup_release")
		s.watchdogNS.Store(int64(s.config.WatchdogInterval))
		s.events = make(chan core.UDPReleaseEvent, s.config.QueueSize)
		s.sweepWake = make(chan struct{}, 1)
		s.expiryWake = make(chan struct{}, 1)
		s.readerError = make(chan struct{}, 1)
		if s.pendingExpiry {
			s.pendingExpiry = false
			s.expiryWake <- struct{}{}
		}
	} else {
		s.reclaimBackend.Store("socket_diag")
		s.watchdogNS.Store(int64(s.config.FallbackInterval))
		s.pendingExpiry = false
	}
	go s.run(ctx, s.done)
	return true
}

// Stop cancels and joins recovery work. Keep the backend alive until it returns.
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
	s.queueOverflows.Add(1)
	if s.hooks.QueueOverflow != nil {
		s.hooks.QueueOverflow(time.Now())
	}
	s.RequestSweep()
	return false
}

func (s *UDPRecoveryScheduler) RequestSweep() { s.wake(func() chan struct{} { return s.sweepWake }) }

func (s *UDPRecoveryScheduler) ReaderFailed() {
	if s == nil {
		return
	}
	s.readerFailures.Add(1)
	s.wake(func() chan struct{} { return s.readerError })
}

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
	defer s.watchdogNS.Store(0)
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
	s.traversalStarted = time.Now()
	watchdog := time.NewTicker(s.config.FallbackInterval)
	defer watchdog.Stop()
	job := s.maintenanceJob()
	defer job.Stop()
	source := s.openDestroySource(ctx)
	var cookies <-chan uint64
	var loss <-chan struct{}
	var failed <-chan error
	if source != nil {
		defer source.stop()
		cookies, loss, failed = source.cookies, source.loss, source.failed
		watchdog.Reset(s.config.DestroyWatchdogInterval)
		s.reclaimBackend.Store("sock_diag_destroy")
		s.watchdogNS.Store(int64(s.config.DestroyWatchdogInterval))
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-watchdog.C:
		case cookie := <-cookies:
			s.destroyEvents.Add(1)
			reclaimed, err := source.backend.ReclaimDestroyedUDPSocket(cookie)
			if reclaimed {
				s.destroyReclaimed.Add(1)
			}
			if err == nil {
				continue
			}
			s.debug("reclaim destroyed UDP socket", err)
		case <-loss:
		case err := <-failed:
			source.stop()
			cookies, loss, failed = nil, nil, nil
			s.destroyFallback.Store(err.Error())
			s.reclaimBackend.Store("socket_diag")
			s.watchdogNS.Store(int64(s.config.FallbackInterval))
			watchdog.Reset(s.config.FallbackInterval)
		case <-job.Channel():
			job.Acknowledge()
		}
		if !job.Ready(time.Now()) {
			continue
		}
		result, err := s.sweep()
		if err != nil && !s.backend.IsClosed() {
			s.debug("sweep stale UDP recovery entries", err)
		}
		complete := result.Complete
		pressure := false
		if reclaimer, ok := s.backend.(udpReleasedSocketReclaimer); ok && err == nil {
			reclaim, reclaimErr := s.reclaim(reclaimer)
			if reclaimErr != nil && !s.backend.IsClosed() {
				s.debug("reclaim released UDP socket state", reclaimErr)
			}
			complete = complete && reclaim.Complete
			pressure = s.reclaimPressure.Load() && reclaim.Skipped == ""
			err = reclaimErr
		}
		job.Finish(time.Now(), complete, pressure, err)
	}
}

func (s *UDPRecoveryScheduler) maintenanceJob() *MaintenanceJob {
	return NewMaintenanceJob(MaintenanceSchedule{Watchdog: s.config.FallbackInterval,
		Continuation: s.config.Continuation, Cooldown: s.config.Continuation,
		Pressure: s.config.PressureInterval, MaxFailures: 5})
}

func (s *UDPRecoveryScheduler) runEventDriven(ctx context.Context, events <-chan core.UDPReleaseEvent, sweepWake, expiryWake, readerError <-chan struct{}) {
	deadlines := make(udpRecoveryDeadlineHeap, 0, s.config.QueueSize)
	heap.Init(&deadlines)
	timer := time.NewTimer(time.Hour)
	stopUDPRecoveryTimer(timer)
	defer timer.Stop()
	watchdog := time.NewTicker(s.config.WatchdogInterval)
	defer watchdog.Stop()
	job := s.maintenanceJob()
	defer job.Stop()
	lossFollowup := time.NewTimer(time.Hour)
	stopUDPRecoveryTimer(lossFollowup)
	defer lossFollowup.Stop()

	var timerC, lossFollowupC, fallbackC <-chan time.Time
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
		job.Schedule(time.Now().Add(delay))
	}
	clearContinuation := func() {
		job.Stop()
	}
	runSweep := func(reason string) {
		if !job.Ready(time.Now()) {
			return
		}
		if passStartedAt.IsZero() {
			passStartedAt = time.Now()
		}
		result, err := s.sweep()
		job.Finish(time.Now(), result.Complete, false, err)
		if err != nil {
			if !s.backend.IsClosed() {
				s.debug("sweep UDP recovery after "+reason, err)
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
			if len(deadlines) >= s.config.QueueSize {
				s.deadlineOverflows.Add(1)
				scheduleLossFollowup()
				runSweep("release deadline backlog overflow")
				continue
			}
			heap.Push(&deadlines, udpRecoveryDeadline{event: event, deadline: time.Now().Add(s.config.MaxIdle)})
			resetTimer()
		case <-sweepWake:
			scheduleLossFollowup()
			runSweep("userspace release queue overflow")
		case <-expiryWake:
			scheduleLossFollowup()
		case <-job.Channel():
			job.Acknowledge()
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
				s.kernelDropsKnown.Store(false)
				if !s.backend.IsClosed() {
					s.debug("read UDP release drop counter", err)
				}
				continue
			}
			s.kernelDrops.Store(drops)
			s.kernelDropsKnown.Store(true)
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
