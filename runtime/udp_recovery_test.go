//go:build with_ebpf && (linux || android)

package runtime

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	core "github.com/CHIZI-0618/sing-ebpf"
)

type testUDPRecoveryBackend struct {
	sweeps    chan struct{}
	deletes   chan core.UDPReleaseEvent
	drops     atomic.Uint64
	closed    atomic.Bool
	access    sync.Mutex
	results   []core.UDPRecoverySweepResult
	sweepErr  error
	dropError atomic.Bool
}

func (b *testUDPRecoveryBackend) SweepUDPRecovery(time.Duration, uint32) (core.UDPRecoverySweepResult, error) {
	select {
	case b.sweeps <- struct{}{}:
	default:
	}
	b.access.Lock()
	defer b.access.Unlock()
	if len(b.results) == 0 {
		return core.UDPRecoverySweepResult{Complete: true}, b.sweepErr
	}
	result := b.results[0]
	b.results = b.results[1:]
	return result, b.sweepErr
}

func (b *testUDPRecoveryBackend) DeleteUDPRecovery(listener netip.AddrPort, cookie uint64, generation uint32, releasedAt uint64) (bool, error) {
	b.deletes <- core.UDPReleaseEvent{Listener: listener, SocketCookie: cookie, NetworkGeneration: generation, ReleasedAtNS: releasedAt}
	return true, nil
}

func (b *testUDPRecoveryBackend) UDPReleaseNotificationDrops() (uint64, error) {
	if b.dropError.Load() {
		return 0, errors.New("drop counter unavailable")
	}
	return b.drops.Load(), nil
}

func (b *testUDPRecoveryBackend) IsClosed() bool { return b.closed.Load() }

func newTestUDPRecoveryBackend() *testUDPRecoveryBackend {
	return &testUDPRecoveryBackend{sweeps: make(chan struct{}, 16), deletes: make(chan core.UDPReleaseEvent, 16)}
}

func TestUDPRecoveryDropCounterValidity(t *testing.T) {
	backend := newTestUDPRecoveryBackend()
	scheduler := NewUDPRecoveryScheduler(backend, testUDPRecoverySchedule(), UDPRecoveryHooks{})
	if scheduler.Diagnostics().KernelEventDropsKnown {
		t.Fatal("unsampled counter reported as a measured zero")
	}
	scheduler.Start(context.Background(), true)
	defer scheduler.Stop()
	await := func(known bool) {
		t.Helper()
		deadline := time.NewTimer(time.Second)
		defer deadline.Stop()
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for scheduler.Diagnostics().KernelEventDropsKnown != known {
			select {
			case <-tick.C:
			case <-deadline.C:
				t.Fatalf("kernel drop validity did not become %v", known)
			}
		}
	}
	await(true)
	backend.dropError.Store(true)
	await(false)
}

func testUDPRecoverySchedule() UDPRecoverySchedule {
	return UDPRecoverySchedule{
		MaxIdle:          10 * time.Millisecond,
		SweepBudget:      4,
		QueueSize:        1,
		Continuation:     time.Millisecond,
		FallbackInterval: 5 * time.Millisecond,
		WatchdogInterval: 5 * time.Millisecond,
	}
}

func waitUDPRecoverySignal(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for UDP recovery work")
	}
}

func TestUDPRecoverySchedulerDeletesReleaseDeadline(t *testing.T) {
	backend := newTestUDPRecoveryBackend()
	scheduler := NewUDPRecoveryScheduler(backend, testUDPRecoverySchedule(), UDPRecoveryHooks{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if !scheduler.Start(ctx, true) {
		t.Fatal("scheduler did not start")
	}
	defer scheduler.Stop()
	event := core.UDPReleaseEvent{
		Listener:          netip.MustParseAddrPort("127.0.0.1:5353"),
		SocketCookie:      7,
		NetworkGeneration: 3,
		ReleasedAtNS:      11,
	}
	if !scheduler.Enqueue(event) {
		t.Fatal("release event was not queued")
	}
	select {
	case deleted := <-backend.deletes:
		if deleted != event {
			t.Fatalf("unexpected release event: %+v", deleted)
		}
	case <-time.After(time.Second):
		t.Fatal("release deadline was not processed")
	}
}

func TestUDPRecoverySchedulerCoalescesOverflowIntoSweep(t *testing.T) {
	backend := newTestUDPRecoveryBackend()
	overflow := make(chan struct{}, 1)
	scheduler := NewUDPRecoveryScheduler(backend, testUDPRecoverySchedule(), UDPRecoveryHooks{
		QueueOverflow: func(time.Time) { overflow <- struct{}{} },
	})
	// Fill the queue before the goroutine can consume it.
	scheduler.access.Lock()
	scheduler.events = make(chan core.UDPReleaseEvent, 1)
	scheduler.sweepWake = make(chan struct{}, 1)
	scheduler.expiryWake = make(chan struct{}, 1)
	scheduler.readerError = make(chan struct{}, 1)
	scheduler.events <- core.UDPReleaseEvent{}
	scheduler.access.Unlock()
	if scheduler.Enqueue(core.UDPReleaseEvent{}) {
		t.Fatal("overflowed event unexpectedly queued")
	}
	waitUDPRecoverySignal(t, overflow)
	if diagnostics := scheduler.Diagnostics(); diagnostics.UserspaceQueueOverflows != 1 || diagnostics.KernelEventDrops != 0 {
		t.Fatalf("userspace loss was misclassified: %+v", diagnostics)
	}
}

func TestUDPRecoverySchedulerContinuesPartialSweep(t *testing.T) {
	backend := newTestUDPRecoveryBackend()
	backend.results = []core.UDPRecoverySweepResult{{Complete: false}, {Complete: true}}
	scheduler := NewUDPRecoveryScheduler(backend, testUDPRecoverySchedule(), UDPRecoveryHooks{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scheduler.Start(ctx, true)
	defer scheduler.Stop()
	scheduler.RequestSweep()
	waitUDPRecoverySignal(t, backend.sweeps)
	waitUDPRecoverySignal(t, backend.sweeps)
}

func TestUDPRecoverySchedulerDetectsKernelLoss(t *testing.T) {
	backend := newTestUDPRecoveryBackend()
	scheduler := NewUDPRecoveryScheduler(backend, testUDPRecoverySchedule(), UDPRecoveryHooks{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scheduler.Start(ctx, true)
	defer scheduler.Stop()
	backend.drops.Store(1)
	waitUDPRecoverySignal(t, backend.sweeps)
	if diagnostics := scheduler.Diagnostics(); diagnostics.KernelEventDrops != 1 || diagnostics.UserspaceQueueOverflows != 0 {
		t.Fatalf("kernel loss was misclassified: %+v", diagnostics)
	}
}

func TestUDPRecoverySchedulerBoundsDeadlineBacklog(t *testing.T) {
	backend := newTestUDPRecoveryBackend()
	config := testUDPRecoverySchedule()
	config.MaxIdle = time.Hour
	s := NewUDPRecoveryScheduler(backend, config, UDPRecoveryHooks{})
	s.Start(t.Context(), true)
	defer s.Stop()
	deadline := time.Now().Add(time.Second)
	for s.Diagnostics().DeadlineOverflows == 0 && time.Now().Before(deadline) {
		s.Enqueue(core.UDPReleaseEvent{SocketCookie: 1})
		time.Sleep(time.Millisecond)
	}
	if s.Diagnostics().DeadlineOverflows == 0 {
		t.Fatal("deadline backlog was not bounded")
	}
	waitUDPRecoverySignal(t, backend.sweeps)
}

func TestUDPRecoverySchedulerReaderFailureEnablesFallback(t *testing.T) {
	backend := newTestUDPRecoveryBackend()
	scheduler := NewUDPRecoveryScheduler(backend, testUDPRecoverySchedule(), UDPRecoveryHooks{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scheduler.Start(ctx, true)
	defer scheduler.Stop()
	scheduler.ReaderFailed()
	waitUDPRecoverySignal(t, backend.sweeps)
	waitUDPRecoverySignal(t, backend.sweeps)
}

func TestUDPRecoverySchedulerCompatibilityFallback(t *testing.T) {
	backend := newTestUDPRecoveryBackend()
	scheduler := NewUDPRecoveryScheduler(backend, testUDPRecoverySchedule(), UDPRecoveryHooks{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scheduler.Start(ctx, false)
	defer scheduler.Stop()
	waitUDPRecoverySignal(t, backend.sweeps)
}

func TestUDPRecoverySchedulerRetainsPreStartExpiryRequest(t *testing.T) {
	backend := newTestUDPRecoveryBackend()
	scheduler := NewUDPRecoveryScheduler(backend, testUDPRecoverySchedule(), UDPRecoveryHooks{})
	scheduler.RequestExpirySweep()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scheduler.Start(ctx, true)
	defer scheduler.Stop()
	// Expiry requests schedule a delayed source-of-truth sweep rather than an
	// immediate scan so a newly created recovery entry can age first.
	waitUDPRecoverySignal(t, backend.sweeps)
}

func TestUDPRecoverySchedulerRetriesFailedSweep(t *testing.T) {
	var calls atomic.Int32
	backend := &fakeCgroupRecoveryBackend{swept: make(chan struct{}, 4)}
	backend.sweepFunc = func() (core.UDPRecoverySweepResult, error) {
		if calls.Add(1) == 1 {
			return core.UDPRecoverySweepResult{}, errors.New("temporary failure")
		}
		return core.UDPRecoverySweepResult{Complete: true}, nil
	}
	scheduler := NewUDPRecoveryScheduler(backend, testUDPRecoverySchedule(), UDPRecoveryHooks{})
	scheduler.Start(t.Context(), true)
	defer scheduler.Stop()
	scheduler.RequestSweep()
	waitUDPRecoverySignal(t, backend.swept)
	waitUDPRecoverySignal(t, backend.swept)
}

func TestUDPRecoverySchedulerConcurrentStopJoinsWorker(t *testing.T) {
	entered, released, exited := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(released) }) }
	defer release()
	backend := &fakeCgroupRecoveryBackend{}
	backend.sweepFunc = func() (core.UDPRecoverySweepResult, error) {
		close(entered)
		<-released
		close(exited)
		return core.UDPRecoverySweepResult{Complete: true}, nil
	}
	config := UDPRecoverySchedule{MaxIdle: time.Hour, WatchdogInterval: time.Hour}
	scheduler := NewUDPRecoveryScheduler(backend, config, UDPRecoveryHooks{})
	if !scheduler.Start(t.Context(), true) || scheduler.Start(t.Context(), true) {
		t.Fatal("scheduler did not enforce a single owner")
	}
	scheduler.RequestSweep()
	waitUDPRecoverySignal(t, entered)
	results := make(chan bool, 8)
	for range cap(results) {
		go func() {
			scheduler.Stop()
			select {
			case <-exited:
				results <- true
			default:
				results <- false
			}
		}()
	}
	release()
	for range cap(results) {
		select {
		case joined := <-results:
			if !joined {
				t.Fatal("Stop returned while the backend was still in use")
			}
		case <-time.After(time.Second):
			t.Fatal("concurrent Stop did not complete")
		}
	}
	if scheduler.Start(t.Context(), true) || scheduler.Enqueue(core.UDPReleaseEvent{}) {
		t.Fatal("stopped scheduler accepted new work")
	}
	scheduler.RequestExpirySweep()
	scheduler.Stop()
	neverStarted := NewUDPRecoveryScheduler(backend, config, UDPRecoveryHooks{})
	neverStarted.Stop()
	if neverStarted.Start(t.Context(), false) {
		t.Fatal("scheduler started after being stopped")
	}
}

type testUDPReclaimBackend struct {
	*testUDPRecoveryBackend
	reclaims chan uint32
	access   sync.Mutex
	results  []core.UDPSocketReclaimResult
}

func (b *testUDPReclaimBackend) ReclaimReleasedUDPSockets(budget uint32) (core.UDPSocketReclaimResult, error) {
	select {
	case b.reclaims <- budget:
	default:
	}
	b.access.Lock()
	defer b.access.Unlock()
	if len(b.results) == 0 {
		return core.UDPSocketReclaimResult{Complete: true}, nil
	}
	result := b.results[0]
	b.results = b.results[1:]
	return result, nil
}

func TestUDPRecoverySchedulerFallbackReclaimsReleasedSockets(t *testing.T) {
	backend := &testUDPReclaimBackend{
		testUDPRecoveryBackend: newTestUDPRecoveryBackend(),
		reclaims:               make(chan uint32, 16),
		results: []core.UDPSocketReclaimResult{
			{Scanned: 4, Duplicates: 1, Reclaimed: 3},
			{Scanned: 3, Duplicates: 2, Reclaimed: 2, Complete: true},
			{Complete: true, Skipped: core.UDPSocketReclaimForeignNamespace},
			{Complete: true, Skipped: core.UDPSocketReclaimNotRequired},
		},
	}
	config := testUDPRecoverySchedule()
	scheduler := NewUDPRecoveryScheduler(backend, config, UDPRecoveryHooks{})
	scheduler.Start(t.Context(), false)
	defer scheduler.Stop()
	for range 4 {
		select {
		case budget := <-backend.reclaims:
			if budget != config.SweepBudget {
				t.Fatalf("reclaim budget = %d, want %d", budget, config.SweepBudget)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for released socket reclaim")
		}
	}
	deadline := time.Now().Add(time.Second)
	for {
		diagnostics := scheduler.Diagnostics()
		if diagnostics.ReleasedSocketScans == 2 && diagnostics.ReleasedSocketsReclaimed == 5 &&
			diagnostics.ReleasedSocketEntriesScanned == 7 && diagnostics.ReleasedSocketDuplicates == 3 &&
			diagnostics.ReleasedSocketScanSkips == 1 &&
			diagnostics.ReleasedSocketSkipReason == core.UDPSocketReclaimForeignNamespace &&
			diagnostics.ReleasedSocketScanFailures == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("released socket diagnostics = %+v", diagnostics)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestUDPRecoverySchedulerFallbackReclaimPressure(t *testing.T) {
	high := core.UDPSocketReclaimResult{Complete: true, Usage: core.MapUsage{Entries: 80, Capacity: 100}}
	low := core.UDPSocketReclaimResult{Complete: true, Usage: core.MapUsage{Entries: 10, Capacity: 100}}
	partial := core.UDPSocketReclaimResult{}
	backend := &testUDPReclaimBackend{
		testUDPRecoveryBackend: newTestUDPRecoveryBackend(),
		reclaims:               make(chan uint32, 16),
		results:                []core.UDPSocketReclaimResult{high, partial, high, low, low, low},
	}
	config := testUDPRecoverySchedule()
	config.FallbackInterval = 300 * time.Millisecond
	config.WatchdogInterval = config.FallbackInterval
	config.PressureInterval = time.Millisecond
	scheduler := NewUDPRecoveryScheduler(backend, config, UDPRecoveryHooks{})
	scheduler.Start(t.Context(), false)
	defer scheduler.Stop()
	waitReclaim := func(timeout time.Duration) {
		t.Helper()
		select {
		case <-backend.reclaims:
		case <-time.After(timeout):
			t.Fatal("timed out waiting for released socket reclaim")
		}
	}
	waitReclaim(time.Second)
	started := time.Now()
	for range 5 {
		waitReclaim(time.Second)
	}
	if elapsed := time.Since(started); elapsed >= config.FallbackInterval {
		t.Fatalf("pressure passes took %v, not faster than the %v fallback interval", elapsed, config.FallbackInterval)
	}
	deadline := time.Now().Add(time.Second)
	for {
		diagnostics := scheduler.Diagnostics()
		if !diagnostics.ReleasedSocketPressure && diagnostics.ReleasedSocketPressures == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pressure diagnostics = %+v", diagnostics)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestUDPRecoverySchedulerReclaimRateEntersPressure(t *testing.T) {
	churn := core.UDPSocketReclaimResult{Complete: true, Reclaimed: 200, Usage: core.MapUsage{Entries: 5, Capacity: 100}}
	backend := &testUDPReclaimBackend{
		testUDPRecoveryBackend: newTestUDPRecoveryBackend(),
		reclaims:               make(chan uint32, 16),
		results:                []core.UDPSocketReclaimResult{churn},
	}
	config := testUDPRecoverySchedule()
	config.FallbackInterval = 50 * time.Millisecond
	config.WatchdogInterval = config.FallbackInterval
	scheduler := NewUDPRecoveryScheduler(backend, config, UDPRecoveryHooks{})
	scheduler.Start(t.Context(), false)
	defer scheduler.Stop()
	deadline := time.Now().Add(time.Second)
	for {
		diagnostics := scheduler.Diagnostics()
		if diagnostics.ReleasedSocketPressure && diagnostics.ReleasedSocketPressures == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pressure diagnostics = %+v", diagnostics)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestUDPRecoverySchedulerSkippedReclaimRetainsPressure(t *testing.T) {
	backend := &testUDPReclaimBackend{
		testUDPRecoveryBackend: newTestUDPRecoveryBackend(),
		reclaims:               make(chan uint32, 16),
		results: []core.UDPSocketReclaimResult{
			{Complete: true, Usage: core.MapUsage{Entries: 90, Capacity: 100}},
			{Complete: true, Skipped: core.UDPSocketReclaimForeignNamespace},
		},
	}
	config := testUDPRecoverySchedule()
	config.PressureInterval = time.Millisecond
	scheduler := NewUDPRecoveryScheduler(backend, config, UDPRecoveryHooks{})
	scheduler.Start(t.Context(), false)
	defer scheduler.Stop()
	deadline := time.Now().Add(time.Second)
	for {
		diagnostics := scheduler.Diagnostics()
		if diagnostics.ReleasedSocketPressures == 1 && diagnostics.ReleasedSocketScanSkips == 1 && diagnostics.ReleasedSocketPressure {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pressure diagnostics = %+v", diagnostics)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestUDPRecoverySchedulerBlockedReclaimBackoff(t *testing.T) {
	backend := &testUDPReclaimBackend{
		testUDPRecoveryBackend: newTestUDPRecoveryBackend(),
		reclaims:               make(chan uint32, 32),
	}
	config := testUDPRecoverySchedule()
	config.FallbackInterval = 10 * time.Second
	scheduler := NewUDPRecoveryScheduler(backend, config, UDPRecoveryHooks{})
	for _, want := range []time.Duration{10, 20, 40, 80, 160, 300, 300} {
		backend.results = []core.UDPSocketReclaimResult{{Complete: true, Skipped: core.UDPSocketReclaimForeignNamespace}}
		scheduler.reclaimRetryAt = time.Time{} // Advance to the next retry without sleeping.
		if _, err := scheduler.reclaim(backend); err != nil {
			t.Fatal(err)
		}
		select {
		case <-backend.reclaims:
		default:
			t.Fatal("scheduled retry did not reach the backend")
		}
		if scheduler.reclaimRetryDelay != want*time.Second {
			t.Fatalf("retry delay=%v, want %v seconds", scheduler.reclaimRetryDelay, want)
		}
		before := scheduler.Diagnostics()
		for range 10 {
			result, err := scheduler.reclaim(backend)
			if err != nil || !result.Complete || result.Skipped != core.UDPSocketReclaimForeignNamespace {
				t.Fatalf("blocked reclaim=%+v err=%v", result, err)
			}
		}
		select {
		case <-backend.reclaims:
			t.Fatal("retry cooldown performed backend work")
		default:
		}
		if after := scheduler.Diagnostics(); after.ReleasedSocketScanSkips != before.ReleasedSocketScanSkips {
			t.Fatal("cooldown was counted as another namespace scan")
		}
	}
	scheduler.reclaimRetryAt = time.Time{}
	backend.results = []core.UDPSocketReclaimResult{{Complete: true}}
	if _, err := scheduler.reclaim(backend); err != nil {
		t.Fatal(err)
	}
	if !scheduler.reclaimRetryAt.IsZero() || scheduler.reclaimRetryDelay != 0 {
		t.Fatal("successful reconciliation did not reset backoff")
	}
}

func TestUDPRecoverySchedulerEventDrivenDoesNotReclaim(t *testing.T) {
	backend := &testUDPReclaimBackend{testUDPRecoveryBackend: newTestUDPRecoveryBackend(), reclaims: make(chan uint32, 16)}
	scheduler := NewUDPRecoveryScheduler(backend, testUDPRecoverySchedule(), UDPRecoveryHooks{})
	scheduler.Start(t.Context(), true)
	defer scheduler.Stop()
	scheduler.RequestSweep()
	waitUDPRecoverySignal(t, backend.sweeps)
	waitUDPRecoverySignal(t, backend.sweeps)
	select {
	case <-backend.reclaims:
		t.Fatal("event-driven recovery reclaimed released sockets")
	default:
	}
}
