//go:build with_ebpf && (linux || android)

package runtime

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

type fakeCgroupRecoveryBackend struct {
	drops      atomic.Uint64
	dropPolls  atomic.Int32
	sweepCalls atomic.Int32
	swept      chan struct{}
	polled     chan struct{}
	sweepFunc  func() (commonEBPF.UDPRecoverySweepResult, error)
}

func (b *fakeCgroupRecoveryBackend) SweepUDPRecovery(time.Duration, uint32) (commonEBPF.UDPRecoverySweepResult, error) {
	b.sweepCalls.Add(1)
	result := commonEBPF.UDPRecoverySweepResult{Complete: true}
	var err error
	if b.sweepFunc != nil {
		result, err = b.sweepFunc()
	}
	if b.swept != nil {
		select {
		case b.swept <- struct{}{}:
		default:
		}
	}
	return result, err
}

func (b *fakeCgroupRecoveryBackend) DeleteUDPRecovery(netip.AddrPort, uint64, uint32, uint64) (bool, error) {
	return true, nil
}

func (b *fakeCgroupRecoveryBackend) UDPReleaseNotificationDrops() (uint64, error) {
	b.dropPolls.Add(1)
	if b.polled != nil {
		select {
		case b.polled <- struct{}{}:
		default:
		}
	}
	return b.drops.Load(), nil
}

func (b *fakeCgroupRecoveryBackend) IsClosed() bool {
	return false
}

func waitFreshWatchdogPolls(t *testing.T, polled <-chan struct{}, count int) {
	t.Helper()
	for {
		select {
		case <-polled:
		default:
			goto wait
		}
	}
wait:
	for i := range count {
		select {
		case <-polled:
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for fresh idle watchdog poll %d/%d", i+1, count)
		}
	}
}

func TestCgroupRecoverySchedulerSweepsStartupKernelDrops(t *testing.T) {
	backend := &fakeCgroupRecoveryBackend{
		swept: make(chan struct{}, 4),
	}
	backend.drops.Store(3)

	ctx, cancel := context.WithCancel(t.Context())
	timing := UDPRecoverySchedule{
		MaxIdle:          40 * time.Millisecond,
		Continuation:     10 * time.Millisecond,
		FallbackInterval: 50 * time.Millisecond,
		WatchdogInterval: 10 * time.Millisecond,
	}
	scheduler := NewUDPRecoveryScheduler(backend, timing, UDPRecoveryHooks{})
	scheduler.Start(ctx, true)
	t.Cleanup(func() {
		cancel()
		scheduler.Stop()
	})

	// Expect an immediate watchdog sweep for the pre-existing startup drop count
	// plus the follow-up sweep after maxIdle.
	for i := range 2 {
		select {
		case <-backend.swept:
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for startup kernel-drop sweep %d (sweeps=%d polls=%d)", i+1, backend.sweepCalls.Load(), backend.dropPolls.Load())
		}
	}
}

func TestCgroupRecoverySchedulerSkipsSweepWhenHealthy(t *testing.T) {
	backend := &fakeCgroupRecoveryBackend{
		polled: make(chan struct{}, 8),
	}

	ctx, cancel := context.WithCancel(t.Context())
	timing := UDPRecoverySchedule{
		MaxIdle:          40 * time.Millisecond,
		Continuation:     10 * time.Millisecond,
		FallbackInterval: 50 * time.Millisecond,
		WatchdogInterval: 10 * time.Millisecond,
	}
	scheduler := NewUDPRecoveryScheduler(backend, timing, UDPRecoveryHooks{})
	scheduler.Start(ctx, true)
	t.Cleanup(func() {
		cancel()
		scheduler.Stop()
	})

	waitFreshWatchdogPolls(t, backend.polled, 6)
	cancel()
	scheduler.Stop()

	if got := backend.sweepCalls.Load(); got != 0 {
		t.Fatalf("healthy ring-buffer scheduler ran %d unexpected map sweeps", got)
	}
}

func TestCgroupRecoverySchedulerSweepsUserspaceDeletedRedirects(t *testing.T) {
	backend := &fakeCgroupRecoveryBackend{
		swept:  make(chan struct{}, 8),
		polled: make(chan struct{}, 16),
	}

	ctx, cancel := context.WithCancel(t.Context())
	timing := UDPRecoverySchedule{
		MaxIdle:          80 * time.Millisecond,
		Continuation:     10 * time.Millisecond,
		FallbackInterval: 50 * time.Millisecond,
		WatchdogInterval: 10 * time.Millisecond,
	}
	scheduler := NewUDPRecoveryScheduler(backend, timing, UDPRecoveryHooks{})
	scheduler.Start(ctx, true)
	t.Cleanup(func() {
		cancel()
		scheduler.Stop()
	})

	// Schedule first expiry wave, confirm the scheduler loop has consumed it
	// (expiryWake drained and one subsequent watchdog tick observed), then
	// schedule a second wave mid-window: the second must not starve the first,
	// and both waves must complete before returning to zero-scan.
	scheduler.RequestExpirySweep()
	deadline := time.Now().Add(time.Second)
	for len(scheduler.expiryWake) > 0 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for scheduler to consume first expiry wake")
		}
		time.Sleep(time.Millisecond)
	}
	waitFreshWatchdogPolls(t, backend.polled, 1)
	scheduler.RequestExpirySweep()

	for i := range 2 {
		select {
		case <-backend.swept:
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for userspace redirect expiry sweep %d (sweeps=%d)", i+1, backend.sweepCalls.Load())
		}
	}

	sweepsAfterExpiry := backend.sweepCalls.Load()
	// Drain stale buffered polls and observe an idle window strictly longer than maxIdle.
	waitFreshWatchdogPolls(t, backend.polled, 10)
	cancel()
	scheduler.Stop()

	if got := backend.sweepCalls.Load(); got != sweepsAfterExpiry {
		t.Fatalf("scheduler continued sweeping after expiry completed: before=%d after=%d", sweepsAfterExpiry, got)
	}
}

func TestCgroupRecoverySchedulerConsumesPendingPreStartExpirySweep(t *testing.T) {
	backend := &fakeCgroupRecoveryBackend{
		swept:  make(chan struct{}, 4),
		polled: make(chan struct{}, 32),
		sweepFunc: func() (commonEBPF.UDPRecoverySweepResult, error) {
			return commonEBPF.UDPRecoverySweepResult{Complete: true}, nil
		},
	}

	// Simulate a UDP redirect deleted during the startup window between listener
	// start and startCgroupRecoveryScheduler(), while expiryWake is still nil.

	ctx, cancel := context.WithCancel(t.Context())
	timing := UDPRecoverySchedule{
		MaxIdle:          30 * time.Millisecond,
		Continuation:     10 * time.Millisecond,
		FallbackInterval: 50 * time.Millisecond,
		WatchdogInterval: 10 * time.Millisecond,
	}
	scheduler := NewUDPRecoveryScheduler(backend, timing, UDPRecoveryHooks{})
	scheduler.RequestExpirySweep()
	scheduler.Start(ctx, true)
	t.Cleanup(func() {
		cancel()
		scheduler.Stop()
	})

	select {
	case <-backend.swept:
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for pre-start pending expiry sweep (sweeps=%d)", backend.sweepCalls.Load())
	}

	sweepsAfterExpiry := backend.sweepCalls.Load()
	waitFreshWatchdogPolls(t, backend.polled, 6)
	cancel()
	scheduler.Stop()

	if got := backend.sweepCalls.Load(); got != sweepsAfterExpiry {
		t.Fatalf("scheduler continued sweeping after pre-start pending expiry completed: before=%d after=%d", sweepsAfterExpiry, got)
	}
}

func TestCgroupRecoverySchedulerPaginatedExpiryCompletesFullPass(t *testing.T) {
	timing := UDPRecoverySchedule{
		MaxIdle:          30 * time.Millisecond,
		Continuation:     80 * time.Millisecond,
		FallbackInterval: 100 * time.Millisecond,
		WatchdogInterval: 10 * time.Millisecond,
	}

	var mu sync.Mutex
	var cursor int
	page0 := make(map[string]time.Time)
	page0Done := make(chan struct{}, 8)
	passDone := make(chan struct{}, 8)

	backend := &fakeCgroupRecoveryBackend{
		polled: make(chan struct{}, 32),
		sweepFunc: func() (commonEBPF.UDPRecoverySweepResult, error) {
			mu.Lock()
			defer mu.Unlock()
			if cursor == 0 {
				now := time.Now()
				var removed uint32
				for key, expiry := range page0 {
					if !expiry.After(now) {
						delete(page0, key)
						removed++
					}
				}
				cursor = 1
				select {
				case page0Done <- struct{}{}:
				default:
				}
				return commonEBPF.UDPRecoverySweepResult{Scanned: 1024, Removed: removed, Complete: false}, nil
			}
			cursor = 0
			select {
			case passDone <- struct{}{}:
			default:
			}
			return commonEBPF.UDPRecoverySweepResult{Scanned: 1, Complete: true}, nil
		},
	}

	ctx, cancel := context.WithCancel(t.Context())
	scheduler := NewUDPRecoveryScheduler(backend, timing, UDPRecoveryHooks{})
	scheduler.Start(ctx, true)
	t.Cleanup(func() {
		cancel()
		scheduler.Stop()
	})

	// Wave 1 and Wave 2 both live on page 0. Wait deterministically until pass 1
	// has swept page 0 (reclaiming wave 1 and leaving cursor at page 1 while
	// waiting for the 80ms continuation), then add wave 2 with a 30ms maxIdle so
	// wave 2 expires while pass 1 is still in flight. The scheduler must finish
	// pass 1 and then start a fresh full pass from cursor 0 to reclaim wave 2.
	mu.Lock()
	page0["wave1"] = time.Now().Add(timing.MaxIdle)
	mu.Unlock()
	scheduler.RequestExpirySweep()

	select {
	case <-page0Done:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for pass 1 to sweep page 0")
	}

	mu.Lock()
	page0["wave2"] = time.Now().Add(timing.MaxIdle)
	mu.Unlock()
	scheduler.RequestExpirySweep()

	// Expect two complete full passes: pass 1 reclaims wave 1, pass 2 starts from
	// cursor 0 after wave 2 expires and reclaims wave 2.
	for i := range 2 {
		select {
		case <-passDone:
		case <-time.After(time.Second):
			mu.Lock()
			remaining := len(page0)
			mu.Unlock()
			t.Fatalf("timed out waiting for completed paginated sweep pass %d (sweeps=%d remaining=%d)", i+1, backend.sweepCalls.Load(), remaining)
		}
	}

	mu.Lock()
	remaining := len(page0)
	mu.Unlock()
	if remaining != 0 {
		t.Fatalf("paginated expiry sweep left %d expired entries unreclaimed", remaining)
	}

	sweepsAfterPasses := backend.sweepCalls.Load()
	waitFreshWatchdogPolls(t, backend.polled, 6)
	cancel()
	scheduler.Stop()

	if got := backend.sweepCalls.Load(); got != sweepsAfterPasses {
		t.Fatalf("scheduler continued sweeping after paginated expiry completed: before=%d after=%d", sweepsAfterPasses, got)
	}
}
