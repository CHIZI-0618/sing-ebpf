//go:build with_ebpf && (linux || android)

package runtime

import (
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	core "github.com/CHIZI-0618/sing-ebpf"

	"golang.org/x/sys/unix"
)

type testUDPDestroyEvent struct {
	cookie uint64
	err    error
}

type testUDPDestroyReader struct {
	events chan testUDPDestroyEvent
	closed chan struct{}
	once   sync.Once
}

func (r *testUDPDestroyReader) Read() (uint64, error) {
	select {
	case event := <-r.events:
		return event.cookie, event.err
	case <-r.closed:
		return 0, os.ErrClosed
	}
}

func (r *testUDPDestroyReader) Close() error {
	r.once.Do(func() { close(r.closed) })
	return nil
}

type testUDPDestroyBackend struct {
	*testUDPRecoveryBackend
	reader  *testUDPDestroyReader
	openErr error
	opens   atomic.Uint32
	reaped  chan uint64
}

func newTestUDPDestroyBackend() *testUDPDestroyBackend {
	return &testUDPDestroyBackend{
		testUDPRecoveryBackend: newTestUDPRecoveryBackend(),
		reader:                 &testUDPDestroyReader{events: make(chan testUDPDestroyEvent, 32), closed: make(chan struct{})},
		reaped:                 make(chan uint64, 32),
	}
}

func (b *testUDPDestroyBackend) OpenUDPDestroyReader() (core.UDPDestroyReader, error) {
	b.opens.Add(1)
	return b.reader, b.openErr
}

func (b *testUDPDestroyBackend) ReclaimDestroyedUDPSocket(cookie uint64) (bool, error) {
	b.reaped <- cookie
	return true, nil
}

func waitUDPRecoveryState(t *testing.T, s *UDPRecoveryScheduler, match func(UDPRecoveryDiagnostics) bool) UDPRecoveryDiagnostics {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		state := s.Diagnostics()
		if match(state) {
			return state
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("recovery state did not converge: %+v", s.Diagnostics())
	return UDPRecoveryDiagnostics{}
}

func TestUDPDestroySchedulerRequiresOptInAndPreservesReleaseRing(t *testing.T) {
	for _, ring := range []bool{false, true} {
		backend := newTestUDPDestroyBackend()
		config := testUDPRecoverySchedule()
		config.EnableDestroyNotifications = ring // Even opt-in must not replace the release ring.
		s := NewUDPRecoveryScheduler(backend, config, UDPRecoveryHooks{})
		s.Start(t.Context(), ring)
		if !ring {
			waitUDPRecoverySignal(t, backend.sweeps)
		}
		s.Stop()
		if backend.opens.Load() != 0 {
			t.Fatal("default/release-ring path opened a namespace-wide observer")
		}
	}
}

func TestUDPDestroySchedulerVerifiedPathAndWatchdog(t *testing.T) {
	backend := newTestUDPDestroyBackend()
	config := testUDPRecoverySchedule()
	config.EnableDestroyNotifications = true
	config.DestroyWatchdogInterval = 50 * time.Millisecond
	s := NewUDPRecoveryScheduler(backend, config, UDPRecoveryHooks{})
	s.Start(t.Context(), false)
	defer s.Stop()
	waitUDPRecoveryState(t, s, func(d UDPRecoveryDiagnostics) bool { return d.ReclaimBackend == "sock_diag_destroy" })
	backend.reader.events <- testUDPDestroyEvent{cookie: 42}
	select {
	case cookie := <-backend.reaped:
		if cookie != 42 {
			t.Fatalf("cookie=%d", cookie)
		}
	case <-time.After(time.Second):
		t.Fatal("destruction event did not reclaim indexed state")
	}
	d := waitUDPRecoveryState(t, s, func(d UDPRecoveryDiagnostics) bool { return d.DestroyReclaimed == 1 })
	if d.ReconcileIntervalNS != int64(config.DestroyWatchdogInterval) || d.ReleasedSocketScans != 0 {
		t.Fatalf("event caused liveness scanning or selected the wrong watchdog: %+v", d)
	}
	waitUDPRecoverySignal(t, backend.sweeps) // Even a healthy subscriber needs reconciliation.
	s.Stop()
	select {
	case <-backend.reader.closed:
	default:
		t.Fatal("Stop did not close and join the reader")
	}
}

func TestUDPDestroySchedulerProbeAndReaderFailureFallback(t *testing.T) {
	for _, probeFailure := range []bool{false, true} {
		backend := newTestUDPDestroyBackend()
		if probeFailure {
			backend.openErr = unix.EOPNOTSUPP
		}
		config := testUDPRecoverySchedule()
		config.EnableDestroyNotifications = true
		config.DestroyWatchdogInterval = time.Hour
		s := NewUDPRecoveryScheduler(backend, config, UDPRecoveryHooks{})
		s.Start(t.Context(), false)
		if !probeFailure {
			backend.reader.events <- testUDPDestroyEvent{err: unix.EBADMSG}
		}
		d := waitUDPRecoveryState(t, s, func(d UDPRecoveryDiagnostics) bool { return d.DestroyFallbackReason != "" })
		if d.ReclaimBackend != "socket_diag" || d.ReconcileIntervalNS != int64(config.FallbackInterval) {
			t.Fatalf("fallback state: %+v", d)
		}
		waitUDPRecoverySignal(t, backend.sweeps)
		s.Stop()
	}
}

func TestUDPDestroySchedulerLossAndOverflowAreDistinct(t *testing.T) {
	backend := newTestUDPDestroyBackend()
	config := testUDPRecoverySchedule()
	config.EnableDestroyNotifications = true
	config.DestroyWatchdogInterval = time.Hour
	s := NewUDPRecoveryScheduler(backend, config, UDPRecoveryHooks{})
	// Read without a consumer to deterministically fill the bounded queue.
	source := s.openDestroySource(t.Context())
	defer source.stop()
	backend.reader.events <- testUDPDestroyEvent{cookie: 1}
	backend.reader.events <- testUDPDestroyEvent{cookie: 2}
	backend.reader.events <- testUDPDestroyEvent{err: unix.ENOBUFS}
	d := waitUDPRecoveryState(t, s, func(d UDPRecoveryDiagnostics) bool {
		return d.DestroyQueueOverflows == 1 && d.DestroyLossIncidents == 1
	})
	if d.KernelEventDropsKnown || d.KernelEventDrops != 0 || d.UserspaceQueueOverflows != 0 || d.DestroyReaderFailures != 0 {
		t.Fatalf("loss mechanisms were conflated: %+v", d)
	}
	waitUDPRecoverySignal(t, source.loss)
}

func TestUDPDestroySchedulerLossContinuesBoundedReconciliation(t *testing.T) {
	backend := newTestUDPDestroyBackend()
	backend.results = []core.UDPRecoverySweepResult{{Complete: false}, {Complete: true}}
	config := testUDPRecoverySchedule()
	config.EnableDestroyNotifications = true
	config.DestroyWatchdogInterval = time.Hour
	s := NewUDPRecoveryScheduler(backend, config, UDPRecoveryHooks{})
	s.Start(t.Context(), false)
	defer s.Stop()
	backend.reader.events <- testUDPDestroyEvent{err: unix.ENOBUFS}
	waitUDPRecoverySignal(t, backend.sweeps)
	waitUDPRecoverySignal(t, backend.sweeps)
	if d := s.Diagnostics(); d.DestroyLossIncidents != 1 || d.DestroyReaderFailures != 0 {
		t.Fatalf("recoverable loss disabled the reader: %+v", d)
	}
}

type testMeasuredUDPReclaimer struct {
	*testUDPRecoveryBackend
}

func (b *testMeasuredUDPReclaimer) ReclaimReleasedUDPSockets(uint32) (core.UDPSocketReclaimResult, error) {
	return core.UDPSocketReclaimResult{Liveness: core.UDPSocketLivenessWork{
		NamespaceChecks: 7, Dumps: 1, Cookies: 3, NamespaceTime: 5 * time.Millisecond, DumpTime: time.Millisecond,
	}}, errors.New("incomplete dump")
}

func TestUDPRecoveryAccountsFailedLivenessWork(t *testing.T) {
	backend := &testMeasuredUDPReclaimer{newTestUDPRecoveryBackend()}
	s := NewUDPRecoveryScheduler(backend, testUDPRecoverySchedule(), UDPRecoveryHooks{})
	_, _ = s.reclaim(backend)
	d := s.Diagnostics()
	if d.LivenessNamespaceChecks != 7 || d.LivenessDumps != 1 || d.LivenessCookies != 3 ||
		d.LivenessNamespaceTimeNS != uint64(5*time.Millisecond) || d.LivenessDumpTimeNS != uint64(time.Millisecond) ||
		d.ReleasedSocketScanFailures != 1 {
		t.Fatalf("partial work was lost: %+v", d)
	}
}

type testBlockedUDPDestroyBackend struct {
	*testUDPDestroyBackend
	checks atomic.Uint32
}

func (b *testBlockedUDPDestroyBackend) ReclaimReleasedUDPSockets(uint32) (core.UDPSocketReclaimResult, error) {
	b.checks.Add(1)
	return core.UDPSocketReclaimResult{Complete: true, Skipped: core.UDPSocketReclaimForeignNamespace}, nil
}

func TestUDPDestroySchedulerReclaimsWhileNamespaceScanIsBlocked(t *testing.T) {
	backend := &testBlockedUDPDestroyBackend{testUDPDestroyBackend: newTestUDPDestroyBackend()}
	config := testUDPRecoverySchedule()
	config.EnableDestroyNotifications = true
	config.FallbackInterval = time.Hour
	config.DestroyWatchdogInterval = time.Hour
	scheduler := NewUDPRecoveryScheduler(backend, config, UDPRecoveryHooks{})
	scheduler.Start(t.Context(), false)
	defer scheduler.Stop()
	// A lost notification requests reconciliation, which finds incomplete
	// namespace coverage. Further losses must not repeat map/procfs work.
	backend.reader.events <- testUDPDestroyEvent{err: unix.ENOBUFS}
	waitUDPRecoveryState(t, scheduler, func(d UDPRecoveryDiagnostics) bool {
		return d.ReleasedSocketScanSkips == 1
	})
	backend.reader.events <- testUDPDestroyEvent{err: unix.ENOBUFS}
	backend.reader.events <- testUDPDestroyEvent{cookie: 42}
	select {
	case cookie := <-backend.reaped:
		if cookie != 42 {
			t.Fatalf("reclaimed cookie=%d", cookie)
		}
	case <-time.After(time.Second):
		t.Fatal("namespace backoff blocked positive destruction evidence")
	}
	d := waitUDPRecoveryState(t, scheduler, func(d UDPRecoveryDiagnostics) bool {
		return d.DestroyReclaimed == 1 && d.DestroyLossIncidents == 2
	})
	if backend.checks.Load() != 1 || d.ReclaimBackend != "sock_diag_destroy" {
		t.Fatalf("repeated blocked scans=%d state=%+v", backend.checks.Load(), d)
	}
}
