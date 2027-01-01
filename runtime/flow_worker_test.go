//go:build with_ebpf && (linux || android)

package runtime

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	public "github.com/CHIZI-0618/sing-ebpf"
)

// Keep the shared side idle and send only TC notifications. The unbuffered
// channel synchronizes each iteration with a trip through the worker loop.
func BenchmarkMixedMaintenanceTCWake(b *testing.B) {
	ctx, cancel := context.WithCancel(b.Context())
	done := make(chan struct{})
	wake := make(chan struct{})
	shared := new(public.SharedPacketRewriteBackend)
	var worker FlowMaintenance
	go func() {
		defer close(done)
		worker.Run(ctx, FlowMaintenanceOptions{TCWake: wake, Shared: func() *public.SharedPacketRewriteBackend { return shared }})
	}()
	b.ReportAllocs()
	for b.Loop() {
		wake <- struct{}{}
	}
	cancel()
	<-done
}

func TestTCWakeDoesNotFlushSharedBackend(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	wake := make(chan struct{})
	shared := new(public.SharedPacketRewriteBackend)
	var worker FlowMaintenance
	var flushErr error
	go func() {
		defer close(done)
		worker.Run(ctx, FlowMaintenanceOptions{
			TCWake:        wake,
			Shared:        func() *public.SharedPacketRewriteBackend { return shared },
			OnSharedError: func(err error) { flushErr = err },
		})
	}()
	wake <- struct{}{}
	cancel()
	<-done
	if flushErr != nil {
		t.Fatalf("TC wake touched closed shared backend: %v", flushErr)
	}
}

func TestFlowReleaseDeadlineSurvivesWakeBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var job MaintenanceJob
		defer job.Stop()
		start := time.Now()
		calls := 0
		next := func(now time.Time) (time.Duration, bool) {
			calls++
			switch calls {
			case 1:
				return time.Second, true
			case 2:
				return 0, true // Another batch is due after a budget-limited flush.
			default:
				return 0, false
			}
		}
		scheduleFlowRelease(&job, next)
		for range 100 {
			time.Sleep(time.Millisecond)
			scheduleFlowRelease(&job, next)
		}
		<-job.Channel()
		job.Acknowledge()
		if calls != 1 || time.Since(start) != time.Second {
			t.Fatalf("deadline moved: calls=%d elapsed=%v", calls, time.Since(start))
		}
		scheduleFlowRelease(&job, next)
		<-job.Channel()
		job.Acknowledge()
		scheduleFlowRelease(&job, next)
		if calls != 3 || job.Channel() != nil || time.Since(start) != time.Second {
			t.Fatal("queue did not drain immediately")
		}
	})
}
