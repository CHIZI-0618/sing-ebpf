//go:build with_ebpf && (linux || android)

package runtime

import (
	"context"
	"fmt"
	"time"

	public "github.com/CHIZI-0618/sing-ebpf"
)

const (
	sharedFlowMaxIdle            = 5 * time.Minute
	sharedFlowPressureMaxIdle    = 15 * time.Second
	sharedFlowFallbackScanBudget = 1024
	sharedFlowReleaseFlushBudget = 4096
)

// Run services both streams on the calling goroutine until cancellation.
// Cancel and join it before closing the borrowed backends.
func (m *FlowMaintenance) Run(ctx context.Context, options FlowMaintenanceOptions) {
	tcTicker := time.NewTicker(dataPlaneMaintenanceSchedule.Watchdog)
	defer tcTicker.Stop()
	// Independent jobs share scheduling semantics, never one another's state.
	tcJob := newTCAssignmentJob()
	var flowJob MaintenanceJob
	defer tcJob.Stop()
	defer flowJob.Stop()
	// New releases are appended in deadline order. Once armed, the head
	// deadline cannot move earlier unless the backend changes.
	var releases MaintenanceJob
	defer releases.Stop()
	var backend *public.SharedPacketRewriteBackend
	var state sharedFlowState
	var flowWake <-chan struct{}
	for {
		if options.Shared != nil {
			if current := options.Shared(); current != backend {
				releases.Stop()
				backend = current
				flowWake = nil
				if current != nil {
					flowWake = current.FlowWake()
					scheduleFlowRelease(&releases, current.NextFlowReleaseDelay)
				}
				state = sharedFlowState{}
				flowJob.Stop()
				flowJob = MaintenanceJob{config: dataPlaneMaintenanceSchedule}
			}
		}
		var tcWake <-chan struct{}
		if tcJob.Channel() == nil {
			tcWake = options.TCWake
		}
		select {
		case <-ctx.Done():
			return
		case <-tcWake:
			m.maintainTC(tcJob, options)
			continue
		case <-tcJob.Channel():
			tcJob.Acknowledge()
			m.maintainTC(tcJob, options)
			continue
		case <-tcTicker.C:
			m.maintainTC(tcJob, options)
			// Kernel-only allocations need a watchdog even without a wake.
			if backend == nil || flowJob.Channel() != nil {
				continue
			}
		case <-flowWake:
			scheduleFlowRelease(&releases, backend.NextFlowReleaseDelay)
			var sweep bool
			state.knownPressure, sweep = updateSharedFlowWakeState(state.pressure, state.knownPressure, state.scanInProgress, backend.KnownFlowUsage())
			if !sweep {
				continue
			}
		case <-releases.Channel():
			releases.Acknowledge()
			if _, err := backend.FlushReleasedFlows(time.Now(), sharedFlowReleaseFlushBudget); err != nil && options.OnSharedError != nil {
				options.OnSharedError(fmt.Errorf("flush released shared-network flows: %w", err))
			}
			scheduleFlowRelease(&releases, backend.NextFlowReleaseDelay)
			continue
		case <-flowJob.Channel():
			flowJob.Acknowledge()
		}
		if !flowJob.Ready(time.Now()) {
			continue
		}
		if options.SharedEnabled != nil && !options.SharedEnabled() {
			state = sharedFlowState{lastReservationFailures: state.lastReservationFailures}
			continue
		}
		state.sweep(&flowJob, backend, options)
	}
}

func scheduleFlowRelease(job *MaintenanceJob, next func(time.Time) (time.Duration, bool)) {
	if job.Channel() != nil {
		return
	}
	now := time.Now()
	if delay, ok := next(now); ok {
		job.Schedule(now.Add(delay))
	}
}

type sharedFlowState struct {
	pressure, knownPressure, scanInProgress bool
	belowExitRounds                         uint32
	lastReservationFailures                 uint64
}

type sharedFlowSweeper interface {
	TokenReservationFailures() (uint64, error)
	SweepOrphanedFlows(time.Duration, uint32) (public.SharedPacketRewriteSweepResult, error)
}

func (s *sharedFlowState) sweep(job *MaintenanceJob, backend sharedFlowSweeper, options FlowMaintenanceOptions) {
	previous := s.pressure
	reservationPressure := false
	failures, err := backend.TokenReservationFailures()
	if err != nil {
		if options.OnSharedError != nil {
			options.OnSharedError(fmt.Errorf("read shared-network token reservation failures: %w", err))
		}
	} else {
		// Remember admission pressure through partial traversals.
		reservationPressure = failures > s.lastReservationFailures
		s.lastReservationFailures = failures
	}
	idle := sharedFlowMaxIdle
	if s.pressure || reservationPressure {
		idle = sharedFlowPressureMaxIdle
	}
	result, err := backend.SweepOrphanedFlows(idle, sharedFlowFallbackScanBudget)
	if err != nil {
		if options.OnSharedError != nil {
			options.OnSharedError(fmt.Errorf("sweep orphaned shared-network flows: %w", err))
		}
	} else {
		s.scanInProgress = !result.Complete
		if result.Complete {
			s.pressure, s.belowExitRounds, _, _ = updateFlowPressure(previous, s.belowExitRounds, result.Usage)
		}
	}
	if reservationPressure {
		s.pressure = true
		s.belowExitRounds = 0
	}
	if previous != s.pressure && options.OnSharedPressure != nil {
		options.OnSharedPressure(result.Usage, s.pressure, sharedFlowPressureMaxIdle)
	}
	job.Finish(time.Now(), result.Complete, s.pressure, err)
}

func updateSharedFlowWakeState(pressure, knownPressure, scanInProgress bool, usage public.MapUsage) (bool, bool) {
	if !knownPressure {
		knownPressure = flowUsagePressure(false, usage)
	} else if !flowUsagePressure(true, usage) {
		knownPressure = false
	}
	return knownPressure, pressure || knownPressure || scanInProgress
}

func flowUsagePressure(active bool, usage public.MapUsage) bool {
	if active {
		return MapUsageAbovePercent(usage, flowPressureExitPercent)
	}
	return MapUsageAtLeastPercent(usage, flowPressureEnterPercent)
}
