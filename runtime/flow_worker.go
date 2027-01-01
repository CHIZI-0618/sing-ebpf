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
	flowJob := NewMaintenanceJob(dataPlaneMaintenanceSchedule)
	defer func() {
		tcJob.Stop()
		flowJob.Stop()
	}()

	var releaseTimer *time.Timer
	var releaseTimerChannel <-chan time.Time
	resetReleaseTimer := func(backend *public.SharedPacketRewriteBackend) {
		delay, available := backend.NextFlowReleaseDelay(time.Now())
		if !available {
			if releaseTimer != nil {
				releaseTimer.Stop()
			}
			releaseTimerChannel = nil
			return
		}
		if releaseTimer == nil {
			releaseTimer = time.NewTimer(delay)
		} else {
			if !releaseTimer.Stop() {
				select {
				case <-releaseTimer.C:
				default:
				}
			}
			releaseTimer.Reset(delay)
		}
		releaseTimerChannel = releaseTimer.C
	}
	defer func() {
		if releaseTimer != nil {
			releaseTimer.Stop()
		}
	}()
	var state sharedFlowState
	for {
		var backend *public.SharedPacketRewriteBackend
		if options.Shared != nil {
			backend = options.Shared()
		}
		var flowWake <-chan struct{}
		if backend != nil {
			flowWake = backend.FlowWake()
		}
		var tcWake <-chan struct{}
		if tcJob.Channel() == nil {
			tcWake = options.TCWake
		}
		tcMaintenancePending, sweepRequested := false, false
		select {
		case <-ctx.Done():
			return
		case <-flowWake:
			resetReleaseTimer(backend)
			state.knownPressure, sweepRequested = updateSharedFlowWakeState(
				state.pressure,
				state.knownPressure,
				state.scanInProgress,
				backend.KnownFlowUsage(),
			)
			if !sweepRequested {
				continue
			}
		case <-tcWake:
			tcMaintenancePending = true
		case <-tcTicker.C:
			tcMaintenancePending = true
			// Kernel-only allocations do not appear in KnownFlowUsage and may
			// never produce a userspace wake. Keep a bounded orphan watchdog.
			sweepRequested = flowJob.Channel() == nil
		case <-tcJob.Channel():
			tcJob.Acknowledge()
			tcMaintenancePending = true
		case <-releaseTimerChannel:
		case <-flowJob.Channel():
			flowJob.Acknowledge()
			sweepRequested = true
		}
		if tcMaintenancePending {
			m.maintainTC(tcJob, options)
		}
		if backend == nil {
			continue
		}
		now := time.Now()
		if sweepRequested && !flowJob.Ready(now) {
			sweepRequested = false
		}
		if !sweepRequested {
			_, flushErr := backend.FlushReleasedFlows(now, sharedFlowReleaseFlushBudget)
			if flushErr != nil && options.OnSharedError != nil {
				options.OnSharedError(fmt.Errorf("flush released shared-network flows: %w", flushErr))
			}
			resetReleaseTimer(backend)
			continue
		}

		if options.SharedEnabled != nil && !options.SharedEnabled() {
			state = sharedFlowState{lastReservationFailures: state.lastReservationFailures}
			continue
		}
		state.sweep(flowJob, backend, options)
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
