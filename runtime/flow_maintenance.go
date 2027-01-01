//go:build with_ebpf && (linux || android)

package runtime

import (
	"sync"
	"time"

	public "github.com/CHIZI-0618/sing-ebpf"
)

const maintenanceMaxFailures = 5

var dataPlaneMaintenanceSchedule = MaintenanceSchedule{
	Watchdog:     time.Minute,
	Continuation: 100 * time.Millisecond,
	Cooldown:     5 * time.Second,
	Pressure:     time.Second,
	MaxFailures:  maintenanceMaxFailures,
}

// FlowMaintenance owns assignment/return samples across worker restarts.
// The zero value is ready to use. Run is the sole writer. It can read
// pressure directly; external readers use Stats to synchronize with record.
type FlowMaintenance struct {
	access          sync.Mutex
	stats           TCMaintenanceStats
	belowExitRounds uint32
}

// FlowMaintenanceOptions borrows backends for a single iteration. Shared may
// be nil for TC-only operation. Callbacks execute synchronously outside locks.
type FlowMaintenanceOptions struct {
	TC               func() *public.TCBackend
	TCWake           <-chan struct{}
	Shared           func() *public.SharedPacketRewriteBackend
	SharedEnabled    func() bool
	OnTCError        func(error)
	OnSharedError    func(error)
	OnTCPressure     func(public.MapUsage, bool, time.Duration)
	OnSharedPressure func(public.MapUsage, bool, time.Duration)
}

// TCMaintenanceStats contains cumulative traversal counts and the most recent
// valid occupancy for each map. UsageKnown flags refer to the last pass.
type TCMaintenanceStats struct {
	Usage, ReturnUsage                              public.MapUsage
	UsageKnown, ReturnUsageKnown                    bool
	SampledPeak, ReturnSampledPeak                  uint32
	Scanned, Removed, Missing, Superseded, InFlight uint64
	ReturnScanned, ReturnRemoved                    uint64
	Complete, Pressure                              bool
	Runs, Partial                                   uint64
	Failure, FailureMap                             string
	LastAt, PartialAt                               time.Time
}

// Stats copies a consistent sample without performing kernel operations.
func (m *FlowMaintenance) Stats() TCMaintenanceStats {
	m.access.Lock()
	defer m.access.Unlock()
	return m.stats
}

func (m *FlowMaintenance) record(result public.TCFlowSweepResult, now time.Time) (public.MapUsage, bool, bool) {
	m.access.Lock()
	defer m.access.Unlock()
	s := &m.stats
	s.Runs++
	s.ReturnScanned += uint64(result.ReturnScanned)
	s.ReturnRemoved += uint64(result.ReturnRemoved)
	s.UsageKnown, s.ReturnUsageKnown = result.UsageKnown, result.ReturnUsageKnown
	s.Failure, s.FailureMap = result.Failure, result.FailureMap
	if result.UsageKnown {
		s.Usage = result.Usage
		s.SampledPeak = max(s.SampledPeak, result.Usage.Entries)
	}
	if result.ReturnUsageKnown {
		s.ReturnUsage = result.ReturnUsage
		s.ReturnSampledPeak = max(s.ReturnSampledPeak, result.ReturnUsage.Entries)
	}
	s.Scanned += uint64(result.Scanned)
	s.Removed += uint64(result.Removed)
	s.Missing += uint64(result.Missing)
	s.Superseded += uint64(result.Superseded)
	s.InFlight += uint64(result.InFlight)
	s.LastAt = now
	s.Complete = result.Complete
	if result.Complete && result.Failure == "" {
		s.PartialAt = time.Time{}
	} else {
		s.Partial++
		if s.PartialAt.IsZero() {
			s.PartialAt = now
		}
	}
	if !result.Complete || result.Failure != "" || !result.UsageKnown || !result.ReturnUsageKnown {
		return public.MapUsage{}, s.Pressure, false
	}
	// Compare ratios without rounding. TCP accepts can leave the return map
	// under pressure while the assignment map is almost empty.
	usage := result.Usage
	if uint64(result.ReturnUsage.Entries)*uint64(usage.Capacity) > uint64(usage.Entries)*uint64(result.ReturnUsage.Capacity) {
		usage = result.ReturnUsage
	}
	previous := s.Pressure
	s.Pressure, m.belowExitRounds, _, _ = updateFlowPressure(previous, m.belowExitRounds, usage)
	return usage, s.Pressure, s.Pressure != previous
}

const (
	tcAssignmentPressureMaxIdle     = 15 * time.Second
	tcAssignmentNormalMaxIdle       = 2 * time.Minute
	tcAssignmentMaintenanceBudget   = 1024
	flowPressureEnterPercent        = 70
	flowPressureExitPercent         = 50
	flowPressureExitRounds          = 3
	tcReturnReleaseMinInterval      = time.Second
	tcReturnReleaseBusyInterval     = 250 * time.Millisecond
	tcReturnReleaseBusyDenominator  = 4
	tcAssignmentMaintenanceCooldown = 2 * time.Second
)

func newTCAssignmentJob() *MaintenanceJob {
	return NewMaintenanceJob(tcAssignmentMaintenanceSchedule())
}

func tcAssignmentMaintenanceSchedule() MaintenanceSchedule {
	schedule := dataPlaneMaintenanceSchedule
	schedule.Cooldown = tcAssignmentMaintenanceCooldown
	return schedule
}

func tcReturnReleaseInterval(pending, capacity uint32) time.Duration {
	if capacity != 0 && pending >= capacity/tcReturnReleaseBusyDenominator {
		return tcReturnReleaseBusyInterval
	}
	return tcReturnReleaseMinInterval
}

func scheduleTCReturnRelease(job *MaintenanceJob, now time.Time, releaseDue time.Duration) {
	if releaseDue <= 0 {
		return
	}
	// Released routes have a short grace period. Schedule their reclaim close
	// to expiry instead of waiting for the much longer normal scan cooldown.
	job.Schedule(now.Add(releaseDue))
}

func updateFlowPressure(active bool, rounds uint32, usage public.MapUsage) (bool, uint32, bool, bool) {
	return UpdateMapPressure(active, rounds, usage, MapPressureHysteresis{
		EnterPercent: flowPressureEnterPercent, ExitPercent: flowPressureExitPercent, ExitRounds: flowPressureExitRounds,
	})
}

type tcFlowSweeper interface {
	SweepFlows(time.Duration, uint32) (public.TCFlowSweepResult, error)
}

func (m *FlowMaintenance) maintainTC(job *MaintenanceJob, options FlowMaintenanceOptions) {
	if options.TC == nil || !job.Ready(time.Now()) {
		return
	}
	backend := options.TC()
	if backend == nil || backend.IsClosed() {
		job.Finish(time.Now(), true, m.stats.Pressure, nil)
		return
	}
	m.sweepTC(job, backend, options)
}

func (m *FlowMaintenance) sweepTC(job *MaintenanceJob, backend tcFlowSweeper, options FlowMaintenanceOptions) {
	maxIdle := tcAssignmentNormalMaxIdle
	if m.stats.Pressure {
		maxIdle = tcAssignmentPressureMaxIdle
	}
	result, err := backend.SweepFlows(maxIdle, tcAssignmentMaintenanceBudget)
	now := time.Now()
	usage, pressure, changed := m.record(result, now)
	complete := result.Complete && result.UsageKnown && result.ReturnUsageKnown
	job.Finish(now, complete, pressure, err)
	if err != nil {
		if options.OnTCError != nil {
			options.OnTCError(err)
		}
		return
	}
	if complete && result.ReleasedPending != 0 {
		scheduleTCReturnRelease(job, now, max(result.ReleasedDue, tcReturnReleaseInterval(result.ReleasedPending, result.Usage.Capacity)))
	}
	if changed && options.OnTCPressure != nil {
		options.OnTCPressure(usage, pressure, tcAssignmentPressureMaxIdle)
	}
}
