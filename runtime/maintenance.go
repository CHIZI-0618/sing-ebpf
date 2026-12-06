//go:build with_ebpf && (linux || android)

package runtime

import (
	"time"

	public "github.com/CHIZI-0618/sing-ebpf"
)

// MaintenanceSchedule configures one coalesced, bounded maintenance stream.
type MaintenanceSchedule struct {
	Watchdog     time.Duration
	Continuation time.Duration
	Cooldown     time.Duration
	Pressure     time.Duration
	MaxFailures  uint
}

// MapPressureHysteresis configures pressure entry and stable exit.
type MapPressureHysteresis struct {
	EnterPercent uint64
	ExitPercent  uint64
	ExitRounds   uint32
}

// MapUsageAtLeastPercent reports whether a known map usage reaches percent.
func MapUsageAtLeastPercent(usage public.MapUsage, percent uint64) bool {
	return usage.Capacity != 0 && uint64(usage.Entries)*100 >= uint64(usage.Capacity)*percent
}

// MapUsageAbovePercent reports whether a known map usage exceeds percent.
func MapUsageAbovePercent(usage public.MapUsage, percent uint64) bool {
	return usage.Capacity != 0 && uint64(usage.Entries)*100 > uint64(usage.Capacity)*percent
}

// UpdateMapPressure applies entry and stable-exit hysteresis to a map sample.
func UpdateMapPressure(
	active bool,
	belowExitRounds uint32,
	usage public.MapUsage,
	policy MapPressureHysteresis,
) (nextActive bool, nextBelowExitRounds uint32, entered bool, exited bool) {
	if usage.Capacity == 0 {
		return active, 0, false, false
	}
	if !active {
		if MapUsageAtLeastPercent(usage, policy.EnterPercent) {
			return true, 0, true, false
		}
		return false, 0, false, false
	}
	if MapUsageAbovePercent(usage, policy.ExitPercent) {
		return true, 0, false, false
	}
	belowExitRounds++
	if belowExitRounds < policy.ExitRounds {
		return true, belowExitRounds, false, false
	}
	return false, 0, false, true
}

// MaintenanceJob owns the timer and retry state for one maintenance stream.
// Wakeups coalesce while its deadline is armed; packet activity never moves
// that deadline later.
type MaintenanceJob struct {
	config       MaintenanceSchedule
	timer        *time.Timer
	continuation <-chan time.Time
	next         time.Time
	failures     uint
}

func NewMaintenanceJob(config MaintenanceSchedule) *MaintenanceJob {
	if config.MaxFailures == 0 {
		config.MaxFailures = 1
	}
	return &MaintenanceJob{config: config}
}

// Channel is non-nil while a continuation, pressure check, or retry is armed.
func (j *MaintenanceJob) Channel() <-chan time.Time {
	return j.continuation
}

// Acknowledge consumes the logical timer notification selected by the owner.
func (j *MaintenanceJob) Acknowledge() {
	j.continuation = nil
}

// Ready applies the common coalescing rule before a bounded scan.
func (j *MaintenanceJob) Ready(now time.Time) bool {
	if delay := max(time.Duration(0), j.next.Sub(now)); delay > 0 {
		if j.continuation == nil {
			j.reset(delay)
		}
		return false
	}
	return true
}

// Finish records a bounded scan result and arms the next required deadline.
func (j *MaintenanceJob) Finish(now time.Time, complete, pressure bool, err error) {
	delay := j.config.Cooldown
	if err != nil {
		j.failures = min(j.failures+1, j.config.MaxFailures)
		delay = min(j.config.Cooldown<<(j.failures-1), j.config.Watchdog)
	} else if !complete {
		j.failures = 0
		delay = j.config.Continuation
	} else if pressure {
		j.failures = 0
		delay = j.config.Pressure
	} else {
		j.failures = 0
	}
	j.next = now.Add(delay)
	if err != nil || !complete || pressure {
		j.reset(delay)
	} else {
		j.Stop()
	}
}

func (j *MaintenanceJob) reset(delay time.Duration) {
	if j.timer == nil {
		j.timer = time.NewTimer(delay)
	} else {
		if !j.timer.Stop() {
			select {
			case <-j.timer.C:
			default:
			}
		}
		j.timer.Reset(delay)
	}
	j.continuation = j.timer.C
}

// Schedule shares the continuation timer with deadline-driven cleanup. An
// earlier pending deadline wins, so activity cannot postpone unfinished work.
func (j *MaintenanceJob) Schedule(deadline time.Time) {
	if j.continuation != nil && !j.next.IsZero() && !deadline.Before(j.next) {
		return
	}
	j.next = deadline
	j.reset(max(time.Until(deadline), 0))
}

// Stop disarms the job. It is safe to call repeatedly.
func (j *MaintenanceJob) Stop() {
	if j.timer != nil {
		j.timer.Stop()
	}
	j.continuation = nil
}
