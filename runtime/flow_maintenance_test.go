//go:build with_ebpf && (linux || android)

package runtime

import (
	"testing"
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

func TestTCAssignmentPressureHysteresis(t *testing.T) {
	usage := commonEBPF.MapUsage{Entries: 70, Capacity: 100}
	active, rounds, entered, exited := updateFlowPressure(false, 0, usage)
	if !active || rounds != 0 || !entered || exited {
		t.Fatalf("pressure did not enter: active=%v rounds=%d entered=%v exited=%v", active, rounds, entered, exited)
	}
	usage.Entries = 50
	for round := uint32(1); round <= flowPressureExitRounds; round++ {
		active, rounds, entered, exited = updateFlowPressure(active, rounds, usage)
		if round < flowPressureExitRounds && (!active || rounds != round || entered || exited) {
			t.Fatalf("pressure exited too early at round %d: active=%v rounds=%d entered=%v exited=%v", round, active, rounds, entered, exited)
		}
	}
	if active || rounds != 0 || entered || !exited {
		t.Fatalf("pressure did not clear: active=%v rounds=%d entered=%v exited=%v", active, rounds, entered, exited)
	}
}

func TestTCReturnReleaseSchedulesEarlierThanNormalCooldown(t *testing.T) {
	now := time.Now()
	job := NewMaintenanceJob(MaintenanceSchedule{
		Watchdog:     time.Minute,
		Continuation: time.Second,
		Cooldown:     30 * time.Second,
		Pressure:     time.Second,
	})
	job.Finish(now, true, false, nil)
	scheduleTCReturnRelease(job, now, 2*time.Second)
	if job.Ready(now.Add(1500 * time.Millisecond)) {
		t.Fatal("released return route became eligible before its grace period")
	}
	if !job.Ready(now.Add(3 * time.Second)) {
		t.Fatal("released return route did not shorten the normal 30-second cooldown")
	}

	job.Stop()
	job = NewMaintenanceJob(MaintenanceSchedule{
		Watchdog: time.Minute,
		Cooldown: 30 * time.Second,
	})
	job.Finish(now, true, false, nil)
	scheduleTCReturnRelease(job, now, tcReturnReleaseInterval(1, 100))
	if job.Ready(now.Add(500 * time.Millisecond)) {
		t.Fatal("release interval became eligible too early")
	}
	if !job.Ready(now.Add(2 * time.Second)) {
		t.Fatal("minimum release deadline did not become eligible")
	}
	job.Stop()
}

func TestTCAssignmentPartialUsageIsNotPressureEvidence(t *testing.T) {
	active, rounds, entered, exited := updateFlowPressure(false, 0, commonEBPF.MapUsage{})
	if active || rounds != 0 || entered || exited {
		t.Fatalf("empty/unknown usage changed pressure state: active=%v rounds=%d entered=%v exited=%v", active, rounds, entered, exited)
	}
}

func TestReleasedReturnRoutesAreReclaimedInTime(t *testing.T) {
	const capacity = 32768
	if first := tcAssignmentMaintenanceSchedule().Cooldown; first > 2*time.Second {
		t.Fatalf("the first pass over released return routes waits %s", first)
	}
	if interval := tcReturnReleaseInterval(1, capacity); interval != tcReturnReleaseMinInterval {
		t.Fatalf("few released routes cost a pass every %s", interval)
	}
	if interval := tcReturnReleaseInterval(capacity/4, capacity); interval != tcReturnReleaseBusyInterval {
		t.Fatalf("many released routes wait %s", interval)
	}
	if interval := tcReturnReleaseInterval(1, 0); interval != tcReturnReleaseMinInterval {
		t.Fatalf("an unknown capacity reads as pressure: %s", interval)
	}
}

func TestTCSweepReportsIndependentMapValidity(t *testing.T) {
	i := new(FlowMaintenance)
	i.record(commonEBPF.TCFlowSweepResult{
		Usage: commonEBPF.MapUsage{Entries: 7, Capacity: 64}, UsageKnown: true,
		ReturnUsage: commonEBPF.MapUsage{Entries: 40, Capacity: 64}, ReturnUsageKnown: true, Complete: true,
	}, time.Now())
	i.record(commonEBPF.TCFlowSweepResult{
		Usage: commonEBPF.MapUsage{Entries: 8, Capacity: 64}, UsageKnown: true,
		FailureMap: "sb_tc_return", Failure: "scan",
	}, time.Now())
	if !i.Stats().UsageKnown || i.Stats().ReturnUsageKnown {
		t.Fatal("return failure erased assignment validity or reported stale return usage as current")
	}
	if i.Stats().Usage.Entries != 8 || i.Stats().ReturnUsage.Entries != 40 {
		t.Fatal("per-map snapshots were mixed")
	}
	if name := i.Stats().FailureMap; name != "sb_tc_return" {
		t.Fatalf("failure map = %q", name)
	}
	if i.Stats().SampledPeak != 8 || i.Stats().ReturnSampledPeak != 40 {
		t.Fatal("failed scan changed the last known peak")
	}
	i.record(commonEBPF.TCFlowSweepResult{
		Usage: commonEBPF.MapUsage{Entries: 1, Capacity: 64}, UsageKnown: true,
		ReturnUsage: commonEBPF.MapUsage{Entries: 2, Capacity: 64}, ReturnUsageKnown: true, Complete: true,
	}, time.Now())
	if i.Stats().SampledPeak != 8 || i.Stats().ReturnSampledPeak != 40 {
		t.Fatal("lower occupancy erased lifetime sampled peaks")
	}
}

func TestTCMaintenanceDeadline(t *testing.T) {
	job := newTCAssignmentJob()
	defer job.Stop()
	now := time.Now()
	job.Finish(now, true, false, nil)
	if !job.Ready(now.Add(2 * time.Second)) {
		t.Fatal("TC still cooling down")
	}
}
func TestUpdateSharedRewriteFlowPressure(t *testing.T) {
	usage := commonEBPF.MapUsage{Capacity: 100}
	active, rounds, entered, exited := updateFlowPressure(false, 0, usage)
	if active || rounds != 0 || entered || exited {
		t.Fatal("empty map unexpectedly entered pressure mode")
	}
	usage.Entries = 70
	active, rounds, entered, exited = updateFlowPressure(active, rounds, usage)
	if !active || !entered || exited {
		t.Fatal("70% map usage did not enter pressure mode")
	}
	usage.Entries = 50
	for expected := uint32(1); expected < flowPressureExitRounds; expected++ {
		active, rounds, entered, exited = updateFlowPressure(active, rounds, usage)
		if !active || rounds != expected || entered || exited {
			t.Fatalf("unexpected pressure exit state at round %d", expected)
		}
	}
	active, rounds, entered, exited = updateFlowPressure(active, rounds, usage)
	if active || rounds != 0 || entered || !exited {
		t.Fatal("pressure mode did not exit after stable low usage")
	}
}

func TestFlowUsagePressure(t *testing.T) {
	usage := commonEBPF.MapUsage{Capacity: 100}
	if flowUsagePressure(false, usage) {
		t.Fatal("empty flow usage unexpectedly entered pressure mode")
	}
	usage.Entries = 70
	if !flowUsagePressure(false, usage) {
		t.Fatal("70% flow usage did not enter pressure mode")
	}
	usage.Entries = 50
	if flowUsagePressure(true, usage) {
		t.Fatal("50% flow usage did not reach the pressure exit threshold")
	}
	usage.Entries = 49
	if flowUsagePressure(true, usage) {
		t.Fatal("flow usage pressure did not clear below exit threshold")
	}
}

func TestSharedFlowWakeMaintainsPressureSweeps(t *testing.T) {
	usage := commonEBPF.MapUsage{Entries: 80, Capacity: 100}
	knownPressure, sweepRequested := updateSharedFlowWakeState(true, true, false, usage)
	if !knownPressure || !sweepRequested {
		t.Fatalf("pressure wake did not request a maintenance sweep: known=%v requested=%v", knownPressure, sweepRequested)
	}

	usage.Entries = 40
	knownPressure, sweepRequested = updateSharedFlowWakeState(true, true, false, usage)
	if knownPressure || !sweepRequested {
		t.Fatalf("pressure recovery wake stopped maintenance before exit rounds: known=%v requested=%v", knownPressure, sweepRequested)
	}
}

func TestSharedFlowWakeContinuesIncompleteScan(t *testing.T) {
	usage := commonEBPF.MapUsage{Entries: 0, Capacity: 100}
	knownPressure, sweepRequested := updateSharedFlowWakeState(false, false, true, usage)
	if knownPressure || !sweepRequested {
		t.Fatalf("incomplete scan wake was not scheduled: known=%v requested=%v", knownPressure, sweepRequested)
	}
}

type flowFixture struct {
	tc       commonEBPF.TCFlowSweepResult
	shared   commonEBPF.SharedPacketRewriteSweepResult
	failures uint64
	idle     time.Duration
	budget   uint32
}

func (f *flowFixture) SweepFlows(idle time.Duration, budget uint32) (commonEBPF.TCFlowSweepResult, error) {
	f.idle, f.budget = idle, budget
	return f.tc, nil
}
func (f *flowFixture) TokenReservationFailures() (uint64, error) { return f.failures, nil }
func (f *flowFixture) SweepOrphanedFlows(idle time.Duration, budget uint32) (commonEBPF.SharedPacketRewriteSweepResult, error) {
	f.idle, f.budget = idle, budget
	return f.shared, nil
}
func TestIndependentMaintenanceStreams(t *testing.T) {
	var m FlowMaintenance
	f := &flowFixture{tc: commonEBPF.TCFlowSweepResult{Complete: true, UsageKnown: true, ReturnUsageKnown: true, Usage: commonEBPF.MapUsage{Capacity: 100}, ReturnUsage: commonEBPF.MapUsage{Entries: 8, Capacity: 10}}}
	job, flows := newTCAssignmentJob(), NewMaintenanceJob(dataPlaneMaintenanceSchedule)
	defer job.Stop()
	defer flows.Stop()
	var transitions int
	opts := FlowMaintenanceOptions{OnTCPressure: func(u commonEBPF.MapUsage, active bool, _ time.Duration) {
		transitions++
		if !active || u.Entries != 8 || !m.Stats().Pressure {
			t.Fatal("return pressure missing")
		}
	}}
	m.sweepTC(job, f, opts)
	if transitions != 1 || f.idle != 2*time.Minute || f.budget != 1024 || job.Channel() == nil || flows.Channel() != nil {
		t.Fatal("unexpected first pass")
	}
	f.tc.Complete = false
	m.sweepTC(job, f, opts)
	if f.idle != 15*time.Second || m.Stats().Partial != 1 || m.Stats().PartialAt.IsZero() {
		t.Fatal("partial scan lost pressure")
	}
	var state sharedFlowState
	state.sweep(flows, f, opts)
	if f.idle != 5*time.Minute || f.budget != 1024 || !state.scanInProgress || flows.Channel() == nil {
		t.Fatal("shared scan inherited TC state")
	}
	f.failures++
	state.sweep(flows, f, opts)
	if f.idle != 15*time.Second || !state.pressure {
		t.Fatal("reservation failure lost on partial scan")
	}
}
