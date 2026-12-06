//go:build with_ebpf && (linux || android)

package runtime

import (
	"errors"
	"testing"
	"time"

	public "github.com/CHIZI-0618/sing-ebpf"
)

func TestMaintenanceJobSchedule(t *testing.T) {
	config := MaintenanceSchedule{
		Watchdog: time.Minute, Continuation: 100 * time.Millisecond,
		Cooldown: 5 * time.Second, Pressure: time.Second, MaxFailures: 5,
	}
	job := NewMaintenanceJob(config)
	defer job.Stop()
	now := time.Now()

	job.Finish(now, true, false, nil)
	if job.Channel() != nil {
		t.Fatal("completed maintenance armed a continuation")
	}
	if job.Ready(now.Add(config.Cooldown / 2)) {
		t.Fatal("maintenance ignored cooldown")
	}
	if job.Channel() == nil {
		t.Fatal("cooldown did not arm a deadline")
	}
	job.Acknowledge()
	now = now.Add(config.Cooldown)
	if !job.Ready(now) {
		t.Fatal("maintenance remained blocked after cooldown")
	}

	job.Finish(now, false, false, nil)
	if job.Channel() == nil {
		t.Fatal("partial maintenance did not arm continuation")
	}
	job.Acknowledge()
	now = now.Add(config.Continuation)
	job.Finish(now, true, true, nil)
	if job.Channel() == nil {
		t.Fatal("pressure maintenance did not arm pressure check")
	}

	job.Acknowledge()
	now = now.Add(config.Pressure)
	job.Finish(now, false, true, errors.New("scan failed"))
	job.Acknowledge()
	if job.Ready(now.Add(config.Cooldown / 2)) {
		t.Fatal("failed maintenance ignored retry backoff")
	}
}

func TestUpdateMapPressure(t *testing.T) {
	policy := MapPressureHysteresis{EnterPercent: 70, ExitPercent: 50, ExitRounds: 3}
	active, rounds, entered, exited := UpdateMapPressure(false, 0, public.MapUsage{Entries: 70, Capacity: 100}, policy)
	if !active || rounds != 0 || !entered || exited {
		t.Fatalf("unexpected pressure entry: active=%v rounds=%d entered=%v exited=%v", active, rounds, entered, exited)
	}
	for expected := uint32(1); expected <= 2; expected++ {
		active, rounds, entered, exited = UpdateMapPressure(active, rounds, public.MapUsage{Entries: 50, Capacity: 100}, policy)
		if !active || rounds != expected || entered || exited {
			t.Fatalf("unexpected stable-exit round %d: active=%v rounds=%d entered=%v exited=%v", expected, active, rounds, entered, exited)
		}
	}
	active, rounds, entered, exited = UpdateMapPressure(active, rounds, public.MapUsage{Entries: 50, Capacity: 100}, policy)
	if active || rounds != 0 || entered || !exited {
		t.Fatalf("unexpected pressure exit: active=%v rounds=%d entered=%v exited=%v", active, rounds, entered, exited)
	}
}

func TestMaintenanceDeadlineCannotPostponePendingWork(t *testing.T) {
	job := NewMaintenanceJob(MaintenanceSchedule{})
	defer job.Stop()
	first := time.Now().Add(time.Minute)
	job.Schedule(first)
	job.Schedule(first.Add(time.Minute))
	if !job.next.Equal(first) {
		t.Fatal("new activity postponed cleanup")
	}
	job.Schedule(first.Add(-time.Second))
	if !job.next.Equal(first.Add(-time.Second)) {
		t.Fatal("earlier deadline did not win")
	}
}
