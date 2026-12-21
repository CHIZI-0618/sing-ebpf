//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"os"
	"slices"
	"testing"

	"github.com/CHIZI-0618/sing-ebpf/internal/ownership"
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

func attachMultiTestProgramID(t *testing.T, cgroupFile *os.File, name string) CiliumEBPF.ProgramID {
	t.Helper()
	program := newHookOwnerTestProgram(t, name)
	defer program.Close()
	err := link.RawAttachProgram(link.RawAttachProgramOptions{
		Target:  int(cgroupFile.Fd()),
		Program: program,
		Attach:  CiliumEBPF.AttachCGroupInet4Connect,
		Flags:   unix.BPF_F_ALLOW_MULTI,
	})
	if err != nil {
		t.Skipf("legacy multi-program attachment is unavailable: %v", err)
	}
	info, err := program.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := info.ID()
	t.Cleanup(func() {
		_ = link.RawDetachProgram(link.RawDetachProgramOptions{
			Target:  int(cgroupFile.Fd()),
			Program: program,
			Attach:  CiliumEBPF.AttachCGroupInet4Connect,
		})
	})
	return id
}

// A backend that exited without closing, after a panic or SIGKILL, leaves its
// legacy attachment on the cgroup. With no backend alive, every interception
// program found there is reclaimed.
func TestReclaimCgroupDetachesStaleInterceptionProgramIntegration(t *testing.T) {
	path, cgroupFile := dedicatedHookOwnerCgroup(t, 95)
	staleID := attachExclusiveTestProgram(t, cgroupFile, kernelProgramNameCgroupConnect4)
	if err := ReclaimCgroup(path); err != nil {
		t.Fatal(err)
	}
	if ids := connect4ProgramIDs(t, cgroupFile); slices.Contains(ids, staleID) {
		t.Fatalf("stale interception program %d is still attached: %v", staleID, ids)
	}
	// Nothing left to reclaim is not an error.
	if err := ReclaimCgroup(path); err != nil {
		t.Fatal(err)
	}
}

// With a live backend on the cgroup only the slots whose holders have exited
// are reclaimed; the live backend's programs stay attached.
func TestReclaimCgroupKeepsLiveSlotProgramsIntegration(t *testing.T) {
	path, cgroupFile := dedicatedHookOwnerCgroup(t, 96)
	liveID := attachMultiTestProgramID(t, cgroupFile, cgroupKernelProgramName(kernelProgramNameCgroupConnect4, 0))
	staleID := attachMultiTestProgramID(t, cgroupFile, cgroupKernelProgramName(kernelProgramNameCgroupConnect4, 1))

	// A live backend holds slot 0 and the shared cgroup lock.
	liveFile, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = liveFile.Close() })
	if err = unix.Flock(int(liveFile.Fd()), unix.LOCK_SH); err != nil {
		t.Fatal(err)
	}
	base, err := cgroupSlotBase(liveFile)
	if err != nil {
		t.Fatal(err)
	}
	liveSlot, err := ownership.AcquireInstanceSlot(func(slot int) string { return ownership.InstanceSlotName(base, slot) })
	if err != nil || liveSlot.Index() != 0 {
		t.Fatalf("hold slot 0 for a live backend: slot=%d err=%v", liveSlot.Index(), err)
	}
	t.Cleanup(func() { _ = liveSlot.Close() })

	if err = ReclaimCgroup(path); err != nil {
		t.Fatal(err)
	}
	ids := connect4ProgramIDs(t, cgroupFile)
	if !slices.Contains(ids, liveID) {
		t.Fatalf("live backend program %d was detached: %v", liveID, ids)
	}
	if slices.Contains(ids, staleID) {
		t.Fatalf("stale slot 1 program %d is still attached: %v", staleID, ids)
	}
}
