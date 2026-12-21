//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"os"

	"github.com/CHIZI-0618/sing-ebpf/internal/ownership"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// ReclaimCgroup detaches the interception programs that interception backends
// which are no longer alive left attached to the cgroup, and gives an Android
// netd hook that one of them took over back to netd.
//
// A backend attached through BPF links needs none of this: the kernel detaches
// those when the process exits. A kernel without cgroup BPF links (before Linux
// 5.7, which covers most Android devices) gets legacy attachments instead, and
// those belong to the cgroup: a backend that exits without closing, after a
// panic, SIGKILL or the OOM killer, leaves them redirecting every connection of
// the cgroup to a listener that no longer exists. PrepareCgroup reclaims them
// when the next backend starts; this lets a supervisor reclaim them as soon as
// the owner is gone.
//
// Ownership is proven the way PrepareCgroup proves it. Holding the cgroup lock
// exclusively means no backend is alive on the cgroup, so every interception
// program is stale. Otherwise only the slots whose holders have exited are
// reclaimed, and they are held while that happens so that no backend starts on
// them in between. A cgroup shared with a backend in another network namespace,
// where slot names are not visible, is left alone.
func ReclaimCgroup(cgroupPath string) error {
	if cgroupPath == "" {
		var err error
		cgroupPath, err = DetectCgroup2Root()
		if err != nil {
			return err
		}
	}
	if err := validateCgroup2Mount("cgroup", cgroupPath); err != nil {
		return err
	}
	cgroupFile, err := os.Open(cgroupPath)
	if err != nil {
		return eBPFOperationError("open cgroup", err)
	}
	defer cgroupFile.Close()
	cgroupFD := int(cgroupFile.Fd())
	err = unix.Flock(cgroupFD, unix.LOCK_EX|unix.LOCK_NB)
	if err == nil {
		defer unix.Flock(cgroupFD, unix.LOCK_UN)
		if err = detachOwnedCgroupPrograms(cgroupFD, cgroupReclaimAllSlots); err != nil {
			return eBPFOperationError("detach stale cgroup programs", err)
		}
		return nil
	}
	if !errors.Is(err, unix.EWOULDBLOCK) {
		return eBPFOperationError("lock cgroup", err)
	}
	if cgroupSharedAcrossNetworkNamespaces(cgroupFile) {
		return nil
	}
	base, err := cgroupSlotBase(cgroupFile)
	if err != nil {
		return err
	}
	slots, err := ownership.AcquireDeadInstanceSlots(func(slot int) string { return ownership.InstanceSlotName(base, slot) })
	if err != nil {
		return E.Cause(err, "lock cgroup slots")
	}
	var errs []error
	for _, slot := range slots {
		if err = detachOwnedCgroupPrograms(cgroupFD, slot.Index()); err != nil {
			errs = append(errs, eBPFOperationError("detach stale cgroup programs", err))
		}
	}
	return E.Errors(append(errs, ownership.CloseInstanceSlots(slots))...)
}
