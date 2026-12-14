//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"errors"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestCgroupUDPReleaseNotificationDropsSumsPerCPUCounter(t *testing.T) {
	statsMap, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{
		Type:       CiliumEBPF.PerCPUArray,
		KeySize:    4,
		ValueSize:  8,
		MaxEntries: 1,
	})
	if err != nil {
		t.Skipf("create per-CPU array: %v", err)
	}
	t.Cleanup(func() { _ = statsMap.Close() })

	perCPU := make([]uint64, CiliumEBPF.MustPossibleCPU())
	perCPU[0] = 2
	if len(perCPU) > 1 {
		perCPU[1] = 3
	}
	index := uint32(0)
	if err = statsMap.Put(index, perCPU); err != nil {
		t.Fatal(err)
	}

	backend := &CgroupBackend{runtime: &cgroupRuntime{
		udp_release_observer: true,
		maps:                 map[string]*CiliumEBPF.Map{"cgroup_udp_release_stats": statsMap},
	}}
	drops, err := backend.UDPReleaseNotificationDrops()
	if err != nil {
		t.Fatal(err)
	}
	want := uint64(2)
	if len(perCPU) > 1 {
		want = 5
	}
	if drops != want {
		t.Fatalf("drops = %d, want %d", drops, want)
	}
}

func TestCgroupAdmissionStatsWithoutReleaseObserver(t *testing.T) {
	requireEBPFIntegration(t, "read admission counters without a release observer")
	statsMap, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{
		Type: CiliumEBPF.PerCPUArray, KeySize: 4, ValueSize: 8,
		MaxEntries: uint32(CgroupUDPStatUDPRecoveryFailure) + 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = statsMap.Close() })
	backend := &CgroupBackend{runtime: &cgroupRuntime{
		maps: map[string]*CiliumEBPF.Map{"cgroup_udp_release_stats": statsMap},
	}}
	perCPU := make([]uint64, CiliumEBPF.MustPossibleCPU())
	perCPU[0] = 7
	for stat := CgroupUDPStatTCPRedirectFailure; stat <= CgroupUDPStatUDPRecoveryFailure; stat++ {
		if err = statsMap.Put(uint32(stat), perCPU); err != nil {
			t.Fatal(err)
		}
		if count, readErr := backend.UDPReleaseStat(stat); readErr != nil || count != 7 {
			t.Fatalf("stat %d: count=%d err=%v", stat, count, readErr)
		}
	}
	if _, err = backend.UDPReleaseNotificationDrops(); !errors.Is(err, unix.EOPNOTSUPP) {
		t.Fatalf("release drops without an observer: %v", err)
	}
}
