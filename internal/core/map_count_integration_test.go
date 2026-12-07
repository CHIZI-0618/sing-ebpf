//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"context"
	"os"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestKernelMapCountIntegration(t *testing.T) {
	requireEBPFIntegration(t, "kernel map element count")
	m, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 64})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for key := uint32(0); key < 37; key++ {
		if err = m.Put(key, key); err != nil {
			t.Fatal(err)
		}
	}
	info, err := m.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := info.ID()
	counts, err := readKernelMapCounts(context.Background(), []CiliumEBPF.MapID{id})
	if err != nil {
		if os.Getenv("SING_EBPF_TEST_KERNEL_COUNT") == "required" {
			t.Fatal(err)
		}
		t.Skipf("optional counter unavailable: %v", err)
	}
	if counts[id] != 37 {
		t.Fatalf("counts=%v", counts)
	}
	// A map without an elem_count must not appear to be a healthy empty map.
	lpm, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.LPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 64, Flags: unix.BPF_F_NO_PREALLOC})
	if err != nil {
		t.Fatal(err)
	}
	defer lpm.Close()
	if err = lpm.Put([2]uint32{32, 1}, uint32(1)); err != nil {
		t.Fatal(err)
	}
	lpmInfo, err := lpm.Info()
	if err != nil {
		t.Fatal(err)
	}
	lpmID, _ := lpmInfo.ID()
	counts, err = readKernelMapCounts(context.Background(), []CiliumEBPF.MapID{lpmID})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := counts[lpmID]; ok {
		t.Fatalf("unsupported LPM counter reported: %v", counts)
	}
	item := inspectMapOccupancy(lpm, lpmID, lpmInfo, mapMetadata{category: MapCategoryConfiguredPolicy})
	if item.Entries != 1 || item.Error != "" || item.OccupancyMode != "exact_scan" {
		t.Fatalf("LPM enumeration: %+v", item)
	}
}
