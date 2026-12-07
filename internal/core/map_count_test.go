//go:build with_ebpf && (linux || android)

package core

import (
	"context"
	"encoding/binary"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
)

func TestKernelMapCounterBoundsAndRecords(t *testing.T) {
	for _, test := range []struct {
		used int64
		want uint32
	}{{-1, 0}, {7, 7}, {100, 8}} {
		record := make([]byte, 16)
		binary.NativeEndian.PutUint32(record, 42)
		binary.NativeEndian.PutUint32(record[4:], 8)
		binary.NativeEndian.PutUint64(record[8:], uint64(test.used))
		counts, err := decodeKernelMapCounts(record, map[CiliumEBPF.MapID]bool{42: true})
		if err != nil || counts[42] != test.want {
			t.Fatalf("used=%d counts=%v err=%v", test.used, counts, err)
		}
		for _, data := range [][]byte{record[:15], append(append([]byte{}, record...), record...)} {
			if _, err = decodeKernelMapCounts(data, map[CiliumEBPF.MapID]bool{42: true}); err == nil {
				t.Fatal("invalid record accepted")
			}
		}
		if _, err = decodeKernelMapCounts(record, map[CiliumEBPF.MapID]bool{41: true}); err == nil {
			t.Fatal("foreign map accepted")
		}
	}
}

func TestMapOccupancyUsesKernelCountWithoutEnumeration(t *testing.T) {
	budget := newMapInspectionBudget(context.Background())
	budget.remaining = 0
	budget.kernelCounts = map[CiliumEBPF.MapID]uint32{42: 7}
	info := &CiliumEBPF.MapInfo{Type: CiliumEBPF.Hash, MaxEntries: 8, KeySize: 4, ValueSize: 4}
	metadata := mapMetadata{category: MapCategoryRuntime}
	item := inspectMapOccupancyBudget(nil, 42, info, metadata, budget)
	if item.Error != "" || item.Entries != 7 || item.OccupancyMode != "kernel_count" || item.Pressure != "warning" {
		t.Fatalf("kernel count: %+v", item)
	}
	// Missing records remain observable failures, never a healthy zero.
	item = inspectMapOccupancyBudget(nil, 43, info, metadata, budget)
	if item.Error == "" || item.Pressure != "unavailable" || item.ObservationFallback != "kernel_count_missing" {
		t.Fatalf("missing record: %+v", item)
	}
}

func TestKernelMapCounterSupportedTypes(t *testing.T) {
	for _, typ := range []CiliumEBPF.MapType{CiliumEBPF.Hash, CiliumEBPF.LRUHash, CiliumEBPF.LPMTrie, CiliumEBPF.Array, CiliumEBPF.SockMap, CiliumEBPF.SkStorage} {
		if got, want := kernelCountSupported(typ), typ == CiliumEBPF.Hash || typ == CiliumEBPF.LRUHash; got != want {
			t.Fatalf("%s counter support = %v, want %v", typ, got, want)
		}
	}
}
