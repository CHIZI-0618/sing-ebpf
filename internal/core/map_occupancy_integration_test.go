//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"context"
	"errors"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
)

func TestMapInspectionBudgetAndCancellation(t *testing.T) {
	requireEBPFIntegration(t, "bounded diagnostics")
	m, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.Hash, KeySize: 8, ValueSize: 4, MaxEntries: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	for key := uint64(0); key < 8; key++ {
		if err := m.Put(key, uint32(SocketMetadataSelfBypass)); err != nil {
			t.Fatal(err)
		}
	}
	info, err := m.Info()
	if err != nil {
		t.Fatal(err)
	}
	metadata := mapMetadata{category: MapCategoryRuntime, valueKind: mapValueSocketMetadata}
	full := inspectMapOccupancy(m, 0, info, metadata)
	if full.Error != "" || full.Entries != 8 || full.OccupancyMode != "exact_scan" {
		t.Fatalf("full map scan: %+v", full)
	}
	var fallback mapScanScratch[uint64, uint32]
	fallback.lookupSupport.mode.Store(mapBatchUnsupported)
	count, groups, err := inspectSocketMetadataScan(m, 8, newMapInspectionBudget(context.Background()), &fallback)
	if err != nil || count != 8 || len(groups) != 1 || groups[0].Entries != 8 {
		t.Fatalf("per-key fallback differs: count=%d groups=%+v err=%v", count, groups, err)
	}
	budget := &mapInspectionBudget{ctx: context.Background(), remaining: 2}
	partial := inspectMapOccupancyBudget(m, 0, info, metadata, budget)
	if partial.Error == "" || partial.OccupancyMode != "partial_scan" || partial.Pressure != "unavailable" {
		t.Fatalf("partial scan: %+v", partial)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err = inspectMapEntriesBudget(m, 8, 8, mapValueSocketMetadata, newMapInspectionBudget(ctx))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled scan: %v", err)
	}
	// Unsupported maps remain inapplicable, even after the shared budget ends.
	info.Type = CiliumEBPF.SkStorage
	item := inspectMapOccupancyBudget(nil, 0, info, metadata, newMapInspectionBudget(ctx))
	if item.Pressure != "not_applicable" || item.Error != "" {
		t.Fatalf("inapplicable map: %+v", item)
	}
}

func BenchmarkInspectSocketMetadata(b *testing.B) {
	requireEBPFIntegration(b, "benchmark socket metadata diagnostics")
	const entries = 8192
	m, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.Hash, KeySize: 8, ValueSize: 4, MaxEntries: entries})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = m.Close() })
	for key := uint64(0); key < entries; key++ {
		if err := m.Put(key, uint32(SocketMetadataSelfBypass)); err != nil {
			b.Fatal(err)
		}
	}
	for _, mode := range []string{"batch", "per_key"} {
		b.Run(mode, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				var scratch mapScanScratch[uint64, uint32]
				if mode == "per_key" {
					scratch.lookupSupport.mode.Store(mapBatchUnsupported)
				}
				count, _, err := inspectSocketMetadataScan(m, entries, newMapInspectionBudget(context.Background()), &scratch)
				if err != nil || count != entries {
					b.Fatalf("count=%d err=%v", count, err)
				}
			}
		})
	}
}

func TestInspectMapOccupancyCountsKeys(t *testing.T) {
	requireEBPFIntegration(t, "count sing-ebpf map occupancy")
	for _, mapType := range []CiliumEBPF.MapType{CiliumEBPF.Hash, CiliumEBPF.LRUHash} {
		t.Run(mapType.String(), func(t *testing.T) {
			const maxEntries = 64
			const entries = 37
			m, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{
				Name:       "sb_occ_test",
				Type:       mapType,
				KeySize:    4,
				ValueSize:  1,
				MaxEntries: maxEntries,
			})
			if err != nil {
				t.Fatalf("create map: %v", err)
			}
			t.Cleanup(func() { _ = m.Close() })
			for key := uint32(0); key < entries; key++ {
				if err = m.Put(key, uint8(1)); err != nil {
					t.Fatalf("put %d: %v", key, err)
				}
			}
			info, err := m.Info()
			if err != nil {
				t.Fatalf("map info: %v", err)
			}
			id, ok := info.ID()
			if !ok {
				t.Skip("kernel does not report map IDs")
			}

			count, _, err := inspectMapEntriesBudget(m, info.KeySize, info.MaxEntries, mapValueUnknown, newMapInspectionBudget(t.Context()))
			if err != nil || count != entries {
				t.Fatalf("entry count = %d, %v; want %d, nil", count, err, entries)
			}

			var resources RuntimeResources
			resources.add(nil, map[string]*CiliumEBPF.Map{"test": m}, nil)
			report := InspectRuntimeResourcesContext(t.Context(), resources).MapOccupancy
			for _, item := range report.Maps {
				if item.ID != id {
					continue
				}
				if !item.Supported || item.Error != "" || item.Entries != entries || item.Category != MapCategoryUnknown || item.Pressure != "unknown" ||
					(item.OccupancyMode != "kernel_count" && item.OccupancyMode != "exact_scan") {
					t.Fatalf("occupancy = %+v, want %d entries without error", item, entries)
				}
				return
			}
			t.Fatalf("map %d missing from occupancy report: %+v", id, report)
		})
	}
}

func TestCountMapKeysEmptyMap(t *testing.T) {
	requireEBPFIntegration(t, "count an empty map")
	m, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{
		Type:       CiliumEBPF.Hash,
		KeySize:    4,
		ValueSize:  1,
		MaxEntries: 8,
	})
	if err != nil {
		t.Fatalf("create map: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	count, _, err := inspectMapEntriesBudget(m, 4, 8, mapValueUnknown, newMapInspectionBudget(t.Context()))
	if err != nil || count != 0 {
		t.Fatalf("entry count = %d, %v; want 0, nil", count, err)
	}
}

func TestInspectSocketMetadataBreakdown(t *testing.T) {
	requireEBPFIntegration(t, "inspect socket metadata values")
	m, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{
		Name:       "sb_meta_test",
		Type:       CiliumEBPF.Hash,
		KeySize:    8,
		ValueSize:  4,
		MaxEntries: 8,
		Flags:      bpfFlagNoPrealloc,
	})
	if err != nil {
		t.Fatalf("create map: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	values := []uint32{
		SocketMetadataSelfBypass,
		SocketMetadataPolicyBypass,
		SocketMetadataSelfBypass | SocketMetadataPolicyIntercept,
		1 << 31,
	}
	for index, value := range values {
		if err = m.Put(uint64(index+1), value); err != nil {
			t.Fatalf("put metadata %d: %v", index, err)
		}
	}
	info, err := m.Info()
	if err != nil {
		t.Fatalf("map info: %v", err)
	}
	item := inspectMapOccupancy(m, 0, info, mapMetadata{
		category: MapCategoryRuntime, admissionCritical: true, valueKind: mapValueSocketMetadata,
	})
	if item.Entries != 4 || item.AllocationMode != "dynamic" || len(item.EntryBreakdown) != 4 {
		t.Fatalf("socket metadata occupancy = %+v", item)
	}
	want := map[string]uint32{"combined": 1, "policy_bypass": 1, "self_bypass": 1, "unknown_flags": 1}
	for _, group := range item.EntryBreakdown {
		if want[group.Kind] != group.Entries {
			t.Fatalf("entry group %+v, want %d", group, want[group.Kind])
		}
		delete(want, group.Kind)
	}
	if len(want) != 0 {
		t.Fatalf("missing entry groups: %+v", want)
	}
}

func inspectMapOccupancy(m *CiliumEBPF.Map, id CiliumEBPF.MapID, info *CiliumEBPF.MapInfo, metadata mapMetadata) MapOccupancy {
	ctx, cancel := context.WithTimeout(context.Background(), mapInspectionTimeout)
	defer cancel()
	return inspectMapOccupancyBudget(m, id, info, metadata, newMapInspectionBudget(ctx))
}
