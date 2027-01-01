//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
)

func TestTCStatsSumsPerCPUCounters(t *testing.T) {
	statsMap, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{
		Type:       CiliumEBPF.PerCPUArray,
		KeySize:    4,
		ValueSize:  8,
		MaxEntries: tcStatCount,
	})
	if err != nil {
		t.Skipf("cannot create a TC stats map: %v", err)
	}
	t.Cleanup(func() { _ = statsMap.Close() })
	perCPU := make([]uint64, CiliumEBPF.MustPossibleCPU())
	perCPU[0] = 2
	if err := statsMap.Put(tcStatSKAssignFailure, perCPU); err != nil {
		t.Fatalf("seed TC stats map: %v", err)
	}
	fragmentPerCPU := make([]uint64, CiliumEBPF.MustPossibleCPU())
	fragmentPerCPU[0] = 7
	if err := statsMap.Put(tcStatLocalFragmentPass, fragmentPerCPU); err != nil {
		t.Fatalf("seed TC fragment stats map: %v", err)
	}
	returnMissingPerCPU := make([]uint64, CiliumEBPF.MustPossibleCPU())
	returnMissingPerCPU[0] = 11
	if err := statsMap.Put(tcStatReturnFlowMissing, returnMissingPerCPU); err != nil {
		t.Fatalf("seed TC return flow missing stats map: %v", err)
	}
	if err := statsMap.Put(tcStatReturnGenerationMismatch, perCPU); err != nil {
		t.Fatalf("seed TC return generation stats map: %v", err)
	}
	if err := statsMap.Put(tcStatReturnFragmentMissing, fragmentPerCPU); err != nil {
		t.Fatalf("seed TC return fragment missing stats map: %v", err)
	}
	if err := statsMap.Put(tcStatReturnFragmentExpired, perCPU); err != nil {
		t.Fatalf("seed TC return fragment expired stats map: %v", err)
	}
	if len(perCPU) > 1 {
		perCPU[1] = 3
		if err := statsMap.Put(tcStatSKAssignFailure, perCPU); err != nil {
			t.Fatalf("update TC stats map: %v", err)
		}
	}
	backend := &TCBackend{runtime: &tcRuntime{maps: map[string]*CiliumEBPF.Map{"tc_stats": statsMap}}}
	stats, err := backend.Stats()
	if err != nil {
		t.Fatalf("read TC stats: %v", err)
	}
	backend.statsBatch.mode.Store(mapBatchUnsupported)
	fallback, err := backend.Stats()
	if err != nil || fallback != stats {
		t.Fatalf("per-key read = %+v, %v, want %+v", fallback, err, stats)
	}
	want := uint64(2)
	if len(perCPU) > 1 {
		want = 5
	}
	if stats.SKAssignFailures != want {
		t.Fatalf("SKAssignFailures = %d, want %d", stats.SKAssignFailures, want)
	}
	if stats.LocalFragmentPasses != 7 {
		t.Fatalf("LocalFragmentPasses = %d, want 7", stats.LocalFragmentPasses)
	}
	if stats.ReturnFlowMissing != 11 || stats.ReturnGenerationMismatch != 2 ||
		stats.ReturnFragmentMissing != 7 || stats.ReturnFragmentExpired != 2 {
		t.Fatalf("unexpected classified return failures: %+v", stats)
	}
	if stats.SocketLookupFailures != 0 || stats.AssignmentUpdateFailures != 0 ||
		stats.SharedFragmentPasses != 0 {
		t.Fatalf("unexpected counters: %+v", stats)
	}
}

func BenchmarkTCStats(b *testing.B) {
	requireEBPFIntegration(b, "benchmark TC stats")
	m, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.PerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: tcStatCount})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = m.Close() })
	backend := &TCBackend{runtime: &tcRuntime{maps: map[string]*CiliumEBPF.Map{"tc_stats": m}}}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := backend.Stats(); err != nil {
			b.Fatal(err)
		}
	}
}
