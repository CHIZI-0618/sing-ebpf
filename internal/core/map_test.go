//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
)

func TestBatchScanResumesWithinBudget(t *testing.T) {
	var scratch mapScanScratch[uint32, uint32]
	var cursor *CiliumEBPF.MapBatchCursor
	position, visited := 0, 0
	lookup := func(next *CiliumEBPF.MapBatchCursor, keys, values []uint32) (int, error) {
		if cursor != nil && cursor != next {
			t.Fatal("batch cursor was not retained")
		}
		cursor = next
		count := min(len(keys), 11-position)
		for index := range count {
			keys[index] = uint32(position + index)
			values[index] = keys[index]
		}
		position += count
		if position == 11 {
			return count, CiliumEBPF.ErrKeyNotExist
		}
		return count, nil
	}
	for pass := 0; pass < 3; pass++ {
		result, err := scratch.scanBatch(20, 4, lookup, func(key, value uint32) {
			if key != uint32(visited) || value != key {
				t.Fatal("revisited/skipped entry")
			}
			visited++
		})
		if err != nil {
			t.Fatal(err)
		}
		if result.Scanned > 4 || result.Complete != (pass == 2) {
			t.Fatalf("pass %d: %+v", pass, result)
		}
		if result.Complete && result.Entries != 11 {
			t.Fatalf("lost traversal occupancy: %+v", result)
		}
	}
	if visited != 11 || scratch.batchEntries != 0 {
		t.Fatal("incomplete traversal/reset")
	}
	if selection := scratch.lookupSupport.selection(); !selection.Verified || selection.Selected != "batch" {
		t.Fatalf("successful batch scan not verified: %+v", selection)
	}
}

func TestBatchScanYieldsAfterShortNonterminalBatch(t *testing.T) {
	var scratch mapScanScratch[uint32, uint32]
	calls := 0
	lookup := func(_ *CiliumEBPF.MapBatchCursor, keys, values []uint32) (int, error) {
		calls++
		if len(keys) != mapBatchMaxEntries {
			t.Fatalf("tiny remainder batch: %d", len(keys))
		}
		if calls == 1 {
			return len(keys) - 1, nil
		}
		return 1, CiliumEBPF.ErrKeyNotExist
	}
	visit := func(uint32, uint32) {}
	first, err := scratch.scanBatch(4096, mapBatchMaxEntries, lookup, visit)
	if err != nil || first.Complete || first.Scanned != mapBatchMaxEntries-1 || calls != 1 {
		t.Fatalf("first scan: %+v %v calls=%d", first, err, calls)
	}
	last, err := scratch.scanBatch(4096, mapBatchMaxEntries, lookup, visit)
	if err != nil || !last.Complete || last.Entries != mapBatchMaxEntries {
		t.Fatalf("terminal scan: %+v %v", last, err)
	}
}

func TestPolicyUpdateError(t *testing.T) {
	updateErr := errors.New("update")
	rollbackErr := errors.New("rollback")
	if err := policyUpdateError(updateErr, nil); !errors.Is(err, updateErr) {
		t.Fatalf("unexpected update error: %v", err)
	}
	err := policyUpdateError(updateErr, rollbackErr)
	if !policyRollbackFailed(err) {
		t.Fatal("expected rollback failure marker")
	}
	if !errors.Is(err, updateErr) || !errors.Is(err, rollbackErr) {
		t.Fatalf("transaction error did not preserve causes: %v", err)
	}
}

func TestCompactMapCapacities(t *testing.T) {
	if got := processSocketOwnerMapCapacity("android"); got != 8192 {
		t.Fatalf("Android process-owner capacity = %d, want 8192", got)
	}
	if got := processSocketOwnerMapCapacity("linux"); got != 16384 {
		t.Fatalf("Linux process-owner capacity = %d, want %d", got, processSocketOwnerCapacity)
	}
	if got := CompactCgroupMapCapacity().SocketBypass; got != 8192 {
		t.Fatalf("compact cgroup socket-bypass capacity = %d, want 8192", got)
	}
	if got := CompactCgroupMapCapacity().UDPRedirect; got != 16384 {
		t.Fatalf("compact UDP redirect capacity = %d, want 16384", got)
	}
	if got := CompactCgroupMapCapacity().UDPFlow; got != 16384 {
		t.Fatalf("compact UDP flow capacity = %d, want 16384", got)
	}
	if got := CompactSharedPacketRewriteMapCapacity().Bypass; got != 8192 {
		t.Fatalf("compact shared bypass capacity = %d, want 8192", got)
	}
	if CompactSelfBypassSocketCapacity != 8192 || CompactTCAssignmentCapacity != 8192 {
		t.Fatal("compact self-bypass and TC assignment capacities must be 8192")
	}
	if selfBypassSocketCapacity != 16384 || tcAssignmentCapacity != 32768 {
		t.Fatal("Linux runtime map capacities must be 16384/32768")
	}
}
