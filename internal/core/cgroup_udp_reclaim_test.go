//go:build with_ebpf && (linux || android)

package core

import "testing"

func TestReclaimCandidatesAreDeduplicated(t *testing.T) {
	var store cgroupRecoveryStore
	key := listenerLookupKey{Family: addressFamilyIPv4, Protocol: ProtocolUDP, ListenerPort: 53}
	candidate := udpReclaimCandidate{key: key, cookie: 7}
	store.beginReclaimCandidates()
	store.addReclaimCandidate(candidate)
	store.addReclaimCandidate(candidate)
	store.addReclaimCandidate(udpReclaimCandidate{key: key, cookie: 8})
	if len(store.reclaimCandidates) != 2 {
		t.Fatalf("candidate count = %d, want 2", len(store.reclaimCandidates))
	}
	if store.reclaimDuplicates != 1 {
		t.Fatalf("duplicate count = %d, want 1", store.reclaimDuplicates)
	}
	store.beginReclaimCandidates()
	if len(store.reclaimCandidates) != 0 || store.reclaimDuplicates != 0 {
		t.Fatalf("begin did not reset candidates: len=%d duplicates=%d", len(store.reclaimCandidates), store.reclaimDuplicates)
	}
}

func TestFinishReclaimTraversalReportsUsage(t *testing.T) {
	var store cgroupRecoveryStore
	store.redirectReclaimed = 3
	store.tokenReclaimed = 1
	if usage := store.finishReclaimTraversal(mapScanResult{Entries: 10}, mapScanResult{Entries: 12}, 64); usage != (MapUsage{}) {
		t.Fatalf("partial traversal usage = %+v", usage)
	}
	if store.redirectReclaimed != 3 || store.tokenReclaimed != 1 {
		t.Fatalf("partial traversal reset reclaim counts: redirect=%d token=%d", store.redirectReclaimed, store.tokenReclaimed)
	}
	usage := store.finishReclaimTraversal(mapScanResult{Entries: 10, Complete: true}, mapScanResult{Entries: 12, Complete: true}, 64)
	if usage != (MapUsage{Entries: 11, Capacity: 64}) {
		t.Fatalf("complete traversal usage = %+v", usage)
	}
	if store.redirectReclaimed != 0 || store.tokenReclaimed != 0 {
		t.Fatalf("complete traversal kept reclaim counts: redirect=%d token=%d", store.redirectReclaimed, store.tokenReclaimed)
	}
	store.redirectReclaimed = 5
	usage = store.finishReclaimTraversal(mapScanResult{Entries: 2, Complete: true}, mapScanResult{}, 64)
	if usage != (MapUsage{}) {
		t.Fatalf("redirect-only traversal usage = %+v", usage)
	}
	usage = store.finishReclaimTraversal(mapScanResult{}, mapScanResult{Complete: true}, 64)
	if usage != (MapUsage{Capacity: 64}) {
		t.Fatalf("over-counted reclaim usage = %+v", usage)
	}
}

func TestFinishReclaimTraversalWaitsForBothMaps(t *testing.T) {
	var store cgroupRecoveryStore
	store.redirectReclaimed = 3
	if usage := store.finishReclaimTraversal(mapScanResult{Entries: 10, Complete: true}, mapScanResult{}, 64); usage != (MapUsage{}) {
		t.Fatalf("partial traversal yielded pressure sample: %+v", usage)
	}
	store.tokenReclaimed = 1
	usage := store.finishReclaimTraversal(mapScanResult{}, mapScanResult{Entries: 5, Complete: true}, 64)
	if usage != (MapUsage{Entries: 7, Capacity: 64}) {
		t.Fatalf("cross-call traversal usage = %+v", usage)
	}
}
