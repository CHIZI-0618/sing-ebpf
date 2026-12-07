//go:build with_ebpf && (linux || android)

package core

import "sync"

// cgroupRecoveryStore owns userspace state for bounded UDP recovery cleanup.
// The kernel map remains part of the cgroup runtime; this store owns only the
// cursor, candidate buffer and serialization needed by maintenance callers.
type cgroupRecoveryStore struct {
	access     sync.Mutex
	scratch    mapScanScratch[listenerLookupKey, originalDestinationValue]
	candidates []udpRecoveryEntry
	removed    uint32

	redirectScratch     mapScanScratch[listenerLookupKey, originalDestinationValue]
	tokenScratch        mapScanScratch[uint64, listenerLookupKey]
	reclaimCandidates   []udpReclaimCandidate
	reclaimCandidateSet map[udpReclaimCandidate]struct{}
	liveSockets         map[uint64]struct{}
	redirectReclaimed   uint32
	tokenReclaimed      uint32
	reclaimDuplicates   uint32
	redirectScanDone    bool
	tokenScanDone       bool
	redirectScanUsage   MapUsage
}

func (s *cgroupRecoveryStore) reset() {
	// Keep access intact: callers reset the store while holding this mutex
	// during backend shutdown. Zeroing the whole struct would replace the
	// locked mutex and make the deferred Unlock panic.
	s.scratch = mapScanScratch[listenerLookupKey, originalDestinationValue]{}
	s.candidates = nil
	s.removed = 0
	s.redirectScratch = mapScanScratch[listenerLookupKey, originalDestinationValue]{}
	s.tokenScratch = mapScanScratch[uint64, listenerLookupKey]{}
	s.reclaimCandidates = nil
	s.reclaimCandidateSet = nil
	s.liveSockets = nil
	s.redirectReclaimed = 0
	s.tokenReclaimed = 0
	s.reclaimDuplicates = 0
	s.redirectScanDone = false
	s.tokenScanDone = false
	s.redirectScanUsage = MapUsage{}
}

func (s *cgroupRecoveryStore) beginReclaimCandidates() {
	s.reclaimCandidates = s.reclaimCandidates[:0]
	if s.reclaimCandidateSet == nil {
		s.reclaimCandidateSet = make(map[udpReclaimCandidate]struct{})
	} else {
		clear(s.reclaimCandidateSet)
	}
	s.reclaimDuplicates = 0
}

func (s *cgroupRecoveryStore) addReclaimCandidate(candidate udpReclaimCandidate) {
	if candidate.cookie == 0 {
		return
	}
	if _, exists := s.reclaimCandidateSet[candidate]; exists {
		s.reclaimDuplicates++
		return
	}
	s.reclaimCandidateSet[candidate] = struct{}{}
	s.reclaimCandidates = append(s.reclaimCandidates, candidate)
}

func (s *cgroupRecoveryStore) finishReclaimTraversal(redirectScan, tokenScan mapScanResult, capacity uint32) MapUsage {
	if redirectScan.Complete {
		s.redirectScanUsage = MapUsage{Entries: redirectScan.Entries - min(redirectScan.Entries, s.redirectReclaimed), Capacity: capacity}
		s.redirectReclaimed = 0
	}
	if tokenScan.Complete {
		entries := tokenScan.Entries - min(tokenScan.Entries, s.tokenReclaimed)
		usage := MapUsage{Entries: max(s.redirectScanUsage.Entries, entries), Capacity: capacity}
		s.tokenReclaimed = 0
		s.redirectScanUsage = MapUsage{}
		return usage
	}
	return MapUsage{}
}
