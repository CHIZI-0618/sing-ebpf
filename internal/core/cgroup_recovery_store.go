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

	redirectScratch   mapScanScratch[listenerLookupKey, originalDestinationValue]
	tokenScratch      mapScanScratch[uint64, listenerLookupKey]
	reclaimCandidates []udpReclaimCandidate
	liveSockets       map[uint64]struct{}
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
	s.liveSockets = nil
}
