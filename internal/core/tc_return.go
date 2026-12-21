//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"net/netip"
	"sync"
	"time"

	CiliumEBPF "github.com/cilium/ebpf"
	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

type tcReturnValue struct {
	LastSeenNS        uint64
	Generation        uint64
	InterfaceIndex    uint32
	Flags             uint32
	SourceMAC         MACAddress
	DestinationMAC    MACAddress
	NetworkGeneration uint32
}

// The high bit is reserved by native/tc_isolation.h for userspace retirement
// fencing. The lower 31 bits carry the network generation, which legitimately
// starts at 1 on every backend.
const tcReturnRetiring uint32 = ^networkGenerationMask

type tcReturnReference struct {
	key        tcAssignKey
	generation uint64
}

// tcReleasedReturnGrace is how long a route must stay quiet after its last
// consumer released it before maintenance reclaims it. It covers the FIN/ACK
// exchange and retransmissions of a closed local socket. Without it every
// finished flow kept its record for the whole idle window, so short-lived
// connections filled the map and new flows were refused.
const tcReleasedReturnGrace = 2 * time.Second

// tcReleasedReturnRetries bounds how often a released route that still sees
// packets is checked again before it is left to the idle sweep.
const tcReleasedReturnRetries = 3

type tcReleasedReturn struct {
	reference  tcReturnReference
	releasedNS uint64
	retries    uint8
}

// tcReturnStore owns tuple-preserving return routes, their consumer claims,
// and the bounded cleanup cursors for return and fragment maps.
type tcReturnStore struct {
	access          sync.Mutex
	references      map[tcReturnReference]uint32
	released        []tcReleasedReturn // release order; entries from releasedHead on are pending
	releasedHead    int
	sweepRemoved    uint32
	sweepScratch    mapScanScratch[tcAssignKey, tcReturnValue]
	fragmentScratch mapScanScratch[tcAssignKey, tcReturnValue]
}

// queueReleasedLocked records a route whose last consumer is gone. The queue
// holds at most limit entries; the oldest is dropped first and is still
// reclaimed by the idle sweep.
func (s *tcReturnStore) queueReleasedLocked(entry tcReleasedReturn, limit uint32) {
	if limit == 0 {
		return
	}
	if len(s.released)-s.releasedHead >= int(limit) {
		s.released[s.releasedHead] = tcReleasedReturn{}
		s.releasedHead++
	}
	if s.releasedHead > 0 && s.releasedHead*2 >= len(s.released) {
		pending := copy(s.released, s.released[s.releasedHead:])
		clear(s.released[pending:])
		s.released = s.released[:pending]
		s.releasedHead = 0
	}
	s.released = append(s.released, entry)
}

// nextDueReleasedLocked pops the oldest released route once its grace has
// passed. An empty queue drops its backing array so a burst of short flows
// does not keep the memory.
func (s *tcReturnStore) nextDueReleasedLocked(now, grace uint64) (tcReleasedReturn, bool) {
	if s.releasedHead == len(s.released) {
		if cap(s.released) > 64 {
			s.released = nil
		} else {
			s.released = s.released[:0]
		}
		s.releasedHead = 0
		return tcReleasedReturn{}, false
	}
	entry := s.released[s.releasedHead]
	if entry.releasedNS+grace > now {
		return tcReleasedReturn{}, false
	}
	s.released[s.releasedHead] = tcReleasedReturn{}
	s.releasedHead++
	return entry, true
}

func (s *tcReturnStore) releasedDueLocked(now, grace uint64) bool {
	return s.releasedHead < len(s.released) && s.released[s.releasedHead].releasedNS+grace <= now
}

// TCReturnHandle pins a tuple-preserving return route for one consumer. Every
// successful acquire must be released once, after the consumer stops writing.
// It is opaque and cannot be shared between backends or reconstructed by callers.
type TCReturnHandle struct {
	reference tcReturnReference
	owner     *TCBackend
}

func (h TCReturnHandle) IsValid() bool { return h.owner != nil && h.reference.generation != 0 }
func (h TCReturnHandle) Release() {
	if h.owner != nil {
		h.owner.ReleaseReturnRoute(h)
	}
}

func (b *TCBackend) retainReturnRouteLocked(key tcAssignKey, value tcReturnValue) TCReturnHandle {
	if b.flowStore.returns.references == nil {
		b.flowStore.returns.references = make(map[tcReturnReference]uint32)
	}
	ref := tcReturnReference{key: key, generation: value.Generation}
	b.flowStore.returns.references[ref]++
	return TCReturnHandle{reference: ref, owner: b}
}

func (b *TCBackend) AcquireReturnRoute(protocol uint8, source, destination netip.AddrPort) (TCReturnHandle, error) {
	if b == nil {
		return TCReturnHandle{}, errBackendClosed
	}
	key, err := makeTCAssignKey(protocol, destination, source, 0)
	if err != nil {
		return TCReturnHandle{}, err
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil || b.runtime.maps["tc_return"] == nil {
		return TCReturnHandle{}, errBackendClosed
	}
	b.flowStore.returns.access.Lock()
	defer b.flowStore.returns.access.Unlock()
	var value tcReturnValue
	if err = b.runtime.maps["tc_return"].Lookup(&key, &value); err != nil {
		return TCReturnHandle{}, err
	}
	if value.Generation == 0 {
		return TCReturnHandle{}, E.New("invalid TC return generation")
	}
	if value.NetworkGeneration&networkGenerationMask != b.control.NetworkGeneration {
		return TCReturnHandle{}, unix.ENOENT
	}
	if value.NetworkGeneration&tcReturnRetiring != 0 {
		return TCReturnHandle{}, E.New("TC return route is retiring")
	}
	return b.retainReturnRouteLocked(key, value), nil
}

// AcquireReplyRoute allows a UDP consumer to reply from a different endpoint
// without changing a packet tuple (e.g. a DNS response selected by its router).
// The alias inherits only the already-pinned client's return path.
func (b *TCBackend) AcquireReplyRoute(original TCReturnHandle, source netip.AddrPort) (TCReturnHandle, error) {
	if b == nil {
		return TCReturnHandle{}, errBackendClosed
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil || b.runtime.maps["tc_return"] == nil {
		return TCReturnHandle{}, errBackendClosed
	}
	b.flowStore.returns.access.Lock()
	defer b.flowStore.returns.access.Unlock()
	ref := original.reference
	if original.owner != b || ref.key.Protocol != ProtocolUDP || b.flowStore.returns.references[ref] == 0 {
		return TCReturnHandle{}, E.New("TC return route is not retained")
	}
	client := netip.AddrFrom16(ref.key.DestinationAddress)
	if ref.key.Family == unix.AF_INET {
		client = netip.AddrFrom4([4]byte(ref.key.DestinationAddress[:4]))
	}
	key, err := makeTCAssignKey(ProtocolUDP, source, netip.AddrPortFrom(client, ref.key.DestinationPort), 0)
	if err != nil {
		return TCReturnHandle{}, err
	}
	returnMap := b.runtime.maps["tc_return"]
	var value tcReturnValue
	if err = returnMap.Lookup(&ref.key, &value); err != nil {
		return TCReturnHandle{}, err
	}
	if value.Generation != ref.generation {
		return TCReturnHandle{}, E.New("TC return route generation changed")
	}
	if value.NetworkGeneration&networkGenerationMask != b.control.NetworkGeneration {
		return TCReturnHandle{}, unix.ENOENT
	}
	if value.NetworkGeneration&tcReturnRetiring != 0 {
		return TCReturnHandle{}, E.New("TC return route is retiring")
	}
	value.LastSeenNS = monotonicNowNS()
	value.Generation = value.LastSeenNS
	if err = returnMap.Update(&key, &value, CiliumEBPF.UpdateNoExist); err != nil && !errors.Is(err, unix.EEXIST) {
		return TCReturnHandle{}, err
	}
	var current tcReturnValue
	if err = returnMap.Lookup(&key, &current); err != nil {
		return TCReturnHandle{}, err
	}
	if current.NetworkGeneration&tcReturnRetiring != 0 {
		return TCReturnHandle{}, E.New("TC reply route is retiring")
	}
	if current.InterfaceIndex != value.InterfaceIndex || current.Flags != value.Flags || current.SourceMAC != value.SourceMAC || current.DestinationMAC != value.DestinationMAC {
		return TCReturnHandle{}, E.New("TC reply route belongs to another publisher")
	}
	return b.retainReturnRouteLocked(key, current), nil
}

func (b *TCBackend) ReleaseReturnRoute(handle TCReturnHandle) {
	if b == nil || handle.owner != b || !handle.IsValid() {
		return
	}
	b.flowStore.returns.access.Lock()
	defer b.flowStore.returns.access.Unlock()
	ref := handle.reference
	switch count := b.flowStore.returns.references[ref]; {
	case count > 1:
		b.flowStore.returns.references[ref] = count - 1
	case count == 1:
		delete(b.flowStore.returns.references, ref)
		// Keep the kernel record through FIN/ACK and delayed UDP replies. The
		// janitor reclaims it once it has been quiet for the release grace,
		// never on last release.
		b.flowStore.returns.queueReleasedLocked(tcReleasedReturn{reference: ref, releasedNS: monotonicNowNS()}, b.flowStore.assignment.capacity)
	}
}

// reclaimReleasedReturnRoutesLocked removes routes whose consumers are gone
// and that saw no packet during the release grace. It reports whether due
// entries remain after the budget. Caller holds b.access.
func (b *TCBackend) reclaimReleasedReturnRoutesLocked(returnMap *CiliumEBPF.Map, now uint64, budget uint32, result *TCFlowSweepResult) (bool, string, error) {
	grace := uint64(tcReleasedReturnGrace)
	store := &b.flowStore.returns
	for processed := uint32(0); ; processed++ {
		store.access.Lock()
		if processed >= budget {
			due := store.releasedDueLocked(now, grace)
			store.access.Unlock()
			return due, "", nil
		}
		entry, ok := store.nextDueReleasedLocked(now, grace)
		store.access.Unlock()
		if !ok {
			return false, "", nil
		}
		var current tcReturnValue
		if err := returnMap.Lookup(&entry.reference.key, &current); errors.Is(err, unix.ENOENT) {
			continue
		} else if err != nil {
			return false, TCFlowSweepFailureLookup, err
		}
		if current.Generation != entry.reference.generation || current.LastSeenNS == 0 {
			continue
		}
		if now > grace && current.LastSeenNS > now-grace {
			// Packets still arrive after the last release. Look again once the
			// route has been quiet for the grace; the idle sweep is the backstop.
			if entry.retries < tcReleasedReturnRetries {
				entry.retries++
				entry.releasedNS = current.LastSeenNS
				store.access.Lock()
				store.queueReleasedLocked(entry, b.flowStore.assignment.capacity)
				store.access.Unlock()
			}
			continue
		}
		removed, failure, err := b.deleteIdleReturnRoute(returnMap, entry.reference.key, current)
		if err != nil {
			return false, failure, err
		}
		if removed {
			result.ReturnRemoved++
		}
	}
}

// Caller holds b.access. The reference lock serializes acquisition with idle
// cleanup, so a live consumer cannot lose its route to a maintenance pass.
func (b *TCBackend) sweepReturnRoutesLocked(maxIdle time.Duration, budget uint32, result *TCFlowSweepResult) error {
	result.FailureMap = "sb_tc_return"
	returnMap := b.runtime.maps["tc_return"]
	if returnMap == nil {
		result.Failure = TCFlowSweepFailureClosed
		return errBackendClosed
	}
	now := monotonicNowNS()
	staleBefore := now - min(now, uint64(maxIdle))
	// Released routes are reclaimed first and outside the scan's usage
	// estimate. Counting them there could hide pressure, so the estimate stays
	// conservative and the next complete scan corrects it.
	releasesPending, failure, err := b.reclaimReleasedReturnRoutesLocked(returnMap, now, max(budget, 1)*8, result)
	if err != nil {
		result.Failure = failure
		return err
	}
	b.flowStore.returns.access.Lock()
	result.ReleasedPending = uint32(len(b.flowStore.returns.released) - b.flowStore.returns.releasedHead)
	if result.ReleasedPending != 0 && !releasesPending {
		if due := b.flowStore.returns.released[b.flowStore.returns.releasedHead].releasedNS + uint64(tcReleasedReturnGrace); due > now {
			result.ReleasedDue = time.Duration(due - now)
		}
	}
	b.flowStore.returns.access.Unlock()
	type candidate struct {
		key   tcAssignKey
		value tcReturnValue
	}
	var candidates []candidate
	scan, err := b.flowStore.returns.sweepScratch.scan(returnMap, b.flowStore.assignment.capacity, budget, func(key tcAssignKey, value tcReturnValue) {
		if value.NetworkGeneration&0x7fffffff != b.control.NetworkGeneration ||
			(value.LastSeenNS != 0 && value.LastSeenNS <= staleBefore) {
			candidates = append(candidates, candidate{key, value})
		}
	})
	if err != nil {
		result.Failure = TCFlowSweepFailureScan
		return err
	}
	result.ReturnScanned = scan.Scanned
	if scan.Restarted {
		b.flowStore.returns.sweepRemoved = 0
	}
	result.Complete = result.Complete && scan.Complete && !releasesPending
	for _, entry := range candidates {
		// Acquisition is serialized only with this candidate's recheck/delete,
		// not with the entire map traversal.
		removed, failure, deleteErr := b.deleteIdleReturnRoute(returnMap, entry.key, entry.value)
		if deleteErr != nil {
			result.Failure = failure
			return deleteErr
		}
		if removed {
			result.ReturnRemoved++
			b.flowStore.returns.sweepRemoved++
		}
	}
	if scan.Complete {
		result.ReturnUsageKnown = true
		result.ReturnUsage = MapUsage{Capacity: b.flowStore.assignment.capacity, Entries: scan.Entries - min(scan.Entries, b.flowStore.returns.sweepRemoved)}
		b.flowStore.returns.sweepRemoved = 0
		result.Pressure = result.Pressure || uint64(result.ReturnUsage.Entries)*100 >= uint64(result.ReturnUsage.Capacity)*70
	}
	// Fragment cache entries have a fixed short lifetime and no userspace
	// readers. Reclaim expired entries without touching live flow references.
	if fragmentMap := b.runtime.maps["tc_return_frag"]; fragmentMap != nil {
		result.FailureMap = "sb_tc_rfrag"
		candidates = candidates[:0]
		scan, err = b.flowStore.returns.fragmentScratch.scan(fragmentMap, min(b.flowStore.assignment.capacity, 1024), budget, func(key tcAssignKey, value tcReturnValue) {
			if now > value.LastSeenNS && now-value.LastSeenNS > uint64(2*time.Second) {
				candidates = append(candidates, candidate{key, value})
			}
		})
		if err != nil {
			result.Failure = TCFlowSweepFailureScan
			return err
		}
		result.Complete = result.Complete && scan.Complete
		for _, entry := range candidates {
			var current tcReturnValue
			if err = fragmentMap.Lookup(&entry.key, &current); errors.Is(err, unix.ENOENT) {
				continue
			} else if err != nil {
				result.Failure = TCFlowSweepFailureLookup
				return err
			}
			if current == entry.value {
				if err = fragmentMap.Delete(&entry.key); err != nil && !errors.Is(err, unix.ENOENT) {
					result.Failure = TCFlowSweepFailureDelete
					return err
				}
			}
		}
	}
	return nil
}

func (b *TCBackend) deleteIdleReturnRoute(returnMap *CiliumEBPF.Map, key tcAssignKey, expected tcReturnValue) (bool, string, error) {
	b.flowStore.returns.access.Lock()
	defer b.flowStore.returns.access.Unlock()
	if b.flowStore.returns.references[tcReturnReference{key, expected.Generation}] != 0 {
		return false, "", nil
	}
	var current tcReturnValue
	if err := returnMap.Lookup(&key, &current); errors.Is(err, unix.ENOENT) {
		return false, "", nil
	} else if err != nil {
		return false, TCFlowSweepFailureLookup, err
	}
	if current != expected {
		return false, "", nil
	}
	current.NetworkGeneration |= tcReturnRetiring
	if err := returnMap.Update(&key, &current, CiliumEBPF.UpdateAny); err != nil {
		return false, TCFlowSweepFailureLookup, err
	}
	var fenced tcReturnValue
	if err := returnMap.Lookup(&key, &fenced); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, "", nil
		}
		return false, TCFlowSweepFailureLookup, err
	}
	if !sameTCReturnRoute(fenced, expected) || fenced.NetworkGeneration&tcReturnRetiring == 0 {
		return false, "", nil
	}
	if err := returnMap.Delete(&key); errors.Is(err, unix.ENOENT) {
		return false, "", nil
	} else if err != nil {
		return false, TCFlowSweepFailureDelete, err
	}
	return true, "", nil
}

func sameTCReturnRoute(left, right tcReturnValue) bool {
	left.LastSeenNS, right.LastSeenNS = 0, 0
	left.NetworkGeneration, right.NetworkGeneration = 0, 0
	return left == right
}
