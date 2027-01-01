//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// ErrTCAssignmentNotFound distinguishes a missing userspace assignment from
// an assignment that was found but belongs to an older network incarnation.
// Callers can use errors.Is while retaining the underlying kernel errno.
var ErrTCAssignmentNotFound = errors.New("TC eBPF assignment not found")

var ErrTCAssignmentStale = errors.New("TC eBPF assignment is stale")

type tcAssignKey struct {
	Family             uint8
	Protocol           uint8
	SourcePort         uint16
	DestinationPort    uint16
	Reserved           uint16
	InterfaceIndex     uint32
	SourceAddress      [16]byte
	DestinationAddress [16]byte
}

type tcAssignmentClaim struct {
	SocketCookie uint64
	Generation   uint64
	State        uint32
	Reserved     uint32
}

const (
	tcAssignmentClaimPublish uint32 = 1
	tcAssignmentClaimRetire  uint32 = 2
)

// tcAssignmentReleased marks an assignment whose consumer session closed. The
// record stays readable for datagrams already delivered: a consumer that reads
// one of them after the close still finds its metadata. The next packet of the
// tuple republishes the record, because its network generation no longer
// matches; a record still released after tcReleasedAssignmentGrace is
// reclaimed by maintenance. Deleting at close instead lost the first datagram
// of a session that reopened while the close was in progress, and the
// kernel's coalesced activity stamp cannot show such a packet to a delayed
// delete either.
const tcAssignmentReleased uint32 = ^networkGenerationMask

// Stored only in the kernel assignment path byte, never in the public path.
// Cleanup follows the incarnation even if delivery has since been replaced.
const tcPathNoMirror uint8 = 1 << 7

func (a TCAssignment) hasMirror(protocol uint8) bool {
	return protocol == ProtocolUDP && a.Path&tcPathNoMirror == 0
}

const tcReleasedAssignmentGrace = 2 * time.Second

// Publishing a record takes the kernel about a microsecond, or as long as the
// processor doing it is taken away.
const (
	tcAssignmentPublishChecks   = 10
	tcAssignmentPublishInterval = 20 * time.Microsecond
)

type TCAssignment struct {
	SocketCookie      uint64
	LastSeenNS        uint64
	Generation        uint64
	InterfaceIndex    uint32
	SourceMAC         MACAddress
	Path              uint8
	SourceMACValid    uint8
	NetworkGeneration uint32
}

// TCFlowSweepResult describes one bounded cleanup pass. Entries are
// removed after their kernel timestamp exceeds maxIdle and an immediate
// value/generation recheck still matches. The per-map scan budget also applies
// on batch-capable kernels; Complete covers assignment, return and fragments.
type TCFlowSweepResult struct {
	ReturnUsage      MapUsage
	ReturnUsageKnown bool
	ReturnScanned    uint32
	ReturnRemoved    uint32
	Usage            MapUsage
	Scanned          uint32
	Removed          uint32
	Complete         bool
	UsageKnown       bool
	Pressure         bool
	Failure          string
	FailureMap       string
	Missing          uint32
	Superseded       uint32
	InFlight         uint32
	// ReleasedPending counts the assignments or the return routes, whichever
	// are more, whose consumers are gone and that wait for the release grace.
	// ReleasedDue is how long until the oldest of either can be reclaimed, so
	// a caller can run its next pass then instead of after a full cooldown.
	// Zero with pending records means due now.
	ReleasedPending uint32
	ReleasedDue     time.Duration
}

const (
	TCFlowSweepFailureClosed     = "closed"
	TCFlowSweepFailureScan       = "scan"
	TCFlowSweepFailureLookup     = "lookup"
	TCFlowSweepFailureDelete     = "delete"
	TCFlowSweepFailureRetirement = "retirement_failed"
)

type tcAssignmentSweepEntry struct {
	key   tcAssignKey
	value TCAssignment
}

// tcAssignmentStore owns the kernel assignment map and all userspace state
// needed to inspect it. Keeping the scan cursor, candidate buffer and removal
// accounting with the map prevents the TC runtime from accumulating flow-store
// details as return routes and fragment state are refactored next.
type tcAssignmentStore struct {
	mapFD        int
	udpLookupFD  int
	capacity     uint32
	consumeMode  atomic.Int32
	sweepAccess  sync.Mutex
	sweepRemoved uint32
	sweepScratch mapScanScratch[tcAssignKey, TCAssignment]
	candidates   []tcAssignmentSweepEntry
	// removeAccess is held while a record is out of its map to be checked.
	removeAccess sync.Mutex

	releaseAccess sync.Mutex
	tcReleaseQueue[tcReleasedAssignment]
}

// tcReleasedAssignment names an incarnation that its session released.
type tcReleasedAssignment struct {
	key        tcAssignKey
	generation uint64
	releasedNS uint64
}

func (r tcReleasedAssignment) releasedAt() uint64 { return r.releasedNS }

func makeTCAssignKey(protocol uint8, source, destination netip.AddrPort, interfaceIndex uint32) (tcAssignKey, error) {
	var key tcAssignKey
	if !source.IsValid() || !destination.IsValid() || source.Addr().Is4() != destination.Addr().Is4() {
		return key, E.New("invalid TC eBPF assignment tuple")
	}
	key.Protocol = protocol
	key.SourcePort = source.Port()
	key.DestinationPort = destination.Port()
	key.InterfaceIndex = interfaceIndex
	if source.Addr().Is4() {
		key.Family = addressFamilyIPv4
		source4 := source.Addr().As4()
		destination4 := destination.Addr().As4()
		copy(key.SourceAddress[:4], source4[:])
		copy(key.DestinationAddress[:4], destination4[:])
	} else {
		key.Family = addressFamilyIPv6
		key.SourceAddress = source.Addr().As16()
		key.DestinationAddress = destination.Addr().As16()
	}
	return key, nil
}

// AcceptTCP holds the control generation steady across the two map operations.
// If pinning fails the caller closes the connection. Restoring consumed setup
// metadata could overwrite a newer SYN.
func (b *TCBackend) AcceptTCP(source, destination netip.AddrPort) (TCAssignment, TCReturnHandle, error) {
	if b == nil {
		return TCAssignment{}, TCReturnHandle{}, errBackendClosed
	}
	key, err := makeTCAssignKey(ProtocolTCP, source, destination, 0)
	if err != nil {
		return TCAssignment{}, TCReturnHandle{}, err
	}
	b.access.RLock()
	defer b.access.RUnlock()
	assignment, err := b.consumeTCPAssignmentLocked(&key)
	if err != nil {
		return TCAssignment{}, TCReturnHandle{}, err
	}
	key.SourceAddress, key.DestinationAddress = key.DestinationAddress, key.SourceAddress
	key.SourcePort, key.DestinationPort = key.DestinationPort, key.SourcePort
	handle, err := b.acquireReturnRouteLocked(key)
	if err != nil {
		return TCAssignment{}, TCReturnHandle{}, fmt.Errorf("%w: %w", ErrTCReturnRoute, err)
	}
	return assignment, handle, nil
}

var ErrTCReturnRoute = errors.New("retain TC TCP return route")

func (b *TCBackend) LookupUDPAssignment(source, destination netip.AddrPort, interfaceIndex uint32) (TCAssignment, error) {
	if b == nil {
		return TCAssignment{}, errBackendClosed
	}
	key, err := makeTCAssignKey(ProtocolUDP, source, destination, interfaceIndex)
	if err != nil {
		return TCAssignment{}, err
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil {
		return TCAssignment{}, errBackendClosed
	}
	var assignment TCAssignment
	err = lookupMap(b.flowStore.assignment.mapFD, unsafe.Pointer(&key), unsafe.Pointer(&assignment))
	if err != nil && errors.Is(err, unix.ENOENT) {
		err = b.lookupUnsettledAssignment(key, &assignment)
	}
	if err = b.validateAssignmentLocked(&assignment, err); err != nil {
		return TCAssignment{}, err
	}
	return assignment, nil
}

// Kernels without atomic consumption leave TCP setup metadata for bounded maintenance.
func (b *TCBackend) consumeTCPAssignmentLocked(key *tcAssignKey) (TCAssignment, error) {
	if b.runtime == nil {
		return TCAssignment{}, errBackendClosed
	}
	var assignment TCAssignment
	_, err := consumeMapElement(&b.flowStore.assignment.consumeMode, b.flowStore.assignment.mapFD,
		unsafe.Pointer(key), unsafe.Pointer(&assignment))
	if err = b.validateAssignmentLocked(&assignment, err); err != nil {
		return TCAssignment{}, err
	}
	return assignment, nil
}

func (b *TCBackend) validateAssignmentLocked(assignment *TCAssignment, err error) error {
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("%w: %w", ErrTCAssignmentNotFound, err)
		}
		return err
	}
	// A released record still describes datagrams delivered before its close.
	assignment.NetworkGeneration &= networkGenerationMask
	if assignment.NetworkGeneration != b.control.NetworkGeneration {
		return fmt.Errorf("%w: %w", ErrTCAssignmentStale, unix.ENOENT)
	}
	assignment.Path &^= tcPathNoMirror
	return nil
}

// lookupUnsettledAssignment looks again for a record that was missing. A
// datagram can be read before its record is there: one of two that open a flow
// at the same time is delivered while the other still publishes the record, and
// maintenance takes a record out of the map for a moment to check it.
func (b *TCBackend) lookupUnsettledAssignment(key tcAssignKey, assignment *TCAssignment) error {
	store := &b.flowStore.assignment
	// Taking the lock waits for a removal in progress.
	store.removeAccess.Lock()
	store.removeAccess.Unlock() //nolint:staticcheck
	claimMap := b.runtime.maps["tc_assignment_claim"]
	for range tcAssignmentPublishChecks {
		// The claim is read first: once it is gone, the record is final.
		publishing := false
		if claimMap != nil {
			var claim tcAssignmentClaim
			publishing = lookupMap(claimMap.FD(), unsafe.Pointer(&key), unsafe.Pointer(&claim)) == nil &&
				claim.State == tcAssignmentClaimPublish
		}
		err := lookupMap(store.mapFD, unsafe.Pointer(&key), unsafe.Pointer(assignment))
		if !publishing || !errors.Is(err, unix.ENOENT) {
			return err
		}
		time.Sleep(tcAssignmentPublishInterval)
	}
	return unix.ENOENT
}

// ReleaseUDPAssignmentIfMatch releases one assignment only when its incarnation
// still belongs to the closing session. The retirement claim fences the value
// between the first lookup and the release. The record is not deleted here:
// it is marked released and maintenance reclaims it after a quiet grace,
// unless a new packet of the tuple republishes it first.
func (b *TCBackend) ReleaseUDPAssignmentIfMatch(source, destination netip.AddrPort, interfaceIndex uint32, expected TCAssignment) (bool, error) {
	if b == nil {
		return false, errBackendClosed
	}
	key, err := makeTCAssignKey(ProtocolUDP, source, destination, interfaceIndex)
	if err != nil {
		return false, err
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil {
		return false, errBackendClosed
	}
	var current TCAssignment
	if err = lookupMap(b.flowStore.assignment.mapFD, unsafe.Pointer(&key), unsafe.Pointer(&current)); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, err
	}
	if !sameTCAssignment(current, expected) {
		return false, nil
	}
	claimMap := b.runtime.maps["tc_assignment_claim"]
	if claimMap == nil {
		return false, E.New("TC assignment claim map is unavailable")
	}
	claim := tcAssignmentClaim{SocketCookie: current.SocketCookie, Generation: current.Generation, State: tcAssignmentClaimRetire}
	if err = updateMapWithFlags(claimMap.FD(), unsafe.Pointer(&key), unsafe.Pointer(&claim), bpfNoExist); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return false, nil
		}
		return false, err
	}
	defer deleteMap(claimMap.FD(), unsafe.Pointer(&key))
	var fenced TCAssignment
	if err = lookupMap(b.flowStore.assignment.mapFD, unsafe.Pointer(&key), unsafe.Pointer(&fenced)); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, err
	}
	if !sameTCAssignment(fenced, expected) {
		return false, nil
	}
	fenced.NetworkGeneration |= tcAssignmentReleased
	fenced.LastSeenNS = monotonicNowNS()
	if err = updateMapWithFlags(b.flowStore.assignment.mapFD, unsafe.Pointer(&key), unsafe.Pointer(&fenced), uint64(CiliumEBPF.UpdateExist)); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, err
	}
	store := &b.flowStore.assignment
	store.releaseAccess.Lock()
	store.queueReleasedLocked(tcReleasedAssignment{key: key, generation: fenced.Generation, releasedNS: fenced.LastSeenNS}, store.capacity)
	store.releaseAccess.Unlock()
	return true, nil
}

// sameTCAssignment compares two incarnations. The activity stamp and the
// release mark are state of one incarnation, not part of its identity.
func sameTCAssignment(left, right TCAssignment) bool {
	left.LastSeenNS, right.LastSeenNS = 0, 0
	left.Path &^= tcPathNoMirror
	right.Path &^= tcPathNoMirror
	left.NetworkGeneration &= networkGenerationMask
	right.NetworkGeneration &= networkGenerationMask
	return left == right
}

// reclaimable reports whether maintenance may delete an assignment: an older
// network incarnation, a released record quiet for the release grace, or a
// live record idle for maxIdle.
func (b *TCBackend) assignmentReclaimable(value TCAssignment, staleBefore, releasedBefore uint64) bool {
	if value.NetworkGeneration&networkGenerationMask != b.control.NetworkGeneration {
		return true
	}
	if value.NetworkGeneration&tcAssignmentReleased != 0 {
		return value.LastSeenNS <= releasedBefore
	}
	return value.LastSeenNS != 0 && value.LastSeenNS <= staleBefore
}

// removeReclaimableAssignment deletes candidate unless its record changed or
// was used since it was found. Caller holds b.access and the sweep lock.
func (b *TCBackend) removeReclaimableAssignment(candidate tcAssignmentSweepEntry, staleBefore, releasedBefore uint64, result *TCFlowSweepResult) (bool, error) {
	var err error
	var current TCAssignment
	if err = lookupMap(b.flowStore.assignment.mapFD, unsafe.Pointer(&candidate.key), unsafe.Pointer(&current)); err != nil {
		if errors.Is(err, unix.ENOENT) {
			result.Missing++
			return false, nil
		}
		result.Failure = TCFlowSweepFailureLookup
		return false, err
	}
	if current.Generation != candidate.value.Generation || !sameTCAssignment(current, candidate.value) {
		result.Superseded++
		return false, nil
	}
	return b.removeCurrentAssignment(candidate.key, current, staleBefore, releasedBefore, result)
}

// removeCurrentAssignment is removeReclaimableAssignment for a record that was
// just read.
func (b *TCBackend) removeCurrentAssignment(key tcAssignKey, current TCAssignment, staleBefore, releasedBefore uint64, result *TCFlowSweepResult) (bool, error) {
	if !b.assignmentReclaimable(current, staleBefore, releasedBefore) {
		result.InFlight++
		return false, nil
	}
	claimMap := b.runtime.maps["tc_assignment_claim"]
	if b.flowStore.assignment.consumeMode.Load() != mapLookupAndDeleteUnsupported {
		var publishing tcAssignmentClaim
		if lookupMap(claimMap.FD(), unsafe.Pointer(&key), unsafe.Pointer(&publishing)) == nil {
			result.InFlight++
			return false, nil
		}
		if removed, handled, err := b.takeAssignment(key, current, staleBefore, releasedBefore, result); handled {
			return removed, err
		}
	}
	// Without an atomic removal the record is fenced instead. A packet that
	// arrives meanwhile is delivered, but cannot publish its record.
	claim := tcAssignmentClaim{SocketCookie: current.SocketCookie, Generation: current.Generation, State: tcAssignmentClaimRetire}
	var err error
	if claimErr := updateMapWithFlags(claimMap.FD(), unsafe.Pointer(&key), unsafe.Pointer(&claim), bpfNoExist); claimErr != nil {
		if errors.Is(claimErr, unix.EEXIST) {
			result.InFlight++
			return false, nil
		}
		result.Failure = TCFlowSweepFailureLookup
		return false, claimErr
	}
	var fenced TCAssignment
	if err = lookupMap(b.flowStore.assignment.mapFD, unsafe.Pointer(&key), unsafe.Pointer(&fenced)); err != nil {
		_ = deleteMap(claimMap.FD(), unsafe.Pointer(&key))
		if errors.Is(err, unix.ENOENT) {
			result.Missing++
			return false, nil
		}
		result.Failure = TCFlowSweepFailureLookup
		return false, err
	}
	// The release mark is part of this check: a packet that republished
	// a released record cleared it with a new generation.
	if !sameTCAssignment(fenced, current) || fenced.NetworkGeneration != current.NetworkGeneration ||
		!b.assignmentReclaimable(fenced, staleBefore, releasedBefore) {
		_ = deleteMap(claimMap.FD(), unsafe.Pointer(&key))
		result.InFlight++
		return false, nil
	}
	if err = deleteMap(b.flowStore.assignment.mapFD, unsafe.Pointer(&key)); err != nil && !errors.Is(err, unix.ENOENT) {
		_ = deleteMap(claimMap.FD(), unsafe.Pointer(&key))
		result.Failure = TCFlowSweepFailureDelete
		return false, err
	}
	if fenced.hasMirror(key.Protocol) {
		lookupKey := key
		lookupKey.InterfaceIndex = 0
		_ = deleteMap(b.flowStore.assignment.udpLookupFD, unsafe.Pointer(&lookupKey))
	}
	_ = deleteMap(claimMap.FD(), unsafe.Pointer(&key))
	result.Removed++
	return true, nil
}

// takeAssignment removes a record and its listener mirror by taking them out of
// their maps, and puts back what a packet published since current was read. It
// needs no claim, so that packet is never kept from publishing. handled is
// false if the kernel cannot do it.
func (b *TCBackend) takeAssignment(key tcAssignKey, current TCAssignment, staleBefore, releasedBefore uint64, result *TCFlowSweepResult) (removed, handled bool, err error) {
	store := &b.flowStore.assignment
	store.removeAccess.Lock()
	defer store.removeAccess.Unlock()
	var taken TCAssignment
	consumed, err := consumeMapElement(&store.consumeMode, store.mapFD, unsafe.Pointer(&key), unsafe.Pointer(&taken))
	switch {
	case errors.Is(err, unix.ENOENT):
		result.Missing++
		return false, true, nil
	case err != nil:
		result.Failure = TCFlowSweepFailureDelete
		return false, true, err
	case !consumed:
		return false, false, nil
	}
	if !sameTCAssignment(taken, current) || taken.NetworkGeneration != current.NetworkGeneration ||
		!b.assignmentReclaimable(taken, staleBefore, releasedBefore) {
		result.InFlight++
		return false, true, b.restoreAssignment(store.mapFD, key, taken, result)
	}
	if taken.hasMirror(key.Protocol) {
		mirrorKey := key
		mirrorKey.InterfaceIndex = 0
		var mirror TCAssignment
		if consumed, _ = consumeMapElement(&store.consumeMode, store.udpLookupFD, unsafe.Pointer(&mirrorKey), unsafe.Pointer(&mirror)); consumed &&
			mirror.Generation != taken.Generation {
			// The mirror is published first; its record follows.
			if err = b.restoreAssignment(store.udpLookupFD, mirrorKey, mirror, result); err != nil {
				return false, true, err
			}
		}
	}
	result.Removed++
	return true, true, nil
}

// restoreAssignment puts back a record that was taken, unless a packet already
// published another.
func (b *TCBackend) restoreAssignment(mapFD int, key tcAssignKey, value TCAssignment, result *TCFlowSweepResult) error {
	err := updateMapWithFlags(mapFD, unsafe.Pointer(&key), unsafe.Pointer(&value), bpfNoExist)
	if err != nil && !errors.Is(err, unix.EEXIST) {
		result.Failure = TCFlowSweepFailureDelete
		return err
	}
	return nil
}

// reclaimReleasedAssignments removes assignments whose session closed and whose
// grace has passed. It reports whether due records remain after the budget.
// Caller holds b.access and the sweep lock.
func (b *TCBackend) reclaimReleasedAssignments(now, staleBefore, releasedBefore uint64, grace time.Duration, budget uint32, result *TCFlowSweepResult) (bool, error) {
	store := &b.flowStore.assignment
	due := false
	for processed := uint32(0); ; processed++ {
		store.releaseAccess.Lock()
		if processed >= budget {
			due = store.releasedDueLocked(now, uint64(grace))
			store.releaseAccess.Unlock()
			break
		}
		entry, loaded := store.nextDueReleasedLocked(now, uint64(grace))
		store.releaseAccess.Unlock()
		if !loaded {
			break
		}
		var current TCAssignment
		if err := lookupMap(store.mapFD, unsafe.Pointer(&entry.key), unsafe.Pointer(&current)); errors.Is(err, unix.ENOENT) {
			continue
		} else if err != nil {
			result.Failure = TCFlowSweepFailureLookup
			return false, err
		}
		// A packet that republished the record gave it a new generation and
		// a session of its own.
		if current.Generation != entry.generation || current.NetworkGeneration&tcAssignmentReleased == 0 {
			continue
		}
		if _, err := b.removeCurrentAssignment(entry.key, current, staleBefore, releasedBefore, result); err != nil {
			return false, err
		}
	}
	store.releaseAccess.Lock()
	result.recordReleased(store.pendingLocked(), store.oldestDueLocked(now, uint64(grace)))
	store.releaseAccess.Unlock()
	return due, nil
}

// releasedGraces returns how long released return routes and assignments stay.
func (b *TCBackend) releasedGraces() (returns, assignments time.Duration) {
	capacity := b.flowStore.assignment.capacity
	b.flowStore.returns.access.Lock()
	returns = tcReleaseGrace(tcReleasedReturnGrace, b.flowStore.returns.pendingLocked(), capacity)
	b.flowStore.returns.access.Unlock()
	b.flowStore.assignment.releaseAccess.Lock()
	assignments = tcReleaseGrace(tcReleasedAssignmentGrace, b.flowStore.assignment.pendingLocked(), capacity)
	b.flowStore.assignment.releaseAccess.Unlock()
	return returns, assignments
}

// SweepFlows performs a bounded cleanup pass for TC assignments and then
// delegates return-route and fragment cleanup to the paired stores.
func (b *TCBackend) SweepFlows(maxIdle time.Duration, fallbackBudget uint32) (TCFlowSweepResult, error) {
	if b == nil {
		return TCFlowSweepResult{Failure: TCFlowSweepFailureClosed}, errBackendClosed
	}
	if maxIdle <= 0 || fallbackBudget == 0 {
		return TCFlowSweepResult{}, unix.EINVAL
	}
	maxIdle = max(maxIdle, 2*time.Second)
	b.flowStore.assignment.sweepAccess.Lock()
	defer b.flowStore.assignment.sweepAccess.Unlock()
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil || b.runtime.maps["tc_assignment"] == nil || b.runtime.maps["tc_assignment_claim"] == nil {
		return TCFlowSweepResult{Failure: TCFlowSweepFailureClosed}, errBackendClosed
	}
	result := TCFlowSweepResult{Usage: MapUsage{Capacity: b.flowStore.assignment.capacity}, FailureMap: "sb_tc_assign"}
	now := monotonicNowNS()
	staleBefore := now - min(now, uint64(maxIdle))
	returnGrace, assignmentGrace := b.releasedGraces()
	releasedBefore := now - min(now, uint64(assignmentGrace))
	// Released records are reclaimed first, in release order: the scan below
	// covers a bounded part of the map per pass, and short UDP flows can end
	// faster than it gets around to them.
	releasesPending, err := b.reclaimReleasedAssignments(now, staleBefore, releasedBefore, assignmentGrace, fallbackBudget*8, &result)
	if err != nil {
		return result, err
	}
	b.flowStore.assignment.candidates = b.flowStore.assignment.candidates[:0]
	scan, err := b.flowStore.assignment.sweepScratch.scan(b.runtime.maps["tc_assignment"], b.flowStore.assignment.capacity, fallbackBudget,
		func(key tcAssignKey, value TCAssignment) {
			if b.assignmentReclaimable(value, staleBefore, releasedBefore) {
				b.flowStore.assignment.candidates = append(b.flowStore.assignment.candidates, tcAssignmentSweepEntry{key: key, value: value})
			}
		})
	if err != nil {
		result.Failure = TCFlowSweepFailureScan
		return result, err
	}
	result.Scanned, result.Complete = scan.Scanned, scan.Complete
	assignmentsComplete := scan.Complete
	result.Complete = result.Complete && !releasesPending
	if scan.Restarted {
		b.flowStore.assignment.sweepRemoved = 0
	}
	for _, candidate := range b.flowStore.assignment.candidates {
		removed, err := b.removeReclaimableAssignment(candidate, staleBefore, releasedBefore, &result)
		if err != nil {
			return result, err
		}
		if removed {
			b.flowStore.assignment.sweepRemoved++
		}
	}
	if assignmentsComplete {
		result.Usage.Entries = scan.Entries - min(scan.Entries, b.flowStore.assignment.sweepRemoved)
		b.flowStore.assignment.sweepRemoved = 0
		result.UsageKnown = true
		result.Pressure = uint64(result.Usage.Entries)*100 >= uint64(result.Usage.Capacity)*70
	}
	if err = b.sweepReturnRoutesLocked(max(maxIdle, time.Second), returnGrace, fallbackBudget, &result); err != nil {
		return result, err
	}
	if result.Failure == "" {
		result.FailureMap = ""
	}
	return result, nil
}
