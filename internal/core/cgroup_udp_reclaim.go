//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

const (
	UDPSocketReclaimNotRequired      = "not_required"
	UDPSocketReclaimForeignNamespace = "foreign_network_namespace"
	UDPSocketReclaimDiagUnavailable  = "socket_diag_unavailable"
)

type UDPSocketReclaimResult struct {
	Scanned    uint32
	Reclaimed  uint32
	Duplicates uint32
	Complete   bool
	Skipped    string
	Usage      MapUsage
	Liveness   UDPSocketLivenessWork
}

type udpReclaimCandidate struct {
	key    listenerLookupKey
	cookie uint64
}

// ReclaimDestroyedUDPSocket uses positive kernel destruction evidence to reclaim
// cookie-indexed UDP state without a namespace scan or socket dump. Cookies not
// present in the token index are ignored; unconnected flows and orphan redirect
// entries still require the periodic liveness reconciliation. The caller must
// obtain cookies from a verified kernel notification source, never from peers.
func (b *CgroupBackend) ReclaimDestroyedUDPSocket(cookie uint64) (bool, error) {
	if b == nil {
		return false, errBackendClosed
	}
	if cookie == 0 || cookie == ^uint64(0) {
		return false, unix.EINVAL
	}
	b.recovery.access.Lock()
	defer b.recovery.access.Unlock()
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil {
		return false, errBackendClosed
	}
	if cgroupUDPCleanupModeLocked(b.runtime) != cgroupUDPCleanupLRUFallback {
		return false, unix.EOPNOTSUPP
	}
	var key listenerLookupKey
	err := lookupMap(b.runtime.udp_token_map_fd, unsafe.Pointer(&cookie), unsafe.Pointer(&key))
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, E.Cause(err, "lookup destroyed UDP socket token")
	}
	return b.reclaimReleasedUDPSocketLocked(key, cookie)
}

func (b *CgroupBackend) ReclaimReleasedUDPSockets(budget uint32) (UDPSocketReclaimResult, error) {
	var work UDPSocketLivenessWork
	result, err := b.reclaimReleasedUDPSockets(budget, func(live map[uint64]struct{}) (string, error) {
		return collectLiveUDPSocketCookiesMeasured(live, &work)
	})
	result.Liveness = work
	return result, err
}

func (b *CgroupBackend) reclaimReleasedUDPSockets(
	budget uint32,
	collect func(map[uint64]struct{}) (string, error),
) (result UDPSocketReclaimResult, err error) {
	if b == nil {
		return UDPSocketReclaimResult{}, errBackendClosed
	}
	if budget == 0 {
		return UDPSocketReclaimResult{}, unix.EINVAL
	}
	b.recovery.access.Lock()
	defer b.recovery.access.Unlock()
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil {
		return UDPSocketReclaimResult{}, errBackendClosed
	}
	if cgroupUDPCleanupModeLocked(b.runtime) != cgroupUDPCleanupLRUFallback {
		return UDPSocketReclaimResult{Complete: true, Skipped: UDPSocketReclaimNotRequired}, nil
	}
	redirectMap := b.runtime.maps["cgroup_udp_redirect"]
	tokenMap := b.runtime.maps["cgroup_udp_token"]
	if redirectMap == nil || tokenMap == nil {
		return UDPSocketReclaimResult{}, errBackendClosed
	}
	store := &b.recovery
	store.beginReclaimCandidates()
	capacity := b.mapCapacity.UDPRedirect
	var redirectScan mapScanResult
	if !store.redirectScanDone {
		redirectScan, err = store.redirectScratch.scan(redirectMap, capacity, budget,
			func(key listenerLookupKey, value originalDestinationValue) {
				store.addReclaimCandidate(udpReclaimCandidate{key: key, cookie: value.SocketCookie})
			})
		if err != nil {
			return UDPSocketReclaimResult{}, E.Cause(err, "scan UDP redirect state")
		}
		store.redirectScanDone = redirectScan.Complete
	}
	var tokenScan mapScanResult
	remaining := budget - min(budget, redirectScan.Scanned)
	if remaining > 0 && !store.tokenScanDone {
		tokenScan, err = store.tokenScratch.scan(tokenMap, capacity, remaining,
			func(cookie uint64, key listenerLookupKey) {
				store.addReclaimCandidate(udpReclaimCandidate{key: key, cookie: cookie})
			})
		if err != nil {
			return UDPSocketReclaimResult{}, E.Cause(err, "scan UDP token state")
		}
		store.tokenScanDone = tokenScan.Complete
	}
	if redirectScan.Restarted {
		store.redirectReclaimed = 0
	}
	if tokenScan.Restarted {
		store.tokenReclaimed = 0
	}
	defer func() {
		result.Usage = store.finishReclaimTraversal(redirectScan, tokenScan, capacity)
	}()
	result = UDPSocketReclaimResult{
		Scanned:    redirectScan.Scanned + tokenScan.Scanned,
		Duplicates: store.reclaimDuplicates,
		Complete:   store.redirectScanDone && store.tokenScanDone,
	}
	// Retain completed phases across calls. Restarting the redirect scan on
	// every call could otherwise starve token entries when it fills the budget.
	if result.Complete {
		store.redirectScanDone = false
		store.tokenScanDone = false
	}
	if len(store.reclaimCandidates) == 0 {
		return result, nil
	}
	if store.liveSockets == nil {
		store.liveSockets = make(map[uint64]struct{})
	}
	skipped, err := collect(store.liveSockets)
	if err != nil {
		return result, E.Cause(err, "collect live UDP sockets")
	}
	if skipped != "" {
		result.Skipped = skipped
		result.Complete = true
		return result, nil
	}
	for _, candidate := range store.reclaimCandidates {
		if _, live := store.liveSockets[candidate.cookie]; live {
			continue
		}
		reclaimed, err := b.reclaimReleasedUDPSocketLocked(candidate.key, candidate.cookie)
		if err != nil {
			return result, err
		}
		if reclaimed {
			result.Reclaimed++
		}
	}
	return result, nil
}

func (b *CgroupBackend) reclaimReleasedUDPSocketLocked(key listenerLookupKey, cookie uint64) (bool, error) {
	reclaimed := false
	var token listenerLookupKey
	err := lookupMap(b.runtime.udp_token_map_fd, unsafe.Pointer(&cookie), unsafe.Pointer(&token))
	if err == nil && token == key {
		if err = deleteMap(b.runtime.udp_token_map_fd, unsafe.Pointer(&cookie)); err != nil && !errors.Is(err, unix.ENOENT) {
			return reclaimed, E.Cause(err, "delete released UDP token")
		}
		b.recovery.tokenReclaimed++
		reclaimed = true
	} else if err != nil && !errors.Is(err, unix.ENOENT) {
		return reclaimed, E.Cause(err, "lookup released UDP token")
	}
	var reverse udpTokenReverseValue
	err = lookupMap(b.runtime.udp_token_reverse_map_fd, unsafe.Pointer(&key), unsafe.Pointer(&reverse))
	if err == nil && reverse.SocketCookie == cookie {
		if err = deleteMap(b.runtime.udp_token_reverse_map_fd, unsafe.Pointer(&key)); err != nil && !errors.Is(err, unix.ENOENT) {
			return reclaimed, E.Cause(err, "delete released UDP token owner")
		}
		reclaimed = true
	} else if err != nil && !errors.Is(err, unix.ENOENT) {
		return reclaimed, E.Cause(err, "lookup released UDP token owner")
	}
	var original originalDestinationValue
	err = lookupMap(b.udpRedirectMapFD, unsafe.Pointer(&key), unsafe.Pointer(&original))
	if errors.Is(err, unix.ENOENT) || (err == nil && original.SocketCookie != cookie) {
		return reclaimed, nil
	}
	if err != nil {
		return reclaimed, E.Cause(err, "lookup released UDP redirect")
	}
	recovery := original
	recovery.CreatedAtNS = monotonicNowNS()
	if err = updateMap(b.udpRecoveryMapFD, unsafe.Pointer(&key), unsafe.Pointer(&recovery)); err != nil {
		return reclaimed, E.Cause(err, "retain recoverable UDP original destination")
	}
	if b.udpFlowMapFD >= 0 {
		flowKey := makeUDPFlowKey(original)
		if err = deleteMap(b.udpFlowMapFD, unsafe.Pointer(&flowKey)); err != nil && !errors.Is(err, unix.ENOENT) {
			return reclaimed, E.Cause(err, "delete released UDP flow cache")
		}
	}
	if err = deleteMap(b.udpRedirectMapFD, unsafe.Pointer(&key)); err != nil && !errors.Is(err, unix.ENOENT) {
		return reclaimed, E.Cause(err, "delete released UDP redirect")
	}
	b.recovery.redirectReclaimed++
	return true, nil
}
