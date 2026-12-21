//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"errors"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestTCReturnRouteLifetimeIntegration(t *testing.T) {
	requireEBPFIntegration(t, "verify TC return-route pinning and idle cleanup")
	b := newTestAssignmentBackend(t)
	returnMap, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.Hash, KeySize: 44, ValueSize: uint32(unsafe.Sizeof(tcReturnValue{})), MaxEntries: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer returnMap.Close()
	b.runtime.maps["tc_return"] = returnMap
	b.flowStore.assignment.capacity = 2
	source, destination := netip.MustParseAddrPort("192.0.2.2:41000"), netip.MustParseAddrPort("203.0.113.10:9681")
	key, _ := makeTCAssignKey(ProtocolUDP, destination, source, 0)
	value := tcReturnValue{LastSeenNS: 1, Generation: 42, InterfaceIndex: 7, Flags: 1}
	if err = returnMap.Put(key, value); err != nil {
		t.Fatal(err)
	}
	first, err := b.AcquireReturnRoute(ProtocolUDP, source, destination)
	if err != nil {
		t.Fatal(err)
	}
	second, err := b.AcquireReturnRoute(ProtocolUDP, source, destination)
	if err != nil {
		t.Fatal(err)
	}
	alias, err := b.AcquireReplyRoute(first, netip.MustParseAddrPort("203.0.113.20:8567"))
	if err != nil {
		t.Fatal(err)
	}
	foreign := &TCBackend{}
	foreign.ReleaseReturnRoute(first)
	first.Release()
	if b.flowStore.returns.references[second.reference] != 1 {
		t.Fatal("wrong reference ownership/count")
	}
	// A full map rejects new flows without evicting either retained route.
	thirdKey := key
	thirdKey.SourcePort++
	if err = returnMap.Put(thirdKey, value); err == nil {
		t.Fatal("full HASH admitted an extra route")
	}
	result := TCFlowSweepResult{Complete: true, UsageKnown: true}
	if err = b.sweepReturnRoutesLocked(time.Nanosecond, tcReleasedReturnGrace, 16, &result); err != nil {
		t.Fatal(err)
	}
	if result.ReturnRemoved != 0 || result.ReturnUsage.Entries != 2 || !result.Pressure {
		t.Fatalf("pinned sweep: %+v", result)
	}
	second.Release()
	alias.Release()
	result = TCFlowSweepResult{Complete: true, UsageKnown: true}
	if err = b.sweepReturnRoutesLocked(time.Nanosecond, tcReleasedReturnGrace, 16, &result); err != nil {
		t.Fatal(err)
	}
	if result.ReturnRemoved != 2 {
		t.Fatalf("released sweep: %+v", result)
	}
	if err = returnMap.Lookup(key, &value); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("released route retained: %v", err)
	}
	// Reusing a tuple creates a new generation; releasing a stale handle must
	// not decrement the new consumer's reference.
	value.Generation = 43
	if err = returnMap.Put(key, value); err != nil {
		t.Fatal(err)
	}
	current, err := b.AcquireReturnRoute(ProtocolUDP, source, destination)
	if err != nil {
		t.Fatal(err)
	}
	second.Release()
	if b.flowStore.returns.references[current.reference] != 1 {
		t.Fatal("stale generation released current owner")
	}
	current.Release()
}

func TestTCReleasedReturnRouteReclaimIntegration(t *testing.T) {
	requireEBPFIntegration(t, "verify released TC return routes are reclaimed after the release grace")
	t.Run("atomic", func(t *testing.T) { testTCReleasedReturnRouteReclaim(t, mapLookupAndDeleteUnknown) })
	t.Run("fenced", func(t *testing.T) { testTCReleasedReturnRouteReclaim(t, mapLookupAndDeleteUnsupported) })
}

func testTCReleasedReturnRouteReclaim(t *testing.T, mode int32) {
	b := newTestAssignmentBackend(t)
	b.flowStore.returns.consumeMode.Store(mode)
	returnMap, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.Hash, KeySize: 44, ValueSize: uint32(unsafe.Sizeof(tcReturnValue{})), MaxEntries: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer returnMap.Close()
	b.runtime.maps["tc_return"] = returnMap
	b.flowStore.assignment.capacity = 8
	destination := netip.MustParseAddrPort("203.0.113.10:443")
	// Stamps are CLOCK_MONOTONIC, which in a freshly booted test VM may still
	// be below the grace, so the test never subtracts from the current time:
	// 1 is the oldest stamp that still counts as seen. The release check
	// only applies once the clock has passed the grace, so wait for that.
	for monotonicNowNS() <= 2*uint64(tcReleasedReturnGrace) {
		time.Sleep(100 * time.Millisecond)
	}
	now := monotonicNowNS()
	const quiet = 1
	put := func(port uint16, lastSeen, generation uint64) (netip.AddrPort, tcAssignKey) {
		source := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.2"), port)
		key, _ := makeTCAssignKey(ProtocolTCP, destination, source, 0)
		if err := returnMap.Put(key, tcReturnValue{LastSeenNS: lastSeen, Generation: generation, InterfaceIndex: 7, Flags: 1, NetworkGeneration: b.control.NetworkGeneration}); err != nil {
			t.Fatal(err)
		}
		return source, key
	}
	acquire := func(source netip.AddrPort) TCReturnHandle {
		handle, err := b.AcquireReturnRoute(ProtocolTCP, source, destination)
		if err != nil {
			t.Fatal(err)
		}
		return handle
	}
	closedSource, closedKey := put(41000, quiet, 1)
	activeSource, activeKey := put(41001, now, 2)
	pinnedSource, pinnedKey := put(41002, quiet, 3)
	reusedSource, reusedKey := put(41003, quiet, 4)

	acquire(closedSource).Release()
	acquire(activeSource).Release()
	acquire(pinnedSource).Release()
	pinned := acquire(pinnedSource)
	acquire(reusedSource).Release()
	// The tuple is reused by a new flow before maintenance runs.
	put(41003, quiet, 5)

	sweep := func() TCFlowSweepResult {
		t.Helper()
		result := TCFlowSweepResult{Complete: true, UsageKnown: true}
		if err := b.sweepReturnRoutesLocked(time.Hour, tcReleasedReturnGrace, 16, &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	if result := sweep(); result.ReturnRemoved != 0 {
		t.Fatalf("routes removed before the release grace: %+v", result)
	}
	// Move every release past the grace instead of sleeping.
	b.flowStore.returns.access.Lock()
	for index := b.flowStore.returns.releasedHead; index < len(b.flowStore.returns.released); index++ {
		b.flowStore.returns.released[index].releasedNS = quiet
	}
	b.flowStore.returns.access.Unlock()
	if result := sweep(); result.ReturnRemoved != 1 {
		t.Fatalf("released sweep removed %d routes, want only the quiet released one: %+v", result.ReturnRemoved, result)
	}
	var value tcReturnValue
	if err = returnMap.Lookup(closedKey, &value); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("quiet released route kept: %v", err)
	}
	for name, key := range map[string]tcAssignKey{"active": activeKey, "pinned": pinnedKey, "reused": reusedKey} {
		if err = returnMap.Lookup(key, &value); err != nil {
			t.Fatalf("%s route removed: %v", name, err)
		}
	}
	b.flowStore.returns.access.Lock()
	requeued := len(b.flowStore.returns.released) - b.flowStore.returns.releasedHead
	b.flowStore.returns.access.Unlock()
	if requeued != 1 {
		t.Fatalf("active released route queued %d times, want 1", requeued)
	}
	pinned.Release()
}
