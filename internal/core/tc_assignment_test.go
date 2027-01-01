//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// newTestAssignmentBackend builds a backend whose only runtime is a real
// assignment map, which is what the lookup path reads and writes.
func newTestAssignmentBackend(t testing.TB) *TCBackend {
	t.Helper()
	assignmentMap, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{
		Type:       CiliumEBPF.Hash,
		Flags:      bpfFlagNoPrealloc,
		KeySize:    uint32(unsafe.Sizeof(tcAssignKey{})),
		ValueSize:  uint32(unsafe.Sizeof(TCAssignment{})),
		MaxEntries: 64,
	})
	if err != nil {
		t.Skipf("cannot create an assignment map: %v", err)
	}
	t.Cleanup(func() { _ = assignmentMap.Close() })
	backend := &TCBackend{}
	backend.runtime = &tcRuntime{maps: map[string]*CiliumEBPF.Map{"tc_assignment": assignmentMap}}
	claimMap, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{
		Type: CiliumEBPF.Hash, Flags: bpfFlagNoPrealloc,
		KeySize: uint32(unsafe.Sizeof(tcAssignKey{})), ValueSize: uint32(unsafe.Sizeof(tcAssignmentClaim{})), MaxEntries: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = claimMap.Close() })
	backend.runtime.maps["tc_assignment_claim"] = claimMap
	returnMap, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{
		Type: CiliumEBPF.Hash, KeySize: uint32(unsafe.Sizeof(tcAssignKey{})),
		ValueSize: uint32(unsafe.Sizeof(tcReturnValue{})), MaxEntries: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = returnMap.Close() })
	backend.runtime.maps["tc_return"] = returnMap
	lookupMap, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{
		Type: CiliumEBPF.Hash, Flags: bpfFlagNoPrealloc,
		KeySize: uint32(unsafe.Sizeof(tcAssignKey{})), ValueSize: uint32(unsafe.Sizeof(TCAssignment{})), MaxEntries: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lookupMap.Close() })
	backend.runtime.maps["tc_udp_lookup"] = lookupMap
	backend.flowStore.assignment.mapFD = assignmentMap.FD()
	backend.flowStore.assignment.udpLookupFD = lookupMap.FD()
	return backend
}

func TestLookupAssignmentClassifiesMissingAndStale(t *testing.T) {
	backend := newTestAssignmentBackend(t)
	source := netip.MustParseAddrPort("192.0.2.20:41010")
	destination := netip.MustParseAddrPort("198.51.100.20:443")
	if _, err := backend.LookupAssignment(ProtocolUDP, source, destination, 0, false); !errors.Is(err, ErrTCAssignmentNotFound) || !errors.Is(err, unix.ENOENT) {
		t.Fatalf("missing lookup error = %v, want not-found and ENOENT", err)
	}
	backend.control.NetworkGeneration = 7
	writeTestAssignment(t, backend, ProtocolUDP, source, destination, 0, TCAssignment{NetworkGeneration: 6})
	if _, err := backend.LookupAssignment(ProtocolUDP, source, destination, 0, false); !errors.Is(err, ErrTCAssignmentStale) || !errors.Is(err, unix.ENOENT) {
		t.Fatalf("stale lookup error = %v, want stale and ENOENT", err)
	}
}

// writeTestAssignment writes through the same raw map helper the programs and
// the lookup path use, so the value is laid out the way the map expects rather
// than the way a marshaller would pack it.
func writeTestAssignment(
	t *testing.T,
	backend *TCBackend,
	protocol uint8,
	source, destination netip.AddrPort,
	interfaceIndex uint32,
	value TCAssignment,
) {
	t.Helper()
	key, err := makeTCAssignKey(protocol, source, destination, interfaceIndex)
	if err != nil {
		t.Fatalf("build the assignment key: %v", err)
	}
	if err = updateMap(backend.flowStore.assignment.mapFD, unsafe.Pointer(&key), unsafe.Pointer(&value)); err != nil {
		t.Fatalf("write the assignment: %v", err)
	}
}

// TestLookupAssignmentKeyIncludesInterfaceIndex covers what the interface index
// does in the lookup key: an entry is found under the index it was written for,
// and not under a different one.
//
// It says nothing about how long an entry lives or about what happens to entries
// when an interface goes away.
func TestLookupAssignmentKeyIncludesInterfaceIndex(t *testing.T) {
	backend := newTestAssignmentBackend(t)
	source := netip.MustParseAddrPort("10.0.0.2:41000")
	destination := netip.MustParseAddrPort("10.0.0.1:53")
	const reusedIndex = 5

	// An entry written for one interface index.
	writeTestAssignment(t, backend, ProtocolUDP, source, destination, reusedIndex, TCAssignment{
		SocketCookie:   0x1111,
		InterfaceIndex: reusedIndex,
		SourceMAC:      MACAddress{0xaa, 0, 0, 0, 0, 1},
		Path:           TCPathShared,
		SourceMACValid: 1,
	})

	// The same flow and the same index read the same key.
	assignment, err := backend.LookupAssignment(ProtocolUDP, source, destination, reusedIndex, false)
	if err != nil {
		t.Fatalf("lookup the assignment: %v", err)
	}
	if assignment.SocketCookie != 0x1111 {
		t.Fatalf("assignment = %+v, want the entry that was written", assignment)
	}

	// A different index is a different key.
	if _, err = backend.LookupAssignment(ProtocolUDP, source, destination, reusedIndex+1, false); err == nil {
		t.Fatal("an assignment was found under an index it was not written for")
	}
}

// TestLookupAssignmentRemovesEntryOnRequest covers the removing form of the
// lookup, which is the one the TCP path uses: atomic consumption removes the
// entry, while the unsupported-command fallback leaves it for maintenance.
//
// It covers that one call. It does not say what else may write the same key
// before or after.
func TestLookupAssignmentRemovesEntryOnRequest(t *testing.T) {
	backend := newTestAssignmentBackend(t)
	source := netip.MustParseAddrPort("10.0.0.2:41001")
	destination := netip.MustParseAddrPort("10.0.0.1:443")

	writeTestAssignment(t, backend, ProtocolTCP, source, destination, 0, TCAssignment{
		SocketCookie: 0x2222,
		Path:         TCPathDelivery,
	})

	assignment, err := backend.LookupAssignment(ProtocolTCP, source, destination, 0, true)
	if err != nil {
		t.Fatalf("lookup the assignment: %v", err)
	}
	if assignment.SocketCookie != 0x2222 {
		t.Fatalf("assignment = %+v, want the entry that was written", assignment)
	}
	if backend.flowStore.assignment.consumeMode.Load() == mapLookupAndDeleteUnsupported {
		if _, err = backend.LookupAssignment(ProtocolTCP, source, destination, 0, false); err != nil {
			t.Fatalf("lookup-only fallback lost the assignment: %v", err)
		}
		return
	}
	if _, err = backend.LookupAssignment(ProtocolTCP, source, destination, 0, false); err == nil {
		t.Fatal("the entry survived a lookup that was asked to remove it")
	}
}

func TestTCPAssignmentConsumeFallbackAndGeneration(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		t.Run(fmt.Sprintf("lookup_only=%v", fallback), func(t *testing.T) {
			backend := newTestAssignmentBackend(t)
			backend.control.Flags = tcFlagTCP
			backend.control.NetworkGeneration = 7
			if fallback {
				backend.flowStore.assignment.consumeMode.Store(mapLookupAndDeleteUnsupported)
			}
			source := netip.MustParseAddrPort("192.0.2.20:41011")
			destination := netip.MustParseAddrPort("198.51.100.20:443")
			key, err := makeTCAssignKey(ProtocolTCP, source, destination, 0)
			if err != nil {
				t.Fatal(err)
			}
			// TCP never owns a UDP listener mirror. A sentinel at the same
			// key catches accidental mirror deletion even when errors are ignored.
			sentinel := TCAssignment{Generation: 99}
			if err = backend.runtime.maps["tc_udp_lookup"].Put(key, sentinel); err != nil {
				t.Fatal(err)
			}
			for _, generation := range []uint32{6, 7, 8} {
				expected := TCAssignment{Generation: uint64(generation), NetworkGeneration: generation}
				writeTestAssignment(t, backend, ProtocolTCP, source, destination, 0, expected)
				value, err := backend.LookupAssignment(ProtocolTCP, source, destination, 0, true)
				if generation == 7 {
					if err != nil || value != expected {
						t.Fatalf("current generation: value=%+v err=%v", value, err)
					}
				} else if !errors.Is(err, ErrTCAssignmentStale) || !errors.Is(err, unix.ENOENT) || value != (TCAssignment{}) {
					t.Fatalf("stale generation %d accepted: value=%+v err=%v", generation, value, err)
				}
				var retained TCAssignment
				lookupErr := backend.runtime.maps["tc_assignment"].Lookup(key, &retained)
				if backend.flowStore.assignment.consumeMode.Load() == mapLookupAndDeleteUnsupported {
					if lookupErr != nil || retained != expected {
						t.Fatalf("fallback must retain for maintenance: value=%+v err=%v", retained, lookupErr)
					}
				} else if !errors.Is(lookupErr, CiliumEBPF.ErrKeyNotExist) {
					t.Fatalf("atomic consume retained a record: %v", lookupErr)
				}
			}
			var mirror TCAssignment
			if err = backend.runtime.maps["tc_udp_lookup"].Lookup(key, &mirror); err != nil || mirror != sentinel {
				t.Fatalf("TCP touched UDP mirror: value=%+v err=%v", mirror, err)
			}
			selection := backend.SelectionSnapshot().Selections["tcp_assignment_consume"]
			if !selection.Verified || (selection.Selected == "lookup_only") !=
				(backend.flowStore.assignment.consumeMode.Load() == mapLookupAndDeleteUnsupported) {
				t.Fatalf("wrong actual consume selection: %+v", selection)
			}
			// A network transition under the backend lock accepts only its
			// new incarnation, including on the lookup-only fallback.
			backend.control.NetworkGeneration = 8
			expected := TCAssignment{Generation: 10, NetworkGeneration: 8}
			writeTestAssignment(t, backend, ProtocolTCP, source, destination, 0, expected)
			if value, err := backend.LookupAssignment(ProtocolTCP, source, destination, 0, true); err != nil || value != expected {
				t.Fatalf("new network generation: value=%+v err=%v", value, err)
			}
		})
	}
}

func TestTCPAssignmentConcurrentPublicationAndConsumption(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		t.Run(fmt.Sprintf("force_lookup_only=%v", fallback), func(t *testing.T) {
			testTCPAssignmentConcurrentPublicationAndConsumption(t, fallback)
		})
	}
}

func testTCPAssignmentConcurrentPublicationAndConsumption(t *testing.T, fallback bool) {
	t.Helper()
	backend := newTestAssignmentBackend(t)
	if fallback {
		backend.flowStore.assignment.consumeMode.Store(mapLookupAndDeleteUnsupported)
	}
	source := netip.MustParseAddrPort("192.0.2.20:41012")
	destination := netip.MustParseAddrPort("198.51.100.20:443")
	_, _ = backend.LookupAssignment(ProtocolTCP, source, destination, 0, true)
	atomicConsume := backend.flowStore.assignment.consumeMode.Load() == mapLookupAndDeleteSupported
	key, err := makeTCAssignKey(ProtocolTCP, source, destination, 0)
	if err != nil {
		t.Fatal(err)
	}
	const count = 256
	// Every published value has a unique identity. Concurrent consumers may
	// miss replaced entries, but must never read a value pieced together from
	// different updates. Atomic consumers must not take a publication twice;
	// the lookup-only fallback deliberately allows repeated observations.
	start := make(chan struct{})
	errorsFound := make(chan error, 4)
	consumed := make(chan uint64, 4*count)
	var workers sync.WaitGroup
	for publisher := range 2 {
		workers.Go(func() {
			<-start
			for index := range count {
				generation := uint64(1 + publisher*count + index)
				value := TCAssignment{Generation: generation, SocketCookie: generation, InterfaceIndex: uint32(generation)}
				if err := updateMap(backend.flowStore.assignment.mapFD, unsafe.Pointer(&key), unsafe.Pointer(&value)); err != nil {
					errorsFound <- err
					return
				}
			}
		})
	}
	for range 2 {
		workers.Go(func() {
			<-start
			for range 2 * count {
				value, err := backend.LookupAssignment(ProtocolTCP, source, destination, 0, true)
				if errors.Is(err, ErrTCAssignmentNotFound) {
					continue
				}
				if err != nil || value.Generation == 0 || value.Generation != value.SocketCookie || uint64(value.InterfaceIndex) != value.Generation {
					errorsFound <- fmt.Errorf("torn consumption: %+v err=%v", value, err)
					return
				}
				consumed <- value.Generation
			}
		})
	}
	close(start)
	workers.Wait()
	close(errorsFound)
	for err := range errorsFound {
		t.Error(err)
	}
	close(consumed)
	seen := make(map[uint64]bool)
	for generation := range consumed {
		if atomicConsume && seen[generation] {
			t.Fatalf("publication %d consumed twice", generation)
		}
		seen[generation] = true
	}
	// At least the final publication can be consumed even if the scheduler
	// ran both readers before either writer.
	if value, err := backend.LookupAssignment(ProtocolTCP, source, destination, 0, true); err == nil {
		if atomicConsume && seen[value.Generation] {
			t.Fatalf("final publication %d consumed twice", value.Generation)
		}
		seen[value.Generation] = true
	} else if !errors.Is(err, ErrTCAssignmentNotFound) {
		t.Fatal(err)
	}
	if len(seen) == 0 {
		t.Fatal("no publication was consumed")
	}
	if !atomicConsume {
		value, err := backend.LookupAssignment(ProtocolTCP, source, destination, 0, false)
		if err != nil || (value.Generation != count && value.Generation != 2*count) {
			t.Fatalf("lookup-only consumer deleted the final publication: value=%+v err=%v", value, err)
		}
	}
}

func TestTCPAssignmentLookupOnlyFallbackIsReclaimed(t *testing.T) {
	backend := newTestAssignmentBackend(t)
	backend.flowStore.assignment.consumeMode.Store(mapLookupAndDeleteUnsupported)
	backend.flowStore.assignment.capacity = 64
	source := netip.MustParseAddrPort("192.0.2.20:41013")
	destination := netip.MustParseAddrPort("198.51.100.20:443")
	// Use an old nonzero timestamp without unsigned uptime subtraction.
	if now := monotonicNowNS(); now <= uint64(2*time.Second) {
		time.Sleep(2*time.Second - time.Duration(now) + time.Millisecond)
	}
	writeTestAssignment(t, backend, ProtocolTCP, source, destination, 0, TCAssignment{Generation: 1, LastSeenNS: 1})
	if _, err := backend.LookupAssignment(ProtocolTCP, source, destination, 0, true); err != nil {
		t.Fatal(err)
	}
	result, err := backend.SweepFlows(time.Second, 64)
	if err != nil || result.Removed != 1 {
		t.Fatalf("fallback cleanup: result=%+v err=%v", result, err)
	}
	if _, err := backend.LookupAssignment(ProtocolTCP, source, destination, 0, false); !errors.Is(err, ErrTCAssignmentNotFound) {
		t.Fatalf("fallback record was not reclaimed: %v", err)
	}
}

// TestLookupAssignmentKeepsEntryWhenNotAsked covers the other form, which is the
// one the UDP path uses: reading without remove leaves the entry in place, so
// the same key can be read again.
//
// It covers the lookup only. Nothing here is a statement about when entries are
// otherwise removed.
func TestLookupAssignmentKeepsEntryWhenNotAsked(t *testing.T) {
	backend := newTestAssignmentBackend(t)
	source := netip.MustParseAddrPort("10.0.0.2:41002")
	destination := netip.MustParseAddrPort("10.0.0.1:53")

	writeTestAssignment(t, backend, ProtocolUDP, source, destination, 7, TCAssignment{
		SocketCookie: 0x3333,
		Path:         TCPathShared,
	})

	for range 3 {
		assignment, err := backend.LookupAssignment(ProtocolUDP, source, destination, 7, false)
		if err != nil {
			t.Fatalf("lookup the assignment: %v", err)
		}
		if assignment.SocketCookie != 0x3333 {
			t.Fatalf("assignment = %+v, want the entry that was written", assignment)
		}
	}
	if backend.flowStore.assignment.consumeMode.Load() != mapLookupAndDeleteUnknown {
		t.Fatal("read-only UDP lookup verified an unattempted consume command")
	}
}

func TestRemoveAssignmentIfMatch(t *testing.T) {
	backend := newTestAssignmentBackend(t)
	source := netip.MustParseAddrPort("192.0.2.10:53000")
	destination := netip.MustParseAddrPort("1.1.1.1:443")
	expected := TCAssignment{SocketCookie: 0x4444, InterfaceIndex: 17, Path: TCPathShared}
	writeTestAssignment(t, backend, ProtocolUDP, source, destination, 17, expected)

	if removed, err := backend.RemoveAssignmentIfMatch(ProtocolUDP, source, destination, 17, TCAssignment{SocketCookie: 0x9999}); err != nil {
		t.Fatalf("mismatched removal: %v", err)
	} else if removed {
		t.Fatal("mismatched assignment was removed")
	}
	if _, err := backend.LookupAssignment(ProtocolUDP, source, destination, 17, false); err != nil {
		t.Fatalf("mismatched removal deleted assignment: %v", err)
	}

	if removed, err := backend.RemoveAssignmentIfMatch(ProtocolUDP, source, destination, 17, expected); err != nil {
		t.Fatalf("matching removal: %v", err)
	} else if !removed {
		t.Fatal("matching assignment was not removed")
	}
	// A datagram delivered before the close still finds its metadata.
	if value, err := backend.LookupAssignment(ProtocolUDP, source, destination, 17, false); err != nil || !sameTCAssignment(value, expected) ||
		value.NetworkGeneration&tcAssignmentReleased != 0 {
		t.Fatalf("released assignment lookup: value=%+v err=%v", value, err)
	}
	key, err := makeTCAssignKey(ProtocolUDP, source, destination, 17)
	if err != nil {
		t.Fatal(err)
	}
	var released TCAssignment
	if err = lookupMap(backend.flowStore.assignment.mapFD, unsafe.Pointer(&key), unsafe.Pointer(&released)); err != nil ||
		released.NetworkGeneration&tcAssignmentReleased == 0 {
		t.Fatalf("assignment was not marked released: %+v err=%v", released, err)
	}
	// Maintenance keeps a released record through the grace, then reclaims it.
	backend.flowStore.assignment.capacity = 64
	if result, err := backend.SweepFlows(time.Hour, 64); err != nil || result.Removed != 0 {
		t.Fatalf("released assignment reclaimed within its grace: %+v err=%v", result, err)
	}
	if now := monotonicNowNS(); now <= uint64(tcReleasedAssignmentGrace) {
		time.Sleep(tcReleasedAssignmentGrace - time.Duration(now) + time.Millisecond)
	}
	released.LastSeenNS = 1
	if err = updateMap(backend.flowStore.assignment.mapFD, unsafe.Pointer(&key), unsafe.Pointer(&released)); err != nil {
		t.Fatal(err)
	}
	if result, err := backend.SweepFlows(time.Hour, 64); err != nil || result.Removed != 1 {
		t.Fatalf("released assignment was not reclaimed after its grace: %+v err=%v", result, err)
	}
	if _, err = backend.LookupAssignment(ProtocolUDP, source, destination, 17, false); err == nil {
		t.Fatal("reclaimed assignment remains in map")
	}
}

// TestSweepFlowsKeepsRepublishedAssignment covers a released record that the
// next packet of its tuple republished: a new generation without the release
// mark is a live incarnation, never a reclaim candidate within maxIdle.
func TestSweepFlowsKeepsRepublishedAssignment(t *testing.T) {
	backend := newTestAssignmentBackend(t)
	backend.flowStore.assignment.capacity = 64
	source := netip.MustParseAddrPort("192.0.2.10:53000")
	destination := netip.MustParseAddrPort("1.1.1.1:443")
	expected := TCAssignment{SocketCookie: 0x4444, InterfaceIndex: 17, Path: TCPathShared, Generation: 1, LastSeenNS: monotonicNowNS()}
	writeTestAssignment(t, backend, ProtocolUDP, source, destination, 17, expected)
	if removed, err := backend.RemoveAssignmentIfMatch(ProtocolUDP, source, destination, 17, expected); err != nil || !removed {
		t.Fatalf("release: removed=%v err=%v", removed, err)
	}
	republished := expected
	republished.Generation = 2
	republished.LastSeenNS = 1
	writeTestAssignment(t, backend, ProtocolUDP, source, destination, 17, republished)
	// Longer than any uptime, or the stamp above would be old enough.
	if result, err := backend.SweepFlows(1<<62, 64); err != nil || result.Removed != 0 {
		t.Fatalf("republished assignment reclaimed: %+v err=%v", result, err)
	}
	if value, err := backend.LookupAssignment(ProtocolUDP, source, destination, 17, false); err != nil || value.Generation != 2 {
		t.Fatalf("republished assignment: value=%+v err=%v", value, err)
	}
}

// TestRemoveAssignmentIfMatchFollowsActivityRefresh covers a session that read
// its assignment and closes after more packets: the programs only refreshed
// LastSeenNS, so the entry is still the session's. Once another session
// rewrote it under a new Generation, it is left alone.
func TestRemoveAssignmentIfMatchFollowsActivityRefresh(t *testing.T) {
	backend := newTestAssignmentBackend(t)
	source := netip.MustParseAddrPort("192.0.2.10:53000")
	destination := netip.MustParseAddrPort("1.1.1.1:443")
	written := TCAssignment{SocketCookie: 0x4444, LastSeenNS: 100, InterfaceIndex: 17, Path: TCPathShared, Generation: 1}
	writeTestAssignment(t, backend, ProtocolUDP, source, destination, 17, written)
	expected, err := backend.LookupAssignment(ProtocolUDP, source, destination, 17, false)
	if err != nil {
		t.Fatal(err)
	}

	replaced := written
	replaced.LastSeenNS = 300
	replaced.Generation = 2
	writeTestAssignment(t, backend, ProtocolUDP, source, destination, 17, replaced)
	if removed, err := backend.RemoveAssignmentIfMatch(ProtocolUDP, source, destination, 17, expected); err != nil {
		t.Fatalf("removal after replacement: %v", err)
	} else if removed {
		t.Fatal("a newer generation of the assignment was removed")
	}

	refreshed := written
	refreshed.LastSeenNS = 200
	writeTestAssignment(t, backend, ProtocolUDP, source, destination, 17, refreshed)
	if removed, err := backend.RemoveAssignmentIfMatch(ProtocolUDP, source, destination, 17, expected); err != nil {
		t.Fatalf("removal after refresh: %v", err)
	} else if !removed {
		t.Fatal("an assignment whose activity was refreshed was not removed")
	}
	key, err := makeTCAssignKey(ProtocolUDP, source, destination, 17)
	if err != nil {
		t.Fatal(err)
	}
	var released TCAssignment
	if err = lookupMap(backend.flowStore.assignment.mapFD, unsafe.Pointer(&key), unsafe.Pointer(&released)); err != nil ||
		released.NetworkGeneration&tcAssignmentReleased == 0 || released.Generation != written.Generation {
		t.Fatalf("refreshed assignment was not released: %+v err=%v", released, err)
	}
}

func TestSweepFlowsRemovesOnlyUnchangedStaleEntries(t *testing.T) {
	backend := newTestAssignmentBackend(t)
	backend.flowStore.assignment.capacity = 64
	source := netip.MustParseAddrPort("192.0.2.10:53000")
	destination := netip.MustParseAddrPort("1.1.1.1:53")
	key, err := makeTCAssignKey(ProtocolUDP, source, destination, 17)
	if err != nil {
		t.Fatal(err)
	}
	expected := TCAssignment{SocketCookie: 0x4444, InterfaceIndex: 17, Path: TCPathShared}
	writeTestAssignment(t, backend, ProtocolUDP, source, destination, 17, expected)
	if _, err = backend.LookupAssignment(ProtocolUDP, source, destination, 17, false); err != nil {
		t.Fatal(err)
	}
	value := expected
	// A freshly booted test VM may not have one minute of uptime. Use a
	// nonzero boot-time timestamp after the minimum cleanup grace instead
	// of subtracting into an unsigned timestamp in the future.
	if now := monotonicNowNS(); now <= uint64(2*time.Second) {
		time.Sleep(2*time.Second - time.Duration(now) + time.Millisecond)
	}
	value.LastSeenNS = 1
	if err = updateMap(backend.flowStore.assignment.mapFD, unsafe.Pointer(&key), unsafe.Pointer(&value)); err != nil {
		t.Fatal(err)
	}

	result, err := backend.SweepFlows(time.Second, 64)
	if err != nil {
		t.Fatal(err)
	}
	if result.Removed != 1 || !result.Complete || !result.UsageKnown || result.Failure != "" {
		t.Fatalf("unexpected sweep result: %+v", result)
	}
	if _, err = backend.LookupAssignment(ProtocolUDP, source, destination, 17, false); err == nil {
		t.Fatal("stale assignment remains in map")
	}
}

func TestSweepFlowsPreservesCoalescedActivity(t *testing.T) {
	backend := newTestAssignmentBackend(t)
	backend.flowStore.assignment.capacity = 64
	source := netip.MustParseAddrPort("192.0.2.10:53000")
	destination := netip.MustParseAddrPort("1.1.1.1:53")
	now := monotonicNowNS()
	value := TCAssignment{LastSeenNS: max(1, now-min(now, uint64(time.Second))), Generation: 42, InterfaceIndex: 17, Path: TCPathShared}
	writeTestAssignment(t, backend, ProtocolUDP, source, destination, 17, value)
	key, err := makeTCAssignKey(ProtocolUDP, destination, source, 0)
	if err != nil {
		t.Fatal(err)
	}
	returnValue := tcReturnValue{LastSeenNS: value.LastSeenNS, Generation: 42, InterfaceIndex: 17}
	if err = backend.runtime.maps["tc_return"].Put(key, returnValue); err != nil {
		t.Fatal(err)
	}

	// A caller's subsecond timeout must not mistake the native one-second
	// write coalescing window for inactivity, for either map.
	result, err := backend.SweepFlows(time.Nanosecond, 64)
	if err != nil {
		t.Fatal(err)
	}
	if result.Removed != 0 || result.ReturnRemoved != 0 || !result.UsageKnown || !result.ReturnUsageKnown {
		t.Fatalf("coalesced activity was reclaimed: %+v", result)
	}
	if _, err = backend.LookupAssignment(ProtocolUDP, source, destination, 17, false); err != nil {
		t.Fatal(err)
	}
	if err = backend.runtime.maps["tc_return"].Lookup(key, &returnValue); err != nil {
		t.Fatal(err)
	}
}

func TestSweepFlowsPreservesPublishingClaim(t *testing.T) {
	backend := newTestAssignmentBackend(t)
	backend.flowStore.assignment.capacity = 64
	source := netip.MustParseAddrPort("192.0.2.10:53000")
	destination := netip.MustParseAddrPort("1.1.1.1:53")
	key, err := makeTCAssignKey(ProtocolUDP, source, destination, 17)
	if err != nil {
		t.Fatal(err)
	}
	value := TCAssignment{SocketCookie: 0x5555, InterfaceIndex: 17, Path: TCPathShared, Generation: 9, LastSeenNS: 1}
	if err = updateMap(backend.flowStore.assignment.mapFD, unsafe.Pointer(&key), unsafe.Pointer(&value)); err != nil {
		t.Fatal(err)
	}
	claim := tcAssignmentClaim{SocketCookie: value.SocketCookie, Generation: value.Generation, State: tcAssignmentClaimPublish}
	if err = backend.runtime.maps["tc_assignment_claim"].Put(key, claim); err != nil {
		t.Fatal(err)
	}

	result, err := backend.SweepFlows(time.Second, 64)
	if err != nil {
		t.Fatal(err)
	}
	if result.Removed != 0 || result.InFlight != 1 {
		t.Fatalf("publishing claim was reclaimed: %+v", result)
	}
}

func TestSweepFlowsPreservesReturnFailureMap(t *testing.T) {
	backend := newTestAssignmentBackend(t)
	backend.flowStore.assignment.capacity = 64
	delete(backend.runtime.maps, "tc_return")

	result, err := backend.SweepFlows(time.Second, 64)
	if err == nil {
		t.Fatal("sweep without the return map succeeded")
	}
	if result.Failure != TCFlowSweepFailureClosed || result.FailureMap != "sb_tc_return" {
		t.Fatalf("sweep failure = %+v, want closed sb_tc_return", result)
	}
}

// TestSweepFlowsReclaimsReleasedAssignmentsInOnePass covers short UDP flows
// that end faster than the bounded map scan gets around to them: their records
// piled up until the map was full and every new flow was refused.
func TestSweepFlowsReclaimsReleasedAssignmentsInOnePass(t *testing.T) {
	const flows, budget = 24, 4
	backend := newTestAssignmentBackend(t)
	backend.flowStore.assignment.capacity = 64
	destination := netip.MustParseAddrPort("1.1.1.1:443")
	for index := range uint16(flows) {
		source := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), 53000+index)
		expected := TCAssignment{SocketCookie: 0x5000 + uint64(index), InterfaceIndex: 17, Path: TCPathShared, Generation: 1, LastSeenNS: monotonicNowNS()}
		writeTestAssignment(t, backend, ProtocolUDP, source, destination, 17, expected)
		if removed, err := backend.RemoveAssignmentIfMatch(ProtocolUDP, source, destination, 17, expected); err != nil || !removed {
			t.Fatalf("release %d: removed=%v err=%v", index, removed, err)
		}
	}
	result, err := backend.SweepFlows(time.Hour, budget)
	if err != nil || result.Removed != 0 {
		t.Fatalf("released assignments reclaimed within their grace: %+v err=%v", result, err)
	}
	if result.ReleasedPending != flows || result.ReleasedDue <= 0 || result.ReleasedDue > tcReleasedBusyGrace {
		t.Fatalf("pending %d due %s, want %d within the busy grace", result.ReleasedPending, result.ReleasedDue, flows)
	}
	time.Sleep(tcReleasedBusyGrace + 10*time.Millisecond)
	if result, err = backend.SweepFlows(time.Hour, budget); err != nil || result.Removed != flows {
		t.Fatalf("one pass removed %d of %d released assignments: %+v err=%v", result.Removed, flows, result, err)
	}
	if result.ReleasedPending != 0 {
		t.Fatalf("%d releases still pending", result.ReleasedPending)
	}
}

func TestTCReleaseGraceShortensUnderLoad(t *testing.T) {
	for _, test := range []struct {
		pending  int
		capacity uint32
		want     time.Duration
	}{
		{0, 32768, tcReleasedReturnGrace},
		{8191, 32768, tcReleasedReturnGrace},
		{8192, 32768, tcReleasedBusyGrace},
		{1 << 20, 0, tcReleasedReturnGrace},
	} {
		if grace := tcReleaseGrace(tcReleasedReturnGrace, test.pending, test.capacity); grace != test.want {
			t.Fatalf("%d of %d pending: grace %s, want %s", test.pending, test.capacity, grace, test.want)
		}
	}
	if tcReleasedBusyGrace <= time.Second {
		t.Fatal("records in use are refreshed once a second and would look quiet")
	}
}

// TestTakeAssignmentPutsBackANewIncarnation covers a packet that republished
// the record between maintenance reading and removing it.
func TestTakeAssignmentPutsBackANewIncarnation(t *testing.T) {
	backend := newTestAssignmentBackend(t)
	source := netip.MustParseAddrPort("192.0.2.10:53000")
	destination := netip.MustParseAddrPort("1.1.1.1:443")
	key, err := makeTCAssignKey(ProtocolUDP, source, destination, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := &backend.flowStore.assignment
	released := TCAssignment{SocketCookie: 1, Path: TCPathDelivery, Generation: 1, LastSeenNS: 1, NetworkGeneration: tcAssignmentReleased}
	current := TCAssignment{SocketCookie: 2, Path: TCPathDelivery, Generation: 2, LastSeenNS: monotonicNowNS()}
	put := func(mapFD int, value TCAssignment) {
		t.Helper()
		if err := updateMap(mapFD, unsafe.Pointer(&key), unsafe.Pointer(&value)); err != nil {
			t.Fatal(err)
		}
	}
	get := func(mapFD int) (value TCAssignment, err error) {
		err = lookupMap(mapFD, unsafe.Pointer(&key), unsafe.Pointer(&value))
		return
	}
	take := func() (bool, TCFlowSweepResult) {
		t.Helper()
		var result TCFlowSweepResult
		removed, handled, err := backend.takeAssignment(key, released, 0, 2, &result)
		if !handled {
			t.Skip("the kernel has no atomic lookup and delete for hash maps")
		}
		if err != nil {
			t.Fatal(err)
		}
		return removed, result
	}
	// Both republished: both stay.
	put(store.mapFD, current)
	put(store.udpLookupFD, current)
	if removed, result := take(); removed || result.InFlight != 1 {
		t.Fatalf("a republished record was removed: %+v", result)
	}
	for name, mapFD := range map[string]int{"record": store.mapFD, "mirror": store.udpLookupFD} {
		if value, err := get(mapFD); err != nil || value != current {
			t.Fatalf("%s after the check: %+v err=%v", name, value, err)
		}
	}
	// Only the mirror republished so far: the old record goes, the mirror stays.
	put(store.mapFD, released)
	if removed, result := take(); !removed || result.Removed != 1 {
		t.Fatalf("the released record was kept: %+v", result)
	}
	if _, err := get(store.mapFD); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("released record: %v", err)
	}
	if value, err := get(store.udpLookupFD); err != nil || value != current {
		t.Fatalf("new mirror: %+v err=%v", value, err)
	}
	// Neither republished: both go.
	put(store.mapFD, released)
	put(store.udpLookupFD, released)
	if removed, _ := take(); !removed {
		t.Fatal("the released record was kept")
	}
	if _, err := get(store.udpLookupFD); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("released mirror: %v", err)
	}
}

// TestSweepFlowsWithoutAtomicRemoval keeps the path of kernels before 5.14.
func TestSweepFlowsWithoutAtomicRemoval(t *testing.T) {
	backend := newTestAssignmentBackend(t)
	backend.flowStore.assignment.capacity = 64
	backend.flowStore.assignment.consumeMode.Store(mapLookupAndDeleteUnsupported)
	source := netip.MustParseAddrPort("192.0.2.10:53000")
	destination := netip.MustParseAddrPort("1.1.1.1:443")
	writeTestAssignment(t, backend, ProtocolUDP, source, destination, 0, TCAssignment{SocketCookie: 1, Generation: 1, LastSeenNS: 1})
	result, err := backend.SweepFlows(2*time.Second, 64)
	if err != nil || result.Removed != 1 {
		t.Fatalf("stale assignment: %+v err=%v", result, err)
	}
	var claims int
	var key tcAssignKey
	var claim tcAssignmentClaim
	for iterator := backend.runtime.maps["tc_assignment_claim"].Iterate(); iterator.Next(&key, &claim); {
		claims++
	}
	if claims != 0 {
		t.Fatalf("%d claims left behind", claims)
	}
}

// TestLookupAssignmentWaitsForItsPublisher covers two datagrams opening a flow
// at the same time: the second is read while the first is still publishing.
func TestLookupAssignmentWaitsForItsPublisher(t *testing.T) {
	backend := newTestAssignmentBackend(t)
	source := netip.MustParseAddrPort("192.0.2.10:53000")
	destination := netip.MustParseAddrPort("1.1.1.1:53")
	key, err := makeTCAssignKey(ProtocolUDP, source, destination, 0)
	if err != nil {
		t.Fatal(err)
	}
	claims := backend.runtime.maps["tc_assignment_claim"]
	if err = claims.Put(key, tcAssignmentClaim{SocketCookie: 1, Generation: 1, State: tcAssignmentClaimPublish}); err != nil {
		t.Fatal(err)
	}
	if _, err = backend.LookupAssignment(ProtocolUDP, source, destination, 0, false); !errors.Is(err, ErrTCAssignmentNotFound) {
		t.Fatalf("a publisher that never finishes: %v", err)
	}
	var found, started atomic.Bool
	var group sync.WaitGroup
	group.Add(1)
	go func() {
		defer group.Done()
		started.Store(true)
		// Several lookups, so that one is certain to meet the claim.
		for range 1000 {
			if _, err := backend.LookupAssignment(ProtocolUDP, source, destination, 0, false); err == nil {
				found.Store(true)
				return
			}
		}
	}()
	for !started.Load() {
		runtime.Gosched()
	}
	writeTestAssignment(t, backend, ProtocolUDP, source, destination, 0, TCAssignment{SocketCookie: 1, Generation: 1, LastSeenNS: monotonicNowNS()})
	if err = claims.Delete(key); err != nil {
		t.Fatal(err)
	}
	group.Wait()
	if !found.Load() {
		t.Fatal("the published record was not found")
	}
}

func TestTCPrivateAssignmentCleanup(t *testing.T) {
	for _, mode := range []string{"consume", "sweep", "claim"} {
		t.Run(mode, func(t *testing.T) {
			b := newTestAssignmentBackend(t)
			b.flowStore.assignment.capacity = 64
			if mode == "claim" {
				b.flowStore.assignment.consumeMode.Store(mapLookupAndDeleteUnsupported)
			}
			source := netip.MustParseAddrPort("192.0.2.10:53001")
			destination := netip.MustParseAddrPort("203.0.113.20:53")
			key, err := makeTCAssignKey(ProtocolUDP, source, destination, 0)
			if err != nil {
				t.Fatal(err)
			}
			assignment := TCAssignment{LastSeenNS: 1, Generation: 1, Path: TCPathShared | tcPathNoMirror}
			writeTestAssignment(t, b, ProtocolUDP, source, destination, 0, assignment)
			// A private record never owns this slot, even after switching
			// back to tuple lookup. Equal generations catch an accidental
			// lookup-and-delete followed by conditional restoration.
			sentinel := TCAssignment{Generation: 1, InterfaceIndex: 17}
			mirror := b.runtime.maps["tc_udp_lookup"]
			if err = mirror.Put(key, sentinel); err != nil {
				t.Fatal(err)
			}
			if mode == "consume" {
				got, err := b.LookupAssignment(ProtocolUDP, source, destination, 0, true)
				if err != nil || got.Path != TCPathShared {
					t.Fatalf("consume %+v: %v", got, err)
				}
			} else if result, err := b.SweepFlows(time.Nanosecond, 64); err != nil || result.Removed != 1 {
				t.Fatalf("sweep %+v: %v", result, err)
			}
			var got TCAssignment
			if err = mirror.Lookup(key, &got); err != nil || got != sentinel {
				t.Fatalf("foreign mirror changed: %+v err=%v", got, err)
			}
		})
	}
}
