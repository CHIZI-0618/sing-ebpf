//go:build with_ebpf && (linux || android)

package core

import (
	"testing"
	"time"
)

func TestSharedNetworkFlowReferences(t *testing.T) {
	backend := &SharedPacketRewriteBackend{flowWake: make(chan struct{}, 1)}
	flow := testSharedFlow(ProtocolTCP, 40000)
	backend.retainFlowLocked(flow)
	backend.retainFlowLocked(flow)
	if backend.releaseFlowReferenceLocked(flow) {
		t.Fatal("first release removed a multiply referenced flow")
	}
	if references := backend.flows[flow].references; references != 1 {
		t.Fatalf("unexpected remaining flow references: %d", references)
	}
	if !backend.releaseFlowReferenceLocked(flow) {
		t.Fatal("last release did not select the flow for cleanup")
	}
	if references := backend.flows[flow].references; references != 0 {
		t.Fatalf("released flow kept %d references", references)
	}
	if backend.releaseFlowReferenceLocked(flow) {
		t.Fatal("duplicate release selected an already released flow for cleanup")
	}
}

// nearDelay allows for the clock reads between scheduling and asking.
func nearDelay(delay, want time.Duration) bool {
	return delay <= want && delay > want-50*time.Millisecond
}

func testSharedFlow(protocol uint8, clientPort uint16) SharedPacketRewriteFlowHandle {
	return SharedPacketRewriteFlowHandle{
		originalKey:  sharedNetworkOriginalKey{InterfaceIndex: 7, Protocol: protocol, ClientPort: clientPort},
		listenerPort: 1234,
		generation:   11,
	}
}

func TestSharedNetworkReleaseGrace(t *testing.T) {
	for _, protocol := range []uint8{ProtocolTCP, ProtocolUDP} {
		backend := &SharedPacketRewriteBackend{flowWake: make(chan struct{}, 1)}
		flow := testSharedFlow(protocol, 40000)
		backend.retainFlowLocked(flow)
		if !backend.releaseFlowReferenceLocked(flow) {
			t.Fatalf("protocol %d: last release did not select the flow for its grace", protocol)
		}
		now := time.Now()
		backend.deferFlowReleaseLocked(flow, now)
		delay, available := backend.NextFlowReleaseDelay(now)
		if !available || !nearDelay(delay, sharedNetworkFlowReleaseGrace) {
			t.Fatalf("protocol %d: unexpected release deadline: available=%v delay=%v", protocol, available, delay)
		}
		if usage := backend.KnownFlowUsage(); usage.Entries != 1 {
			t.Fatalf("protocol %d: a flow in its grace is not counted: %+v", protocol, usage)
		}
		backend.retainFlowLocked(flow)
		// The superseded release no longer holds a deadline.
		if _, available = backend.NextFlowReleaseDelay(now); available {
			t.Fatalf("protocol %d: a retained flow kept its release deadline", protocol)
		}
	}
}

func TestSharedNetworkReleaseQueueSkipsSupersededReleases(t *testing.T) {
	backend := &SharedPacketRewriteBackend{flowWake: make(chan struct{}, 1)}
	first, second := testSharedFlow(ProtocolUDP, 40001), testSharedFlow(ProtocolUDP, 40002)
	now := time.Now()
	for _, flow := range []SharedPacketRewriteFlowHandle{first, second} {
		backend.retainFlowLocked(flow)
		backend.releaseFlowReferenceLocked(flow)
	}
	backend.deferFlowReleaseLocked(first, now)
	backend.deferFlowReleaseLocked(second, now.Add(300*time.Millisecond))
	// first is reused, then released again: its first release is superseded
	// and the next due release is second's.
	backend.retainFlowLocked(first)
	backend.releaseFlowReferenceLocked(first)
	backend.deferFlowReleaseLocked(first, now.Add(600*time.Millisecond))
	delay, available := backend.NextFlowReleaseDelay(now)
	if !available || !nearDelay(delay, sharedNetworkFlowReleaseGrace+300*time.Millisecond) {
		t.Fatalf("unexpected next release: available=%v delay=%v", available, delay)
	}
	if usage := backend.KnownFlowUsage(); usage.Entries != 2 {
		t.Fatalf("unexpected known usage: %+v", usage)
	}
}

func TestSharedNetworkReleaseWakesOnlyAnIdleQueue(t *testing.T) {
	backend := &SharedPacketRewriteBackend{flowWake: make(chan struct{}, 1)}
	backend.mapCapacity.Proxy = 1 << 16
	drain := func() bool {
		select {
		case <-backend.flowWake:
			return true
		default:
			return false
		}
	}
	now := time.Now()
	for port := uint16(1); port <= 100; port++ {
		flow := testSharedFlow(ProtocolTCP, port)
		backend.retainFlowLocked(flow)
		if drain() {
			t.Fatalf("retain %d woke the janitor below the first usage step", port)
		}
		backend.releaseFlowReferenceLocked(flow)
		backend.deferFlowReleaseLocked(flow, now)
		if woke := drain(); woke != (port == 1) {
			t.Fatalf("release %d: woke=%v, want a wake for the first release only", port, woke)
		}
	}
}

func TestSharedNetworkUsageStepWakesJanitor(t *testing.T) {
	backend := &SharedPacketRewriteBackend{flowWake: make(chan struct{}, 1)}
	backend.mapCapacity.Proxy = sharedFlowUsageWakeSteps * 4
	wakes := 0
	for port := uint16(1); port <= 16; port++ {
		backend.retainFlowLocked(testSharedFlow(ProtocolTCP, port))
		select {
		case <-backend.flowWake:
			wakes++
		default:
		}
	}
	if wakes != 4 {
		t.Fatalf("16 retains over 4-flow steps woke the janitor %d times, want 4", wakes)
	}
}

func TestSharedNetworkReleaseBookkeepingShrinks(t *testing.T) {
	backend := &SharedPacketRewriteBackend{flowWake: make(chan struct{}, 1)}
	backend.mapCapacity.Proxy = 1 << 16
	now := time.Now()
	var flows []SharedPacketRewriteFlowHandle
	for port := uint16(1); port <= 3*sharedFlowBookkeepingShrink; port++ {
		flow := testSharedFlow(ProtocolUDP, port)
		flows = append(flows, flow)
		backend.retainFlowLocked(flow)
	}
	for _, flow := range flows {
		backend.releaseFlowReferenceLocked(flow)
		backend.deferFlowReleaseLocked(flow, now)
	}
	// What a flush does once the grace ends, without the kernel maps.
	for backend.nextReleaseLocked() != nil {
		backend.forgetFlowLocked(backend.flowReleaseQueue.pop().flow)
	}
	if backend.flows != nil {
		t.Fatal("an emptied flow map that had grown was kept")
	}
	if queue := backend.flowReleaseQueue; queue.head != nil || queue.tail != nil || queue.spare == nil || queue.spare.next != nil {
		t.Fatal("an emptied release queue kept more than one spare chunk")
	}
}

func TestSharedFlowReleaseQueueOrderAcrossChunks(t *testing.T) {
	var queue sharedFlowReleaseQueue
	next := uint64(1)
	popped := uint64(1)
	for round := 0; round < 4; round++ {
		for range 3*sharedFlowReleaseChunkSize + 7 {
			queue.push(sharedFlowRelease{releasedNS: next})
			next++
		}
		for range 2*sharedFlowReleaseChunkSize + round {
			if release := queue.peek(); release == nil || release.releasedNS != popped {
				t.Fatalf("round %d: peek %v, want release %d", round, release, popped)
			}
			if release := queue.pop(); release.releasedNS != popped {
				t.Fatalf("round %d: popped %d, want %d", round, release.releasedNS, popped)
			}
			popped++
		}
	}
	for !queue.idle() {
		if release := queue.pop(); release.releasedNS != popped {
			t.Fatalf("drain: popped %d, want %d", release.releasedNS, popped)
		}
		popped++
	}
	if popped != next || queue.peek() != nil {
		t.Fatalf("drained %d of %d releases", popped-1, next-1)
	}
}
