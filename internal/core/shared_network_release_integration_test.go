//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"errors"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TestSharedNetworkTCPReleaseKeepsFlowReusedBySYN covers a client reopening a
// connection from the tuple of one that just closed. The ingress program then
// reuses the cached flow and stamps its last_seen_ns; the delayed release of
// the closed connection must not delete the flow the new one now uses, while a
// flow nobody reused is still deleted when its grace expires.
func TestSharedNetworkTCPReleaseKeepsFlowReusedBySYN(t *testing.T) {
	policy := newTestSharedNetworkForceInterceptPolicy(t, "198.18.0.0/15")
	backend, err := PrepareSharedPacketRewrite(newTestSharedPacketRewriteConfig(policy, false))
	if err != nil {
		t.Skipf("cannot prepare a real shared-network eBPF backend in this environment: %v", err)
	}
	t.Cleanup(func() { _ = backend.Close() })

	install := func(clientPort uint16, generation uint64) SharedPacketRewriteFlowHandle {
		originalKey := sharedNetworkOriginalKey{
			InterfaceIndex: 7, Family: unix.AF_INET, Protocol: ProtocolTCP,
			ClientPort: clientPort, OriginalPort: 443,
		}
		copy(originalKey.ClientAddr[:], []byte{192, 0, 2, 10})
		copy(originalKey.OriginalAddr[:], []byte{203, 0, 113, 10})
		listenerKey := sharedNetworkListenerKey{
			Family: unix.AF_INET, Protocol: ProtocolTCP, ListenerPort: 9309, ClientPort: clientPort,
		}
		copy(listenerKey.TokenAddr[:], []byte{127, 1, 0, byte(clientPort)})
		copy(listenerKey.ClientAddr[:], originalKey.ClientAddr[:])
		// Reserved before the release; a booted VM may not have run 10 s yet.
		token := sharedNetworkTokenValue{Generation: generation, LastSeenNS: 1}
		copy(token.TokenAddr[:], listenerKey.TokenAddr[:])
		original := sharedNetworkOriginalValue{
			Family: unix.AF_INET, Protocol: ProtocolTCP, Port: 443, InterfaceIndex: 7, Generation: generation,
		}
		copy(original.Addr[:], originalKey.OriginalAddr[:])
		if err := updateMap(int(backend.runtime.flow_by_original_map_fd), unsafe.Pointer(&originalKey), unsafe.Pointer(&token)); err != nil {
			t.Fatal(err)
		}
		if err := updateMap(int(backend.runtime.flow_by_token_map_fd), unsafe.Pointer(&listenerKey), unsafe.Pointer(&original)); err != nil {
			t.Fatal(err)
		}
		return makeSharedPacketRewriteFlowHandleFromOriginal(originalKey, listenerKey.TokenAddr, listenerKey.ListenerPort, generation)
	}
	closed := install(40001, 11)
	reused := install(40002, 12)
	backend.flowAccess.Lock()
	for _, flow := range []SharedPacketRewriteFlowHandle{closed, reused} {
		backend.retainFlowLocked(flow)
	}
	backend.flowAccess.Unlock()
	for _, flow := range []SharedPacketRewriteFlowHandle{closed, reused} {
		if err = backend.ReleaseFlow(&flow); err != nil {
			t.Fatal(err)
		}
	}
	// What the ingress program does when an initial SYN reuses the flow.
	var token sharedNetworkTokenValue
	if err = lookupMap(int(backend.runtime.flow_by_original_map_fd), unsafe.Pointer(&reused.originalKey), unsafe.Pointer(&token)); err != nil {
		t.Fatal(err)
	}
	token.LastSeenNS = monotonicNowNS()
	if err = updateMap(int(backend.runtime.flow_by_original_map_fd), unsafe.Pointer(&reused.originalKey), unsafe.Pointer(&token)); err != nil {
		t.Fatal(err)
	}

	if _, err = backend.FlushReleasedFlows(time.Now().Add(2*sharedNetworkFlowReleaseGrace), 16); err != nil {
		t.Fatal(err)
	}
	present := func(flow SharedPacketRewriteFlowHandle) bool {
		var token sharedNetworkTokenValue
		err := lookupMap(int(backend.runtime.flow_by_original_map_fd), unsafe.Pointer(&flow.originalKey), unsafe.Pointer(&token))
		if err != nil && !errors.Is(err, unix.ENOENT) {
			t.Fatal(err)
		}
		var original sharedNetworkOriginalValue
		listenerKey := flow.listenerKey()
		tokenErr := lookupMap(int(backend.runtime.flow_by_token_map_fd), unsafe.Pointer(&listenerKey), unsafe.Pointer(&original))
		if (err == nil) != (tokenErr == nil) {
			t.Fatalf("flow %d is half deleted: original=%v token=%v", flow.generation, err, tokenErr)
		}
		return err == nil
	}
	if present(closed) {
		t.Fatal("an expired release that nobody reused kept its flow")
	}
	if !present(reused) {
		t.Fatal("the release of a closed connection deleted the flow a new SYN reused")
	}
	backend.flowAccess.Lock()
	pending := len(backend.flows)
	backend.flowAccess.Unlock()
	if pending != 0 {
		t.Fatalf("%d releases still pending after the flush", pending)
	}
}

// TestSharedNetworkUDPReleaseKeepsStateForQueuedDatagrams covers a datagram the
// ingress program rewrote with a flow's token just before userspace released
// the flow, as when its session is evicted or times out. The datagram reaches
// the token listener after the release, so the lookup must still find the
// flow; a released flow nobody looks up again is deleted after the grace.
func TestSharedNetworkUDPReleaseKeepsStateForQueuedDatagrams(t *testing.T) {
	policy := newTestSharedNetworkForceInterceptPolicy(t, "198.18.0.0/15")
	backend, err := PrepareSharedPacketRewrite(newTestSharedPacketRewriteConfig(policy, false))
	if err != nil {
		t.Skipf("cannot prepare a real shared-network eBPF backend in this environment: %v", err)
	}
	t.Cleanup(func() { _ = backend.Close() })

	listenerPort := backend.control.ListenerPort
	install := func(clientPort uint16, generation uint64) (SharedPacketRewriteFlowHandle, netip.AddrPort, netip.AddrPort) {
		originalKey := sharedNetworkOriginalKey{
			InterfaceIndex: 7, Family: unix.AF_INET, Protocol: ProtocolUDP,
			ClientPort: clientPort, OriginalPort: 53,
		}
		copy(originalKey.ClientAddr[:], []byte{192, 0, 2, 10})
		copy(originalKey.OriginalAddr[:], []byte{203, 0, 113, 10})
		listenerKey := sharedNetworkListenerKey{
			Family: unix.AF_INET, Protocol: ProtocolUDP, ListenerPort: listenerPort, ClientPort: clientPort,
		}
		copy(listenerKey.TokenAddr[:], []byte{127, 1, 0, byte(clientPort)})
		copy(listenerKey.ClientAddr[:], originalKey.ClientAddr[:])
		token := sharedNetworkTokenValue{Generation: generation, LastSeenNS: 1}
		copy(token.TokenAddr[:], listenerKey.TokenAddr[:])
		original := sharedNetworkOriginalValue{
			Family: unix.AF_INET, Protocol: ProtocolUDP, Port: 53, InterfaceIndex: 7, Generation: generation,
		}
		copy(original.Addr[:], originalKey.OriginalAddr[:])
		if err := updateMap(int(backend.runtime.flow_by_original_map_fd), unsafe.Pointer(&originalKey), unsafe.Pointer(&token)); err != nil {
			t.Fatal(err)
		}
		if err := updateMap(int(backend.runtime.flow_by_token_map_fd), unsafe.Pointer(&listenerKey), unsafe.Pointer(&original)); err != nil {
			t.Fatal(err)
		}
		flow := makeSharedPacketRewriteFlowHandleFromOriginal(originalKey, listenerKey.TokenAddr, listenerKey.ListenerPort, generation)
		client := netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, 10}), clientPort)
		tokenDestination := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 1, 0, byte(clientPort)}), listenerPort)
		return flow, client, tokenDestination
	}
	evicted, evictedClient, evictedToken := install(40011, 21)
	idle, idleClient, idleToken := install(40012, 22)
	for _, lookup := range [][2]netip.AddrPort{{evictedClient, evictedToken}, {idleClient, idleToken}} {
		if _, _, err = backend.LookupFlow(ProtocolUDP, lookup[0], lookup[1]); err != nil {
			t.Fatal(err)
		}
	}
	for _, flow := range []SharedPacketRewriteFlowHandle{evicted, idle} {
		if err = backend.ReleaseFlow(&flow); err != nil {
			t.Fatal(err)
		}
	}
	// The queued datagram of the evicted session is read after the release.
	original, reused, err := backend.LookupFlow(ProtocolUDP, evictedClient, evictedToken)
	if err != nil {
		t.Fatalf("a datagram rewritten before the release lost its flow: %v", err)
	}
	if original.Destination != netip.MustParseAddrPort("203.0.113.10:53") {
		t.Fatalf("unexpected original destination: %v", original.Destination)
	}
	if _, err = backend.FlushReleasedFlows(time.Now().Add(2*sharedNetworkFlowReleaseGrace), 16); err != nil {
		t.Fatal(err)
	}
	if _, _, err = backend.LookupFlow(ProtocolUDP, evictedClient, evictedToken); err != nil {
		t.Fatalf("the flush deleted a flow its new session holds: %v", err)
	}
	if _, _, err = backend.LookupFlow(ProtocolUDP, idleClient, idleToken); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("a released flow nobody looked up again survived its grace: %v", err)
	}
	for range 2 {
		if err = backend.ReleaseFlow(reused); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = backend.FlushReleasedFlows(time.Now().Add(2*sharedNetworkFlowReleaseGrace), 16); err != nil {
		t.Fatal(err)
	}
	if _, _, err = backend.LookupFlow(ProtocolUDP, evictedClient, evictedToken); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("a flow released by every holder survived its grace: %v", err)
	}
	backend.flowAccess.Lock()
	references := len(backend.flows)
	backend.flowAccess.Unlock()
	if references != 0 {
		t.Fatalf("%d flow records left after every holder released and the grace", references)
	}
}
