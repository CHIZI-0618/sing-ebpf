//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
)

func TestTCPAssignmentSYNConsumeIntegration(t *testing.T) {
	requireEBPFIntegration(t, "consume TCP assignments published by SYN packets")
	requireTCSocketAssignment(t)
	for _, ipv6 := range []bool{false, true} {
		for _, fallback := range []bool{false, true} {
			t.Run(fmt.Sprintf("ipv6=%v/lookup_only=%v", ipv6, fallback), func(t *testing.T) {
				backend, err := PrepareTC(TCConfig{DeliveryInterface: 1, ListenerPort: 65531,
					EnableShared: true, EnableIPv4: true, EnableSharedIPv6: ipv6, EnableTCP: true,
					NetworkGeneration: 7, AssignmentCapacity: 64})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = backend.Close() })
				if err = backend.Enable(); err != nil {
					t.Fatal(err)
				}
				if fallback {
					backend.flowStore.assignment.consumeMode.Store(mapLookupAndDeleteUnsupported)
				}
				client, server := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("203.0.113.10")
				packet := testIPv4TCPPacket(client, server, 53000, 443)
				flagsOffset := 14 + 20 + 13
				if ipv6 {
					client, server = netip.MustParseAddr("2001:db8:1::10"), netip.MustParseAddr("2001:db8:2::10")
					packet = testIPv6TCPPacket(client, server, 53000, 443, nil)
					flagsOffset = 14 + 40 + 13
				}
				source, destination := netip.AddrPortFrom(client, 53000), netip.AddrPortFrom(server, 443)
				program := backend.runtime.programs[tcProgramSharedIngressEthernet]
				publish := func() {
					t.Helper()
					if action, _ := runTCProgram(t, program, packet); action != testTCActRedirect {
						t.Fatalf("packet not delivered: action=%d", action)
					}
				}
				lookup := func(remove bool) TCAssignment {
					t.Helper()
					var value TCAssignment
					var err error
					if remove {
						var handle TCReturnHandle
						value, handle, err = backend.AcceptTCP(source, destination)
						handle.Release()
					} else {
						value, err = peekTestTCP(backend, source, destination)
					}
					if err != nil || value.Generation == 0 {
						t.Fatalf("assignment lookup: value=%+v err=%v", value, err)
					}
					return value
				}
				publish()
				first := lookup(false)
				publish() // Retransmission before accept must preserve its incarnation.
				if value := lookup(true); value.Generation != first.Generation {
					t.Fatalf("retransmission changed generation: before=%+v after=%+v", first, value)
				}
				selection := backend.SelectionSnapshot().Selections["tcp_assignment_consume"]
				if expected := os.Getenv("SING_EBPF_TEST_TCP_CONSUME"); !fallback && expected != "" && selection.Selected != expected {
					t.Fatalf("consume selection=%+v, want %s", selection, expected)
				}
				lookupOnly := backend.flowStore.assignment.consumeMode.Load() == mapLookupAndDeleteUnsupported
				t.Logf("actual TCP consume backend: %s", selection.Selected)
				packet[flagsOffset] = 0x10 // ACK/data must not recreate consumed setup metadata.
				publish()
				if lookupOnly {
					if value := lookup(false); value.Generation != first.Generation {
						t.Fatal("lookup-only fallback changed the retained incarnation")
					}
				} else if _, err = peekTestTCP(backend, source, destination); !errors.Is(err, CiliumEBPF.ErrKeyNotExist) {
					t.Fatalf("ACK recreated assignment: %v", err)
				}
				reverse, err := makeTCAssignKey(ProtocolTCP, destination, source, backend.control.NetworkGeneration)
				if err != nil {
					t.Fatal(err)
				}
				var returnBefore tcReturnValue
				if err = backend.runtime.maps["tc_return"].Lookup(reverse, &returnBefore); err != nil {
					t.Fatalf("consume removed return route: %v", err)
				}
				packet[flagsOffset] = 0x02 // A delayed SYN can publish setup metadata again.
				publish()
				if value := lookup(true); !lookupOnly && value.Generation == first.Generation {
					t.Fatal("republished assignment reused the consumed generation")
				}
				var returnAfter tcReturnValue
				if err = backend.runtime.maps["tc_return"].Lookup(reverse, &returnAfter); err != nil || !sameTCReturnRoute(returnBefore, returnAfter) {
					t.Fatalf("SYN retransmission changed return owner: before=%+v after=%+v err=%v", returnBefore, returnAfter, err)
				}
				// Leave an old assignment in the map across the network transition.
				publish()
				if err = backend.SetNetworkGeneration(8); err != nil {
					t.Fatal(err)
				}
				if _, _, err = backend.AcceptTCP(source, destination); !errors.Is(err, ErrTCAssignmentStale) {
					t.Fatalf("old network incarnation accepted: %v", err)
				}
				publish()
				if value := lookup(true); value.NetworkGeneration != 8 || value.Generation == first.Generation {
					t.Fatalf("new network incarnation not published: %+v", value)
				}
				var key tcAssignKey
				var value TCAssignment
				iterator := backend.runtime.maps["tc_udp_lookup"].Iterate()
				if iterator.Next(&key, &value) || iterator.Err() != nil {
					t.Fatalf("TCP populated UDP mirror: %+v err=%v", value, iterator.Err())
				}
			})
		}
	}
}
