//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	CiliumEBPF "github.com/cilium/ebpf"
)

// BenchmarkTCIngress separates first publication, SYN retries and traffic after
// accept. PROG_TEST_RUN does not include peer delivery or the listener.
func BenchmarkTCIngress(b *testing.B) {
	requireEBPFIntegration(b, "measure TC ingress")
	requireTCSocketAssignment(b)
	for _, scope := range []string{"shared", "local"} {
		for _, workload := range []string{"new_syn", "syn_retry", "ack", "data", "new_udp", "udp", "contended", "other_force"} {
			b.Run(scope+"/"+workload, func(b *testing.B) { benchmarkTCIngress(b, scope == "shared", workload, 0) })
		}
	}
	for _, n := range []int{100, 10000, maxDestinationCIDRPolicyEntries} {
		for _, action := range []string{"bypass", "intercept"} {
			b.Run(fmt.Sprintf("policy/%s/%d", action, n), func(b *testing.B) { benchmarkTCIngress(b, true, action, n) })
		}
	}
}

func benchmarkTCIngress(b *testing.B, shared bool, workload string, prefixes int) {
	const capacity = 4096
	src := netip.MustParseAddrPort("192.0.2.1:50000")
	dst := netip.MustParseAddrPort("203.0.113.2:443")
	policy := ActionPolicy{Local: ActionScope{Default: DecisionIntercept}, Shared: ActionScope{Default: DecisionIntercept}}
	if workload == "other_force" {
		other := &policy.Local
		if !shared {
			other = &policy.Shared
		}
		other.DestinationCIDR = []CIDRDecision{{Prefix: netip.MustParsePrefix("198.18.0.0/15"), Action: DecisionIntercept}}
	}
	for i := range prefixes {
		// Leave gaps between adjacent addresses to avoid prefix aggregation.
		ip := netip.AddrFrom4([4]byte{203, byte(i >> 8), byte(i), 1})
		policy.Shared.DestinationCIDR = append(policy.Shared.DestinationCIDR, CIDRDecision{Prefix: netip.PrefixFrom(ip, 32), Action: DecisionPass})
	}
	if workload == "bypass" {
		dst = netip.AddrPortFrom(policy.Shared.DestinationCIDR[prefixes/2].Prefix.Addr(), 443)
	}
	compiled, err := CompileActionPolicy(policy)
	if err != nil {
		b.Fatal(err)
	}
	backend, err := PrepareTC(TCConfig{
		ListenerPort: 65530, EnableShared: shared || workload == "other_force",
		EnableLocal: !shared || workload == "other_force", EnableIPv4: true,
		EnableTCP: true, EnableUDP: true, AssignmentCapacity: capacity, Policy: compiled,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer backend.Close()
	packet := testIPv4TCPPacket(src.Addr(), dst.Addr(), src.Port(), dst.Port())
	udp := workload == "new_udp" || workload == "udp" || workload == "contended"
	if udp {
		packet = checksumTestUDPPacket(src.Addr(), dst.Addr(), src.Port(), dst.Port(), true)
	}
	// Repeated program runs reuse the output frame.
	var mac MACAddress
	copy(mac[:], packet[:6])
	if err = backend.SetDeliveryInterface(1, mac); err != nil {
		b.Fatal(err)
	}
	if err = backend.Enable(); err != nil {
		b.Fatal(err)
	}
	index := tcProgramLocalEgressEthernet
	if shared {
		index = tcProgramSharedIngressEthernet
	}
	program := backend.runtime.programs[index]
	proto := packet[23]
	key, _ := makeTCAssignKey(proto, src, dst, 0)
	reverse, _ := makeTCAssignKey(proto, dst, src, backend.control.NetworkGeneration)
	if workload == "contended" {
		if err := backend.runtime.maps["tc_assignment_claim"].Put(key, tcAssignmentClaim{State: tcAssignmentClaimRetire}); err != nil {
			b.Fatal(err)
		}
	}
	want := testTCActRedirect
	if workload == "bypass" {
		want = testTCActUnspec
	}
	run := func(n int) time.Duration {
		action, duration, err := program.Benchmark(packet, n, nil)
		if err != nil || action != want {
			b.Fatalf("action=%d want=%d err=%v", action, want, err)
		}
		return duration
	}
	fresh := workload == "new_syn" || workload == "new_udp"
	if !fresh {
		run(1)
		if !udp && workload != "syn_retry" {
			if want == testTCActRedirect {
				if _, err = backend.LookupAssignment(ProtocolTCP, src, dst, 0, true); err != nil {
					b.Fatal(err)
				}
				// Reproduce a consumed record even on lookup-only kernels.
				if err = backend.runtime.maps["tc_assignment"].Delete(key); err != nil && !errors.Is(err, CiliumEBPF.ErrKeyNotExist) {
					b.Fatal(err)
				}
			}
			packet[47] = 0x10
			if workload == "data" {
				packet[47] = 0x18
				packet = append(packet, make([]byte, 1200)...)
				binary.BigEndian.PutUint16(packet[16:], uint16(len(packet)-14))
			}
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	if !fresh {
		d := run(b.N)
		b.StopTimer()
		b.ReportMetric(float64(d.Nanoseconds()), "kernel-ns/op")
	} else {
		var total time.Duration
		for start := 0; start < b.N; start += capacity {
			count := min(capacity, b.N-start)
			for i := range count {
				binary.BigEndian.PutUint16(packet[34:], src.Port()+uint16(i))
				total += run(1)
			}
			b.StopTimer()
			for i := range count {
				key.SourcePort = src.Port() + uint16(i)
				reverse.DestinationPort = key.SourcePort
				if err := backend.runtime.maps["tc_assignment"].Delete(key); err != nil {
					b.Fatal(err)
				}
				if err := backend.runtime.maps["tc_return"].Delete(reverse); err != nil {
					b.Fatal(err)
				}
				if udp {
					if err := backend.runtime.maps["tc_udp_lookup"].Delete(key); err != nil {
						b.Fatal(err)
					}
				}
			}
			if start+count < b.N {
				b.StartTimer()
			}
		}
		b.ReportMetric(float64(total.Nanoseconds())/float64(b.N), "kernel-ns/op")
	}
	if workload == "ack" || workload == "data" || workload == "contended" || prefixes > 0 {
		if k, err := backend.runtime.maps["tc_assignment"].NextKeyBytes(nil); err != nil || k != nil {
			b.Fatalf("unexpected assignment %x: %v", k, err)
		}
	}
}

// Each iteration includes the same map publication, so the comparison isolates
// TCP consume syscalls. This is not an end-to-end TCP latency benchmark.
func BenchmarkTCPAssignmentConsume(b *testing.B) {
	requireEBPFIntegration(b, "benchmark TCP assignment consumption")
	for _, legacy := range []bool{true, false} {
		name := "atomic"
		if legacy {
			name = "lookup_delete_mirror"
		}
		b.Run(name, func(b *testing.B) {
			backend := newTestAssignmentBackend(b)
			source := netip.MustParseAddrPort("192.0.2.20:41014")
			destination := netip.MustParseAddrPort("198.51.100.20:443")
			key, err := makeTCAssignKey(ProtocolTCP, source, destination, 0)
			if err != nil {
				b.Fatal(err)
			}
			value := TCAssignment{Generation: 1}
			if !legacy {
				_, _ = backend.LookupAssignment(ProtocolTCP, source, destination, 0, true)
				if backend.flowStore.assignment.consumeMode.Load() != mapLookupAndDeleteSupported {
					b.Skip("atomic consume unavailable")
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if err = updateMap(backend.flowStore.assignment.mapFD, unsafe.Pointer(&key), unsafe.Pointer(&value)); err != nil {
					b.Fatal(err)
				}
				if legacy {
					backend.access.RLock()
					var result TCAssignment
					if err = lookupMap(backend.flowStore.assignment.mapFD, unsafe.Pointer(&key), unsafe.Pointer(&result)); err != nil {
						backend.access.RUnlock()
						b.Fatal(err)
					}
					_ = deleteMap(backend.flowStore.assignment.mapFD, unsafe.Pointer(&key))
					_ = deleteMap(backend.flowStore.assignment.udpLookupFD, unsafe.Pointer(&key))
					backend.access.RUnlock()
				} else if _, err = backend.LookupAssignment(ProtocolTCP, source, destination, 0, true); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkTCPAcceptState includes an identical map publication each time.
// Hold a separate reference to avoid timing release queue growth.
func BenchmarkTCPAcceptState(b *testing.B) {
	requireEBPFIntegration(b, "measure TCP assignment and return pin")
	backend := newTestAssignmentBackend(b)
	src := netip.MustParseAddrPort("192.0.2.10:55555")
	dst := netip.MustParseAddrPort("203.0.113.1:443")
	k, _ := makeTCAssignKey(ProtocolTCP, src, dst, 0)
	rev, _ := makeTCAssignKey(ProtocolTCP, dst, src, 0)
	value := TCAssignment{Generation: 1}
	if err := backend.runtime.maps["tc_return"].Put(rev, tcReturnValue{Generation: 1}); err != nil {
		b.Fatal(err)
	}
	pinned, err := backend.AcquireReturnRoute(ProtocolTCP, src, dst)
	if err != nil {
		b.Fatal(err)
	}
	defer pinned.Release()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := updateMap(backend.flowStore.assignment.mapFD, unsafe.Pointer(&k), unsafe.Pointer(&value)); err != nil {
			b.Fatal(err)
		}
		a, err := backend.LookupAssignment(ProtocolTCP, src, dst, 0, true)
		if err != nil || a.Generation != 1 {
			b.Fatalf("consume %+v: %v", a, err)
		}
		h, err := backend.AcquireReturnRoute(ProtocolTCP, src, dst)
		if err != nil {
			b.Fatal(err)
		}
		h.Release()
	}
}
