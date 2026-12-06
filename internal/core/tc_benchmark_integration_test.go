//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"net/netip"
	"os"
	"testing"
	"unsafe"
)

func BenchmarkTCSharedSteadyFlow(b *testing.B) {
	if os.Getenv("SING_EBPF_INTEGRATION") != "1" {
		b.Skip("set SING_EBPF_INTEGRATION=1")
	}
	backend, err := PrepareTC(TCConfig{ListenerPort: 65530, DeliveryInterface: 1,
		EnableShared: true, EnableIPv4: true, EnableTCP: true, AssignmentCapacity: 64})
	if err != nil {
		b.Fatal(err)
	}
	defer backend.Close()
	if err = backend.Enable(); err != nil {
		b.Fatal(err)
	}
	packet := testIPv4TCPPacket(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("203.0.113.1"), 50000, 443)
	// PROG_TEST_RUN repeats the output frame; keep the benchmark MAC stable.
	var mac MACAddress
	copy(mac[:], packet[:6])
	if err = backend.SetDeliveryInterface(1, mac); err != nil {
		b.Fatal(err)
	}
	program := backend.runtime.programs[tcProgramSharedIngressEthernet]
	action, duration, err := program.Benchmark(packet, b.N, b.ResetTimer)
	if err != nil || action != testTCActRedirect {
		b.Fatalf("benchmark action=%d err=%v", action, err)
	}
	b.ReportMetric(float64(duration.Nanoseconds()), "kernel-ns/op")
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
