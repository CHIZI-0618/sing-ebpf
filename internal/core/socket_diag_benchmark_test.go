//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"fmt"
	"net"
	"testing"
)

// Run as root with SING_EBPF_INTEGRATION=1. These sockets stay on loopback;
// they generate no network traffic or cgroup/TC attachments.
func BenchmarkUDPSocketLiveness(b *testing.B) {
	requireEBPFIntegration(b, "measure UDP socket liveness work")
	for _, count := range []int{0, 256, 2048} {
		b.Run(fmt.Sprintf("sockets=%d", count), func(b *testing.B) {
			sockets := make([]*net.UDPConn, 0, count)
			defer func() {
				for _, socket := range sockets {
					_ = socket.Close()
				}
			}()
			for range count {
				socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					b.Fatal(err)
				}
				sockets = append(sockets, socket)
				if _, err = udpSocketCookie(socket); err != nil {
					b.Fatal(err)
				}
			}
			live := make(map[uint64]struct{})
			b.Run("dump", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					clear(live)
					if err := dumpLiveUDPSocketCookies(live); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("verified_dump", func(b *testing.B) {
				var checks, dumps uint64
				b.ReportAllocs()
				for b.Loop() {
					var work UDPSocketLivenessWork
					skipped, err := collectLiveUDPSocketCookiesMeasured(live, &work)
					if err != nil {
						b.Fatal(err)
					}
					if skipped != "" {
						b.Skipf("cannot establish namespace-wide absence: %s", skipped)
					}
					checks += uint64(work.NamespaceChecks)
					dumps += uint64(work.Dumps)
				}
				b.ReportMetric(float64(checks)/float64(b.N), "proc-stats/op")
				b.ReportMetric(float64(dumps)/float64(b.N), "dumps/op")
			})
		})
	}
}
