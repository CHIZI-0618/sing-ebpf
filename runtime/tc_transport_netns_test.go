//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

// These are guest-wide tick and scheduler counters, not per-program timings.
type pathUsage struct {
	user, system, softirq, switches uint64
}

func readPathUsage(t *testing.T) pathUsage {
	t.Helper()
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		t.Fatal(err)
	}
	var usage pathUsage
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		field := func(i int) uint64 {
			x, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return x
		}
		switch fields[0] {
		case "cpu":
			usage.user = field(1) + field(2)
			usage.system = field(3) + field(6)
			usage.softirq = field(7)
		case "ctxt":
			usage.switches = field(1)
		}
	}
	return usage
}

func (u pathUsage) delta(t *testing.T) string {
	v := readPathUsage(t)
	return fmt.Sprintf("user_ticks=%d system_irq_ticks=%d softirq_ticks=%d switches=%d", v.user-u.user, v.system-u.system, v.softirq-u.softirq, v.switches-u.switches)
}
func latencySummary(samples []time.Duration) string {
	slices.Sort(samples)
	return fmt.Sprintf("p50=%v p95=%v p99=%v", samples[len(samples)/2], samples[len(samples)*95/100], samples[len(samples)*99/100])
}

// The same isolated pair handles both protocols. Never compare a requested
// primary hook to a silently downgraded listener or redirect path.
func TestTCSharedTransportIntegration(t *testing.T) {
	if os.Getenv("SING_EBPF_SHARED_TRANSPORT") != "1" {
		t.Skip("set SING_EBPF_SHARED_TRANSPORT=1")
	}
	for _, family := range []string{"4", "6"} {
		t.Run("ipv"+family, func(t *testing.T) {
			f := setupTCStress(t, true, family == "6")
			measureTCPSetup(t, f, family)
			for _, flows := range []int{1, 8, 32, 128} {
				t.Run(fmt.Sprint(flows), func(t *testing.T) {
					clients := make([]*net.UDPConn, flows)
					peers := make([]netip.AddrPort, flows)
					if err := f.clientDo(func() error {
						for i := range clients {
							conn, err := net.DialUDP("udp"+family, nil, net.UDPAddrFromAddrPort(f.endpoint))
							if err != nil {
								return err
							}
							clients[i] = conn
							t.Cleanup(func() { conn.Close() })
							peers[i] = conn.LocalAddr().(*net.UDPAddr).AddrPort()
						}
						return nil
					}); err != nil {
						t.Fatal(err)
					}
					// Prime every return route before measuring either direction.
					for i, c := range clients {
						if _, err := c.Write([]byte{byte(i)}); err != nil {
							t.Fatal(err)
						}
						if err := f.listener.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
							t.Fatal(err)
						}
						var buf [2]byte
						if n, addr, err := f.listener.ReadFromUDPAddrPort(buf[:]); err != nil || n != 1 || buf[0] != byte(i) || addr != peers[i] {
							t.Fatalf("warmup %d from %v: %v", i, addr, err)
						}
					}
					for _, size := range []int{64, 512, 1200} {
						for _, down := range []bool{false, true} {
							measureUDPDirection(t, f, clients, peers, size, down)
						}
					}
				})
			}
		})
	}
}

// Use a bounded sender window with in-process credits. No ACK or echo
// datagrams travel in the opposite direction. Verify the payload and sequence
// per flow, and count only datagrams received by the intended socket.
func measureUDPDirection(t *testing.T, f *udpStressFixture, clients []*net.UDPConn, peers []netip.AddrPort, size int, down bool) {
	const count = 16384
	const window = 32
	deadline := time.Now().Add(10 * time.Second)
	for _, conn := range append(slices.Clone(clients), f.listener, f.reply) {
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
	}
	direction := "up"
	if down {
		direction = "down"
	}
	samples := make([]time.Duration, count)
	seen := make([]bool, count)
	credits := make(chan struct{}, window)
	done := make(chan error, 1)
	stopped := make(chan struct{})
	var payload, received [1200]byte
	var expected [1200]byte
	usage := readPathUsage(t)
	start := time.Now()
	go func() {
		for i := range count {
			select {
			case credits <- struct{}{}:
			case <-stopped:
				done <- nil
				return
			}
			idx := i % len(clients)
			binary.BigEndian.PutUint32(payload[:4], uint32(i))
			binary.BigEndian.PutUint64(payload[4:12], uint64(time.Since(start)))
			var err error
			if down {
				_, err = f.reply.WriteToUDPAddrPort(payload[:size], peers[idx])
			} else {
				_, err = clients[idx].Write(payload[:size])
			}
			if err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	defer func() {
		close(stopped)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	for i := range count {
		idx := i % len(clients)
		conn, source := f.listener, peers[idx]
		if down {
			conn, source = clients[idx], f.endpoint
		}
		n, addr, err := conn.ReadFromUDPAddrPort(received[:])
		elapsed := time.Since(start)
		seq := binary.BigEndian.Uint32(received[:4])
		if seq >= count || seen[seq] {
			t.Fatalf("duplicate or invalid UDP sequence %d", seq)
		}
		seen[seq] = true
		if !down {
			source = peers[int(seq)%len(peers)]
		} else if int(seq)%len(peers) != idx {
			t.Fatalf("UDP sequence %d on wrong client %d", seq, idx)
		}
		binary.BigEndian.PutUint32(expected[:4], seq)
		copy(expected[4:12], received[4:12])
		if err != nil || addr != source || n != size || !bytes.Equal(expected[:size], received[:n]) {
			t.Fatalf("UDP %s sequence=%d received=%d from=%v size=%d err=%v", direction, i, binary.BigEndian.Uint32(received[:4]), addr, n, err)
		}
		samples[i] = elapsed - time.Duration(binary.BigEndian.Uint64(received[4:12]))
		if samples[i] < 0 || samples[i] > elapsed {
			t.Fatalf("bad timestamp at UDP sequence %d", seq)
		}
		<-credits
	}
	elapsed := time.Since(start)
	t.Logf("udp_direction ip=%d dir=%s flows=%d bytes=%d delivered=%d pps=%.0f %s %s", map[bool]int{true: 4, false: 6}[f.endpoint.Addr().Is4()], direction, len(clients), size, count, count/elapsed.Seconds(), usage.delta(t), latencySummary(samples))
}

func measureTCPSetup(t *testing.T, f *udpStressFixture, family string) {
	const count = 400
	var connect, accept, consume, first []time.Duration
	var bulk [2]time.Duration
	dialer := net.Dialer{Timeout: 3 * time.Second}
	dialer.SetMultipathTCP(false)
	listener := f.tcp.(*net.TCPListener)
	endpoint := netip.AddrPortFrom(f.endpoint.Addr(), 443)
	usage := readPathUsage(t)
	if err := f.clientDo(func() error {
		for i := -20; i < count; i++ {
			start := time.Now()
			client, err := dialer.DialContext(context.Background(), "tcp"+family, endpoint.String())
			if err != nil {
				return err
			}
			connected := time.Now()
			err = func() error {
				defer client.Close()
				deadline := time.Now().Add(4 * time.Second)
				if err := listener.SetDeadline(deadline); err != nil {
					return err
				}
				server, err := listener.AcceptTCP()
				if err != nil {
					return err
				}
				defer server.Close()
				accepted := time.Now()
				src := server.RemoteAddr().(*net.TCPAddr).AddrPort()
				if _, err = f.backend.LookupAssignment(commonEBPF.ProtocolTCP, src, endpoint, 0, true); err != nil {
					return err
				}
				h, err := f.backend.AcquireReturnRoute(commonEBPF.ProtocolTCP, src, endpoint)
				if err != nil {
					return err
				}
				defer h.Release()
				ready := time.Now()
				if err = client.SetDeadline(deadline); err != nil {
					return err
				}
				if err = server.SetDeadline(deadline); err != nil {
					return err
				}
				var buf [1]byte
				if _, err = client.Write([]byte{0x42}); err != nil {
					return err
				}
				if _, err = io.ReadFull(server, buf[:]); err != nil {
					return err
				}
				if _, err = server.Write(buf[:]); err != nil {
					return err
				}
				buf[0] = 0
				if _, err = io.ReadFull(client, buf[:]); err != nil {
					return err
				}
				if buf[0] != 0x42 {
					return fmt.Errorf("wrong TCP echo %x", buf)
				}
				if i >= 0 {
					first = append(first, time.Since(start))
					connect = append(connect, connected.Sub(start))
					accept = append(accept, accepted.Sub(connected))
					consume = append(consume, ready.Sub(accepted))
					if i == count-1 {
						for j := range 2 {
							sender, receiver := net.Conn(client), net.Conn(server)
							if j == 1 {
								sender, receiver = receiver, sender
							}
							bulk[j], err = measureTCPBulk(sender, receiver)
							if err != nil {
								return err
							}
						}
					}
				}
				return nil
			}()
			if err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Logf("tcp_bulk ip=%s bytes=%d up_MiBs=%.1f down_MiBs=%.1f", family, tcpBulkBytes, float64(tcpBulkBytes>>20)/bulk[0].Seconds(), float64(tcpBulkBytes>>20)/bulk[1].Seconds())
	t.Logf("tcp_setup_and_bulk ip=%s n=%d dial=[%s] post_dial_accept=[%s] consume_pin=[%s] first_echo=[%s] %s", family, count, latencySummary(connect), latencySummary(accept), latencySummary(consume), latencySummary(first), usage.delta(t))
}

const tcpBulkBytes = 32 << 20

func measureTCPBulk(sender, receiver net.Conn) (time.Duration, error) {
	deadline := time.Now().Add(10 * time.Second)
	if err := sender.SetWriteDeadline(deadline); err != nil {
		return 0, err
	}
	if err := receiver.SetReadDeadline(deadline); err != nil {
		return 0, err
	}
	data := bytes.Repeat([]byte{0x37}, 128<<10)
	buf := make([]byte, len(data))
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		for range tcpBulkBytes / len(data) {
			if n, err := sender.Write(data); err != nil || n != len(data) {
				done <- fmt.Errorf("TCP write %d: %v", n, err)
				return
			}
		}
		done <- nil
	}()
	for range tcpBulkBytes / len(buf) {
		if _, err := io.ReadFull(receiver, buf); err != nil || !bytes.Equal(data, buf) {
			sender.Close()
			<-done
			return 0, fmt.Errorf("TCP bulk read mismatch: %v", err)
		}
	}
	err := <-done
	return time.Since(start), err
}
