//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"slices"
	"testing"
	"time"
)

// One outstanding datagram isolates the cost of delivery from saturation.
// Use the shared throughput fixture separately for queueing and loss.
func TestTCSharedRedirectLatencyIntegration(t *testing.T) {
	if os.Getenv("SING_EBPF_SHARED_LATENCY") != "1" {
		t.Skip("set SING_EBPF_SHARED_LATENCY=1")
	}
	f := setupUDPStress(t, true)
	client, err := func() (*net.UDPConn, error) {
		var c *net.UDPConn
		err := f.clientDo(func() error {
			var dialErr error
			c, dialErr = net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(f.endpoint))
			return dialErr
		})
		return c, err
	}()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	done := make(chan error, 1)
	go func() {
		b := make([]byte, 2048)
		for {
			n, source, err := f.listener.ReadFromUDPAddrPort(b)
			if err == nil {
				_, err = f.reply.WriteToUDPAddrPort(b[:n], source)
			}
			if err != nil {
				done <- err
				return
			}
		}
	}()
	defer func() { f.listener.Close(); <-done }()
	for _, size := range []int{64, 512, 1200} {
		payload := make([]byte, size)
		reply := make([]byte, 2048)
		samples := make([]time.Duration, 0, 10000)
		if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		for i := -500; i < cap(samples); i++ {
			payload[0] = byte(i)
			start := time.Now()
			if _, err := client.Write(payload); err != nil {
				t.Fatal(err)
			}
			n, err := client.Read(reply)
			elapsed := time.Since(start)
			if err != nil || !bytes.Equal(payload, reply[:n]) {
				t.Fatalf("echo %d: size=%d err=%v", i, n, err)
			}
			if i >= 0 {
				samples = append(samples, elapsed)
			}
		}
		slices.Sort(samples)
		t.Logf("shared UDP bytes=%d samples=%d p50=%v p95=%v p99=%v", size, len(samples), samples[len(samples)/2], samples[len(samples)*95/100], samples[len(samples)*99/100])
	}
}

// Bound the outstanding queue instead of benchmarking sender-side drops.
// The timeout is a correctness guard, never a machine-specific latency target.
func TestTCSharedRedirectWindowIntegration(t *testing.T) {
	if os.Getenv("SING_EBPF_SHARED_LATENCY") != "1" {
		t.Skip("set SING_EBPF_SHARED_LATENCY=1")
	}
	f := setupUDPStress(t, true)
	const flows = 8
	const packets = 2500
	clients := make([]*net.UDPConn, flows)
	for i := range clients {
		if err := f.clientDo(func() error {
			var err error
			clients[i], err = net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(f.endpoint))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		defer clients[i].Close()
	}
	deadline := time.Now().Add(20 * time.Second)
	if err := f.listener.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := f.reply.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, flows+1)
	go func() {
		var buf [2048]byte
		for range flows * packets {
			n, addr, err := f.listener.ReadFromUDPAddrPort(buf[:])
			if err == nil {
				_, err = f.reply.WriteToUDPAddrPort(buf[:n], addr)
			}
			if err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	cpu := readCPUBusyNS()
	start := time.Now()
	for i, client := range clients {
		go func() {
			var payload, reply [1200]byte
			payload[0] = byte(i)
			err := client.SetDeadline(deadline)
			for seq := 0; err == nil && seq < packets; seq++ {
				binary.BigEndian.PutUint32(payload[1:], uint32(seq))
				if _, err = client.Write(payload[:]); err != nil {
					break
				}
				var n int
				n, err = client.Read(reply[:])
				if err == nil && (n != len(payload) || payload != reply) {
					err = fmt.Errorf("unexpected echo flow=%d seq=%d size=%d", i, seq, n)
				}
			}
			done <- err
		}()
	}
	for range flows + 1 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	elapsed := time.Since(start)
	if !t.Failed() {
		t.Logf("shared_window flows=%d bytes=1200 delivered=%d pps=%.0f host_cpu_ns_per_reply=%d", flows, flows*packets, flows*packets/elapsed.Seconds(), (readCPUBusyNS()-cpu)/(flows*packets))
	}
	if os.Getenv("SING_EBPF_TEST_NETKIT") != "" {
		key, err := f.ownedMap(t, "sb_tc_udplook").NextKeyBytes(nil)
		if err != nil || key != nil {
			t.Fatalf("private delivery populated the UDP mirror: key=%x err=%v", key, err)
		}
	}
}
