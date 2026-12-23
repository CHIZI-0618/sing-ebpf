//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"bytes"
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
