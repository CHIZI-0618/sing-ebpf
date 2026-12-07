//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"net"
	"testing"
	"time"
)

func TestUDPDestroyReaderIntegration(t *testing.T) {
	requireEBPFIntegration(t, "verify UDP destroy notifications")
	reader, err := newUDPDestroyReader(true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	for _, network := range []string{"udp4", "udp6"} {
		for _, connected := range []bool{false, true} {
			address := "127.0.0.1:0"
			if network == "udp6" {
				address = "[::1]:0"
			}
			socket, cookie := openTestUDPSocket(t, network, address)
			if connected {
				peer, e := net.DialUDP(network, nil, socket.LocalAddr().(*net.UDPAddr))
				if e != nil {
					t.Fatal(e)
				}
				_ = socket.Close()
				socket = peer
				cookie, err = udpSocketCookie(socket)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err = reader.file.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			_ = socket.Close()
			for {
				got, e := reader.Read()
				if e != nil {
					t.Fatalf("%s connected=%v: %v", network, connected, e)
				}
				if got == cookie {
					break
				}
			}
		}
	}
	_ = reader.file.SetReadDeadline(time.Time{})
	done := make(chan error, 1)
	go func() {
		for {
			if _, err := reader.Read(); err != nil {
				done <- err
				return
			}
		}
	}()
	_ = reader.Close()
	select {
	case err = <-done:
		if err == nil {
			t.Fatal("Read succeeded after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not interrupt Read")
	}
}

func BenchmarkUDPSocketDestroy(b *testing.B) {
	requireEBPFIntegration(b, "measure UDP destroy notification cost")
	for _, enabled := range []bool{false, true} {
		name := "unsubscribed"
		if enabled {
			name = "notified"
		}
		b.Run(name, func(b *testing.B) {
			var reader *udpDestroyReader
			if enabled {
				var err error
				reader, err = newUDPDestroyReader(false)
				if err != nil {
					b.Fatal(err)
				}
				defer reader.Close()
				_ = reader.file.SetReadDeadline(time.Now().Add(time.Minute))
			}
			b.ReportAllocs()
			for b.Loop() {
				socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					b.Fatal(err)
				}
				cookie, err := udpSocketCookie(socket)
				_ = socket.Close()
				if err != nil {
					b.Fatal(err)
				}
				if reader != nil {
					for {
						got, err := reader.Read()
						if err != nil {
							b.Fatal(err)
						}
						if got == cookie {
							break
						}
					}
				}
			}
		})
	}
}

func BenchmarkUDPSocketDestroyBurst(b *testing.B) {
	requireEBPFIntegration(b, "measure batched UDP destruction")
	for _, enabled := range []bool{false, true} {
		name := "unsubscribed"
		if enabled {
			name = "notified"
		}
		b.Run(name, func(b *testing.B) {
			var reader *udpDestroyReader
			if enabled {
				var err error
				reader, err = newUDPDestroyReader(false)
				if err != nil {
					b.Fatal(err)
				}
				defer reader.Close()
				_ = reader.file.SetReadDeadline(time.Now().Add(time.Minute))
			}
			cookies := make(map[uint64]struct{}, 64)
			b.ReportAllocs()
			for b.Loop() {
				for range 64 {
					socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
					if err != nil {
						b.Fatal(err)
					}
					cookie, err := udpSocketCookie(socket)
					_ = socket.Close()
					if err != nil {
						b.Fatal(err)
					}
					if reader != nil {
						cookies[cookie] = struct{}{}
					}
				}
				for len(cookies) != 0 {
					cookie, err := reader.Read()
					if err != nil {
						b.Fatal(err)
					}
					delete(cookies, cookie)
				}
			}
			b.ReportMetric(64, "sockets/op")
		})
	}
}
