//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	core "github.com/CHIZI-0618/sing-ebpf"
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/sagernet/netlink"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

func TestCgroupBypassMarkTCPRoundTrip(t *testing.T) {
	testCgroupBypassMarkRoundTrip(t, false)
}

func TestCgroupBypassMarkUDPRoundTrip(t *testing.T) {
	testCgroupBypassMarkRoundTrip(t, true)
}

func setSocketMarkControl(mark uint32) func(network, address string, c syscall.RawConn) error {
	if mark == 0 {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
			if sockErr == nil {
				var actualMark int
				actualMark, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
				if sockErr == nil && uint32(actualMark) != mark {
					sockErr = fmt.Errorf("socket mark readback = %#x, want %#x", uint32(actualMark), mark)
				}
			}
		}); err != nil {
			return err
		}
		return sockErr
	}
}

func testCgroupBypassMarkRoundTrip(t *testing.T, udp bool) {
	const (
		tailscaleMark uint32 = 0x80000
		tailscaleMask uint32 = 0xff0000
	)
	for _, v6 := range []bool{false, true} {
		name := "ipv4"
		if v6 {
			name = "ipv6"
		}
		t.Run(name, func(t *testing.T) {
			compatibilityNamespace(t)
			originalCgroup, err := core.DetectProcessCgroup2Path()
			if err != nil {
				t.Fatal(err)
			}
			group, err := os.MkdirTemp(originalCgroup, "sb-mark-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.Remove(group)

			// Assign a real routable address to loopback so bypassed sockets can
			// connect/sendmsg directly to the destination server while unmarked
			// sockets get intercepted by the eBPF cgroup backend.
			lo, err := netlink.LinkByName("lo")
			if err != nil {
				t.Fatal(err)
			}
			var (
				redirectPrefix netip.Prefix
				destPrefix     netip.Prefix
				destIP         netip.Addr
				tcpNet, udpNet string
			)
			if v6 {
				redirectPrefix = netip.MustParsePrefix("fd00:1234::/64")
				destPrefix = netip.MustParsePrefix("2001:db8:3::/64")
				destIP = netip.MustParseAddr("2001:db8:3::10")
				tcpNet, udpNet = "tcp6", "udp6"
				addr, err := netlink.ParseAddr("2001:db8:3::10/128")
				if err != nil {
					t.Fatal(err)
				}
				addr.Flags |= unix.IFA_F_NODAD
				if err = netlink.AddrAdd(lo, addr); err != nil {
					t.Fatal(err)
				}
			} else {
				redirectPrefix = netip.MustParsePrefix("127.128.0.0/9")
				destPrefix = netip.MustParsePrefix("203.0.113.0/24")
				destIP = netip.MustParseAddr("203.0.113.10")
				tcpNet, udpNet = "tcp4", "udp4"
				addr, err := netlink.ParseAddr("203.0.113.10/32")
				if err != nil {
					t.Fatal(err)
				}
				if err = netlink.AddrAdd(lo, addr); err != nil {
					t.Fatal(err)
				}
			}

			routes, err := core.NewLocalRouteSet([]netip.Prefix{redirectPrefix})
			if err != nil {
				t.Fatal(err)
			}
			defer routes.Close()

			// Direct destination server (reached only when bypassed).
			var directAddr netip.AddrPort
			var directTCP *net.TCPListener
			var directUDP *net.UDPConn
			if udp {
				directUDP, err = net.ListenUDP(udpNet, net.UDPAddrFromAddrPort(netip.AddrPortFrom(destIP, 0)))
				if err != nil {
					t.Fatal(err)
				}
				defer directUDP.Close()
				directAddr = directUDP.LocalAddr().(*net.UDPAddr).AddrPort()
			} else {
				directTCP, err = net.ListenTCP(tcpNet, net.TCPAddrFromAddrPort(netip.AddrPortFrom(destIP, 0)))
				if err != nil {
					t.Fatal(err)
				}
				defer directTCP.Close()
				directAddr = directTCP.Addr().(*net.TCPAddr).AddrPort()
			}

			// Proxy listener (reached when intercepted).
			proxyTCP, err := net.Listen(tcpNet, ":0")
			if err != nil {
				t.Fatal(err)
			}
			defer proxyTCP.Close()
			proxyPort := uint16(proxyTCP.Addr().(*net.TCPAddr).Port)

			var proxyUDP *net.UDPConn
			if udp {
				lc := isolatedTestListenConfig(v6)
				conn, err := lc.ListenPacket(context.Background(), udpNet, fmt.Sprintf(":%d", proxyPort))
				if err != nil {
					t.Fatal(err)
				}
				proxyUDP = conn.(*net.UDPConn)
				defer proxyUDP.Close()
				if v6 {
					err = ipv6.NewPacketConn(proxyUDP).SetControlMessage(ipv6.FlagDst, true)
				} else {
					err = ipv4.NewPacketConn(proxyUDP).SetControlMessage(ipv4.FlagDst, true)
				}
				if err != nil {
					t.Fatal(err)
				}
			}

			// Force-intercept destPrefix so we verify bypass-mark outranks even
			// force-intercept ActionPolicy rules.
			policy, err := core.CompileActionPolicy(core.ActionPolicy{
				Local: core.ActionScope{
					Default: core.DecisionIntercept,
					DestinationCIDR: []core.CIDRDecision{
						{Prefix: destPrefix, Action: core.DecisionIntercept},
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}

			bypass, err := core.NewSelfBypassWithCapacity(16)
			if err != nil {
				t.Fatal(err)
			}
			defer bypass.Close()

			cfg := core.CgroupConfig{
				Path:        group,
				BypassMarks: []core.MarkMatch{{Mark: tailscaleMark, Mask: tailscaleMask}},
				EnableTCP:   !udp,
				EnableUDP:   udp,
				EnableIPv6:  v6,
				Policy:      policy,
				SelfBypass:  bypass,
				MapCapacity: core.CgroupMapCapacity{
					TCPRedirect: 64, UDPRedirect: 64, UDPPeer: 64, UDPFlow: 64, SocketBypass: 16,
				},
				UDPTimeout: time.Minute,
			}
			if v6 {
				cfg.RedirectIPv6 = redirectPrefix
			} else {
				cfg.RedirectIPv4 = redirectPrefix
			}

			backend, err := core.PrepareCgroup(cfg)
			if errors.Is(err, CiliumEBPF.ErrNotSupported) && os.Getenv("SING_EBPF_TEST_CGROUP_MARK") != "required" {
				if os.Getenv("SING_EBPF_TEST_CGROUP_MARK") == "unsupported" {
					t.Logf("unsupported mark configuration rejected before attaching interception programs: %v", err)
					return
				}
				t.Skipf("cgroup SO_MARK bypass is unavailable: %v", err)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			if os.Getenv("SING_EBPF_TEST_CGROUP_MARK") == "unsupported" {
				t.Fatal("unsupported guest unexpectedly accepted cgroup SO_MARK bypass")
			}
			if err = backend.LoadPrograms(proxyPort); err != nil {
				t.Fatal(err)
			}
			if err = backend.Attach(); err != nil {
				t.Fatal(err)
			}

			// Move this test process into the attached cgroup so client sockets
			// hit the cgroup hooks.
			if err = os.WriteFile(filepath.Join(group, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = os.WriteFile(filepath.Join(originalCgroup, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o644)
			}()

			if !udp {
				// 1) Matching Tailscale mark (exact 0x80000 and masked 0x1080001): bypassed -> reaches directTCP.
				for _, mark := range []uint32{0x80000, 0x1080001} {
					dialer := net.Dialer{Timeout: 3 * time.Second, Control: setSocketMarkControl(mark)}
					client, err := dialer.Dial(tcpNet, directAddr.String())
					if err != nil {
						t.Fatalf("bypassed TCP dial (mark=%#x): %v", mark, err)
					}
					_ = directTCP.SetDeadline(time.Now().Add(3 * time.Second))
					server, err := directTCP.Accept()
					if err != nil {
						_ = client.Close()
						proxyListener := proxyTCP.(*net.TCPListener)
						_ = proxyListener.SetDeadline(time.Now().Add(50 * time.Millisecond))
						proxied, proxyErr := proxyListener.AcceptTCP()
						if proxyErr == nil {
							_ = proxied.Close()
							t.Fatalf("bypassed TCP with verified socket mark %#x was intercepted by eBPF: %v", mark, err)
						}
						t.Fatalf("direct server did not receive bypassed TCP (mark=%#x): %v; proxy accept: %v", mark, err, proxyErr)
					}
					_ = client.SetDeadline(time.Now().Add(3 * time.Second))
					_ = server.SetDeadline(time.Now().Add(3 * time.Second))
					if _, err = client.Write([]byte("bypass-tcp")); err != nil {
						t.Fatal(err)
					}
					buf := make([]byte, len("bypass-tcp"))
					if _, err = io.ReadFull(server, buf); err != nil {
						t.Fatal(err)
					}
					if string(buf) != "bypass-tcp" {
						t.Fatalf("direct TCP payload = %q", buf)
					}
					_ = client.Close()
					_ = server.Close()
				}

				// 2) Non-matching mark (0x40000) and unmarked (0): intercepted -> reaches proxyTCP.
				for _, mark := range []uint32{0x0, 0x40000} {
					dialer := net.Dialer{Timeout: 3 * time.Second, Control: setSocketMarkControl(mark)}
					client, err := dialer.Dial(tcpNet, directAddr.String())
					if err != nil {
						t.Fatalf("intercepted TCP dial (mark=%#x): %v", mark, err)
					}
					_ = proxyTCP.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
					server, err := proxyTCP.Accept()
					if err != nil {
						_ = client.Close()
						t.Fatalf("proxy server did not receive intercepted TCP (mark=%#x): %v", mark, err)
					}
					orig, err := backend.TakeOriginal(core.ProtocolTCP, server.LocalAddr().(*net.TCPAddr).AddrPort())
					if err != nil || orig.Destination != directAddr {
						t.Fatalf("TakeOriginal TCP (mark=%#x) = %+v, err=%v; want %v", mark, orig, err, directAddr)
					}
					_ = client.Close()
					_ = server.Close()
				}
				return
			}

			// UDP tests: both unconnected (sendmsg) and connected (connect+sendmsg).
			for _, connected := range []bool{false, true} {
				// 1) Matching Tailscale marks: bypassed -> reaches directUDP directly.
				for _, mark := range []uint32{0x80000, 0x1080001} {
					var client *net.UDPConn
					if connected {
						dialer := net.Dialer{Timeout: 3 * time.Second, Control: setSocketMarkControl(mark)}
						c, err := dialer.Dial(udpNet, directAddr.String())
						if err != nil {
							t.Fatalf("bypassed connected UDP dial (mark=%#x): %v", mark, err)
						}
						client = c.(*net.UDPConn)
					} else {
						lc := net.ListenConfig{Control: setSocketMarkControl(mark)}
						pc, err := lc.ListenPacket(context.Background(), udpNet, ":0")
						if err != nil {
							t.Fatalf("bypassed unconnected UDP listen (mark=%#x): %v", mark, err)
						}
						client = pc.(*net.UDPConn)
					}
					_ = client.SetDeadline(time.Now().Add(3 * time.Second))
					_ = directUDP.SetDeadline(time.Now().Add(3 * time.Second))
					if connected {
						_, err = client.Write([]byte("bypass-udp"))
					} else {
						_, err = client.WriteToUDP([]byte("bypass-udp"), net.UDPAddrFromAddrPort(directAddr))
					}
					if err != nil {
						_ = client.Close()
						t.Fatalf("bypassed UDP send (connected=%v mark=%#x): %v", connected, mark, err)
					}
					buf := make([]byte, 128)
					n, from, err := directUDP.ReadFromUDP(buf)
					if err != nil {
						_ = client.Close()
						t.Fatalf("direct UDP server missed bypassed packet (connected=%v mark=%#x): %v", connected, mark, err)
					}
					if string(buf[:n]) != "bypass-udp" {
						t.Fatalf("direct UDP payload = %q", buf[:n])
					}
					if _, err = directUDP.WriteToUDP([]byte("direct-reply"), from); err != nil {
						t.Fatal(err)
					}
					n, replyFrom, err := client.ReadFromUDP(buf)
					if err != nil || string(buf[:n]) != "direct-reply" || replyFrom.AddrPort() != directAddr {
						t.Fatalf("bypassed UDP reply = %q from %v, err=%v; want %v", buf[:n], replyFrom, err, directAddr)
					}
					_ = client.Close()
				}

				// 2) Non-matching mark (0x40000) and unmarked (0): intercepted -> reaches proxyUDP,
				// and proxy reply from token address is restored by recvmsg to directAddr.
				for _, mark := range []uint32{0x0, 0x40000} {
					var client *net.UDPConn
					if connected {
						dialer := net.Dialer{Timeout: 3 * time.Second, Control: setSocketMarkControl(mark)}
						c, err := dialer.Dial(udpNet, directAddr.String())
						if err != nil {
							t.Fatalf("intercepted connected UDP dial (mark=%#x): %v", mark, err)
						}
						client = c.(*net.UDPConn)
					} else {
						lc := net.ListenConfig{Control: setSocketMarkControl(mark)}
						pc, err := lc.ListenPacket(context.Background(), udpNet, ":0")
						if err != nil {
							t.Fatalf("intercepted unconnected UDP listen (mark=%#x): %v", mark, err)
						}
						client = pc.(*net.UDPConn)
					}
					_ = client.SetDeadline(time.Now().Add(3 * time.Second))
					_ = proxyUDP.SetDeadline(time.Now().Add(3 * time.Second))
					if connected {
						_, err = client.Write([]byte("proxy-udp"))
					} else {
						_, err = client.WriteToUDP([]byte("proxy-udp"), net.UDPAddrFromAddrPort(directAddr))
					}
					if err != nil {
						_ = client.Close()
						t.Fatalf("intercepted UDP send (connected=%v mark=%#x): %v", connected, mark, err)
					}
					buf := make([]byte, 128)
					control := make([]byte, 128)
					var token netip.AddrPort
					var clientAddr *net.UDPAddr
					n, controlN, _, source, err := proxyUDP.ReadMsgUDP(buf, control)
					if err != nil {
						_ = client.Close()
						t.Fatalf("proxy UDP read (connected=%v mark=%#x): %v", connected, mark, err)
					}
					if string(buf[:n]) != "proxy-udp" {
						t.Fatalf("proxy UDP payload = %q", buf[:n])
					}
					if v6 {
						var message ipv6.ControlMessage
						err = message.Parse(control[:controlN])
						if err != nil {
							t.Fatalf("parse proxy UDP6 control message: %v", err)
						}
						if len(message.Dst) == 0 {
							t.Fatal("proxy UDP6 packet is missing destination control message")
						}
						dstAddr, ok := netip.AddrFromSlice(message.Dst)
						if !ok || !redirectPrefix.Contains(dstAddr) {
							t.Fatalf("proxy UDP6 destination control message = %v, want token in %v", message.Dst, redirectPrefix)
						}
						token = netip.AddrPortFrom(dstAddr, proxyPort)
						clientAddr = source
					} else {
						var message ipv4.ControlMessage
						err = message.Parse(control[:controlN])
						if err != nil {
							t.Fatalf("parse proxy UDP4 control message: %v", err)
						}
						if len(message.Dst) == 0 {
							t.Fatal("proxy UDP4 packet is missing destination control message")
						}
						dstAddr, ok := netip.AddrFromSlice(message.Dst)
						if !ok || !redirectPrefix.Contains(dstAddr) {
							t.Fatalf("proxy UDP4 destination control message = %v, want token in %v", message.Dst, redirectPrefix)
						}
						token = netip.AddrPortFrom(dstAddr.Unmap(), proxyPort)
						clientAddr = source
					}
					orig, err := backend.LookupOriginal(core.ProtocolUDP, token)
					if err != nil || orig.Destination != directAddr {
						t.Fatalf("LookupOriginal UDP (connected=%v mark=%#x) = %+v, err=%v; want %v", connected, mark, orig, err, directAddr)
					}
					// Reply from the token address on the existing transparent listener.
					// This avoids binding a second socket to its wildcard port.
					if v6 {
						_, err = ipv6.NewPacketConn(proxyUDP).WriteTo([]byte("proxy-reply"), &ipv6.ControlMessage{
							Src: net.IP(token.Addr().AsSlice()),
						}, clientAddr)
					} else {
						_, err = ipv4.NewPacketConn(proxyUDP).WriteTo([]byte("proxy-reply"), &ipv4.ControlMessage{
							Src: net.IP(token.Addr().AsSlice()),
						}, clientAddr)
					}
					if err != nil {
						t.Fatalf("proxy UDP reply from token %v to %v: %v", token, clientAddr, err)
					}
					n, replyFrom, err := client.ReadFromUDP(buf)
					if err != nil || string(buf[:n]) != "proxy-reply" || replyFrom.AddrPort() != directAddr {
						t.Fatalf("intercepted UDP recvmsg restore (connected=%v mark=%#x) = %q from %v, err=%v; want %v", connected, mark, buf[:n], replyFrom, err, directAddr)
					}
					_ = client.Close()
				}
			}
		})
	}
}
