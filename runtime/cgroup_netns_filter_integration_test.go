//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	core "github.com/CHIZI-0618/sing-ebpf"
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

func checkCgroupNetnsCookie(t *testing.T, backend *core.CgroupBackend) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	want, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	if err != nil {
		t.Fatal(err)
	}
	if got := backend.NetworkNamespaceCookie(); got == 0 || got != want {
		t.Fatalf("backend netns cookie = %d, want socket's %d", got, want)
	}
}

func socketNamespaceCookie(t *testing.T, conn syscall.Conn) uint64 {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var cookie uint64
	var optionErr error
	if err = raw.Control(func(fd uintptr) {
		cookie, optionErr = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	}); err != nil {
		t.Fatal(err)
	}
	if optionErr != nil || cookie == 0 {
		t.Fatalf("listener cookie %d: %v", cookie, optionErr)
	}
	return cookie
}

func assertCgroupNetnsResourcesReleased(t *testing.T, resources core.RuntimeResources) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var remaining []string
		for _, id := range resources.Programs {
			program, err := CiliumEBPF.NewProgramFromID(id)
			if err == nil {
				_ = program.Close()
				remaining = append(remaining, fmt.Sprintf("program %d", id))
			} else if !errors.Is(err, unix.ENOENT) {
				t.Errorf("inspect program %d: %v", id, err)
			}
		}
		for _, id := range resources.Maps {
			m, err := CiliumEBPF.NewMapFromID(id)
			if err == nil {
				_ = m.Close()
				remaining = append(remaining, fmt.Sprintf("map %d", id))
			} else if !errors.Is(err, unix.ENOENT) {
				t.Errorf("inspect map %d: %v", id, err)
			}
		}
		if len(remaining) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("eBPF resources remained after close: %s", strings.Join(remaining, ", "))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func testCgroupForeignNamespaceRoundTrip(t *testing.T, udp, v6 bool) {
	t.Helper()
	parentCgroup, err := os.ReadFile("/proc/thread-self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	worker := startTestNetworkNamespaceWorker(t)
	worker.run(t, func() error {
		childCgroup, err := os.ReadFile("/proc/thread-self/cgroup")
		if err != nil {
			return err
		}
		if string(childCgroup) != string(parentCgroup) {
			return fmt.Errorf("foreign namespace cgroup %q differs from parent %q", childCgroup, parentCgroup)
		}
		lo, err := netlink.LinkByName("lo")
		if err != nil {
			return err
		}
		if err = netlink.LinkSetUp(lo); err != nil {
			return err
		}
		address, network := "203.0.113.11/32", "4"
		if v6 {
			address, network = "2001:db8:2::11/128", "6"
		}
		local, err := netlink.ParseAddr(address)
		if err != nil {
			return err
		}
		local.Flags |= unix.IFA_F_NODAD
		if err = netlink.AddrAdd(lo, local); err != nil {
			return err
		}
		destination := netip.MustParsePrefix(address).Addr()
		if udp {
			return exchangeForeignUDP(destination, network)
		}
		return exchangeForeignTCP(destination, network)
	})
}

func exchangeForeignTCP(address netip.Addr, network string) error {
	listener, err := net.ListenTCP("tcp"+network, net.TCPAddrFromAddrPort(netip.AddrPortFrom(address, 0)))
	if err != nil {
		return err
	}
	defer listener.Close()
	_ = listener.SetDeadline(time.Now().Add(3 * time.Second))
	// DialTCP creates the socket on this locked namespace worker's thread.
	client, err := net.DialTCP("tcp"+network, nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		return err
	}
	defer client.Close()
	server, err := listener.Accept()
	if err != nil {
		return err
	}
	defer server.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	_ = server.SetDeadline(time.Now().Add(3 * time.Second))
	for _, endpoints := range [][2]net.Conn{{client, server}, {server, client}} {
		if _, err = endpoints[0].Write([]byte("netns TCP")); err != nil {
			return err
		}
		buffer := make([]byte, len("netns TCP"))
		if _, err = io.ReadFull(endpoints[1], buffer); err != nil {
			return err
		}
		if string(buffer) != "netns TCP" {
			return fmt.Errorf("TCP payload = %q", buffer)
		}
	}
	return nil
}

func exchangeForeignUDP(address netip.Addr, network string) error {
	server, err := net.ListenUDP("udp"+network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, 0)))
	if err != nil {
		return err
	}
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(3 * time.Second))
	destination := server.LocalAddr().(*net.UDPAddr)
	for _, connected := range []bool{false, true} {
		var client *net.UDPConn
		if connected {
			client, err = net.DialUDP("udp"+network, nil, destination)
		} else {
			client, err = net.ListenUDP("udp"+network, nil)
		}
		if err != nil {
			return err
		}
		_ = client.SetDeadline(time.Now().Add(3 * time.Second))
		if connected {
			_, err = client.Write([]byte("netns UDP"))
		} else {
			_, err = client.WriteToUDP([]byte("netns UDP"), destination)
		}
		if err != nil {
			_ = client.Close()
			return err
		}
		buffer := make([]byte, 128)
		n, from, err := server.ReadFromUDP(buffer)
		if err == nil && string(buffer[:n]) != "netns UDP" {
			err = fmt.Errorf("UDP request = %q", buffer[:n])
		}
		if err == nil {
			_, err = server.WriteToUDP(buffer[:n], from)
		}
		if err == nil {
			n, from, err = client.ReadFromUDP(buffer)
		}
		if err == nil && (string(buffer[:n]) != "netns UDP" || from.AddrPort() != destination.AddrPort()) {
			err = fmt.Errorf("UDP response = %q from %v, want %v", buffer[:n], from, destination)
		}
		_ = client.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// A foreign UDP packet can have the exact source tuple of an active proxy
// token. recvmsg must not consult the host namespace's redirect map for it.
func testForeignUDPTokenCollision(t *testing.T, token netip.AddrPort) {
	t.Helper()
	worker := startTestNetworkNamespaceWorker(t)
	worker.run(t, func() error {
		lo, err := netlink.LinkByName("lo")
		if err != nil {
			return err
		}
		if err = netlink.LinkSetUp(lo); err != nil {
			return err
		}
		network, loopback := "udp4", netip.MustParseAddr("127.0.0.1")
		if token.Addr().Is6() {
			network, loopback = "udp6", netip.IPv6Loopback()
			address, err := netlink.ParseAddr(token.Addr().String() + "/128")
			if err != nil {
				return err
			}
			address.Flags |= unix.IFA_F_NODAD
			if err = netlink.AddrAdd(lo, address); err != nil {
				return err
			}
		}
		server, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(token))
		if err != nil {
			return err
		}
		defer server.Close()
		client, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
		if err != nil {
			return err
		}
		defer client.Close()
		_ = client.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err = server.WriteToUDP([]byte("token collision"), client.LocalAddr().(*net.UDPAddr)); err != nil {
			return err
		}
		buffer := make([]byte, 128)
		n, source, err := client.ReadFromUDP(buffer)
		if err != nil {
			return err
		}
		if string(buffer[:n]) != "token collision" || source.AddrPort() != token {
			return fmt.Errorf("foreign recvmsg returned %q from %v, want token %v", buffer[:n], source, token)
		}
		return nil
	})
}
