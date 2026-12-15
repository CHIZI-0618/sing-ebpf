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

func readSocketNamespaceCookie(conn syscall.Conn) (uint64, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cookie uint64
	var optionErr error
	if err = raw.Control(func(fd uintptr) {
		cookie, optionErr = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	}); err != nil {
		return 0, err
	}
	if optionErr != nil {
		return 0, optionErr
	}
	if cookie == 0 {
		return 0, fmt.Errorf("SO_NETNS_COOKIE returned zero")
	}
	return cookie, nil
}

func assertCgroupNetnsResourcesReleased(t *testing.T, resources core.RuntimeResources) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var remaining []string
		for _, programInfo := range resources.Programs {
			program, err := CiliumEBPF.NewProgramFromID(programInfo.ID)
			if err == nil {
				_ = program.Close()
				remaining = append(remaining, fmt.Sprintf("program %d", programInfo.ID))
			} else if !errors.Is(err, unix.ENOENT) {
				t.Errorf("inspect program %d: %v", programInfo.ID, err)
			}
		}
		for _, mapInfo := range resources.Maps {
			m, err := CiliumEBPF.NewMapFromID(mapInfo.ID)
			if err == nil {
				_ = m.Close()
				remaining = append(remaining, fmt.Sprintf("map %d", mapInfo.ID))
			} else if !errors.Is(err, unix.ENOENT) {
				t.Errorf("inspect map %d: %v", mapInfo.ID, err)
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
	// Exercise real inter-namespace traffic instead of routing a global IPv6
	// address through loopback, which some kernels can drop intermittently.
	clientNS := startTestNetworkNamespaceWorker(t)
	serverNS := startTestNetworkNamespaceWorker(t)
	clientAddress, serverAddress, network, family := "203.0.113.10/24", "203.0.113.11/24", "4", unix.AF_INET
	if v6 {
		clientAddress, serverAddress, network, family = "2001:db8:2::10/64", "2001:db8:2::11/64", "6", unix.AF_INET6
	}
	clientIP := netip.MustParsePrefix(clientAddress).Addr()
	serverIP := netip.MustParsePrefix(serverAddress).Addr()
	var clientMAC, serverMAC net.HardwareAddr
	clientNS.run(t, func() error {
		childCgroup, err := os.ReadFile("/proc/thread-self/cgroup")
		if err != nil {
			return err
		}
		if string(childCgroup) != string(parentCgroup) {
			return fmt.Errorf("foreign namespace cgroup %q differs from parent %q", childCgroup, parentCgroup)
		}
		pair := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "sbns-client"}, PeerName: "sbns-server"}
		if err = netlink.LinkAdd(pair); err != nil {
			return err
		}
		client, err := netlink.LinkByName("sbns-client")
		if err != nil {
			return err
		}
		peer, err := netlink.LinkByName("sbns-server")
		if err != nil {
			return err
		}
		clientMAC = append(net.HardwareAddr(nil), client.Attrs().HardwareAddr...)
		serverMAC = append(net.HardwareAddr(nil), peer.Attrs().HardwareAddr...)
		if err = netlink.LinkSetNsFd(peer, int(serverNS.namespace.Fd())); err != nil {
			return err
		}
		if err = netlink.LinkSetUp(client); err != nil {
			return err
		}
		local, err := netlink.ParseAddr(clientAddress)
		if err != nil {
			return err
		}
		local.Flags |= unix.IFA_F_NODAD
		if err = netlink.AddrAdd(client, local); err != nil {
			return err
		}
		return netlink.NeighSet(&netlink.Neigh{LinkIndex: client.Attrs().Index, Family: family, IP: net.IP(serverIP.AsSlice()), HardwareAddr: serverMAC, State: netlink.NUD_PERMANENT})
	})
	var listener *net.TCPListener
	var server *net.UDPConn
	serverNS.run(t, func() error {
		cgroup, err := os.ReadFile("/proc/thread-self/cgroup")
		if err != nil {
			return err
		}
		if string(cgroup) != string(parentCgroup) {
			return fmt.Errorf("server namespace cgroup %q differs from parent %q", cgroup, parentCgroup)
		}
		peer, err := netlink.LinkByName("sbns-server")
		if err != nil {
			return err
		}
		if err = netlink.LinkSetUp(peer); err != nil {
			return err
		}
		address, err := netlink.ParseAddr(serverAddress)
		if err != nil {
			return err
		}
		address.Flags |= unix.IFA_F_NODAD
		if err = netlink.AddrAdd(peer, address); err != nil {
			return err
		}
		if err = netlink.NeighSet(&netlink.Neigh{LinkIndex: peer.Attrs().Index, Family: family, IP: net.IP(clientIP.AsSlice()), HardwareAddr: clientMAC, State: netlink.NUD_PERMANENT}); err != nil {
			return err
		}
		if udp {
			server, err = net.ListenUDP("udp"+network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(serverIP, 0)))
		} else {
			listener, err = net.ListenTCP("tcp"+network, net.TCPAddrFromAddrPort(netip.AddrPortFrom(serverIP, 0)))
		}
		return err
	})
	t.Cleanup(func() {
		if listener != nil {
			_ = listener.Close()
		}
		if server != nil {
			_ = server.Close()
		}
	})
	// The first endpoint is opened while its peer is down. Its transmit
	// qdisc is activated later by linkwatch, so successful LinkSetUp calls
	// alone do not guarantee that the first UDP datagram can leave it.
	// TCP retransmission hid this fixture race. Observe both operational
	// transitions before sending, without retrying any test datagrams.
	clientNS.run(t, func() error { return waitForeignLinkUp("sbns-client") })
	serverNS.run(t, func() error { return waitForeignLinkUp("sbns-server") })
	clientNS.run(t, func() error {
		if udp {
			err := exchangeForeignUDP(server, network)
			if err != nil {
				logForeignUDPStats(t)
				serverNS.run(t, func() error { logForeignUDPStats(t); return nil })
			}
			return err
		}
		return exchangeForeignTCP(listener, network)
	})
}

func waitForeignLinkUp(name string) error {
	deadline := time.Now().Add(3 * time.Second)
	for {
		link, err := netlink.LinkByName(name)
		if err != nil {
			return err
		}
		if link.Attrs().OperState == netlink.OperUp {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s operational state = %s, want up", name, link.Attrs().OperState)
		}
		time.Sleep(time.Millisecond)
	}
}

func logForeignUDPStats(t *testing.T) {
	t.Helper()
	namespace, _ := os.Readlink("/proc/thread-self/ns/net")
	for _, path := range []string{"/proc/thread-self/net/snmp", "/proc/thread-self/net/snmp6", "/proc/thread-self/net/udp6", "/proc/thread-self/net/if_inet6", "/proc/thread-self/net/ipv6_route"} {
		data, err := os.ReadFile(path)
		t.Logf("namespace %s %s: %s (%v)", namespace, path, data, err)
	}
	links, linkErr := netlink.LinkList()
	for _, link := range links {
		t.Logf("namespace %s link %+v", namespace, link.Attrs())
		if stats := link.Attrs().Statistics; stats != nil {
			t.Logf("namespace %s link %s statistics %+v", namespace, link.Attrs().Name, *stats)
		}
	}
	neighbors, neighborErr := netlink.NeighList(0, unix.AF_INET6)
	t.Logf("namespace %s neighbors %+v (%v, %v)", namespace, neighbors, linkErr, neighborErr)
}

func TestForeignNamespaceUDPRoundTripWithoutHooks(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		t.Run(fmt.Sprint(v6), func(t *testing.T) {
			compatibilityNamespace(t)
			testCgroupForeignNamespaceRoundTrip(t, true, v6)
		})
	}
}

func exchangeForeignTCP(listener *net.TCPListener, network string) error {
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

func exchangeForeignUDP(server *net.UDPConn, network string) error {
	_ = server.SetDeadline(time.Now().Add(3 * time.Second))
	destination := server.LocalAddr().(*net.UDPAddr)
	for _, connected := range []bool{false, true} {
		var client *net.UDPConn
		var err error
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
		if err != nil {
			_ = client.Close()
			return fmt.Errorf("UDP request connected=%v client=%s server=%s: %w", connected, client.LocalAddr(), destination, err)
		}
		if err == nil && string(buffer[:n]) != "netns UDP" {
			err = fmt.Errorf("UDP request = %q", buffer[:n])
		}
		if err == nil {
			_, err = server.WriteToUDP(buffer[:n], from)
		}
		if err == nil {
			n, from, err = client.ReadFromUDP(buffer)
			if err != nil {
				err = fmt.Errorf("UDP response connected=%v client=%s server=%s: %w", connected, client.LocalAddr(), destination, err)
			}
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
