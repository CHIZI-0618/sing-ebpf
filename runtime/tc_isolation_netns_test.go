//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

func isolatedTestListenConfig(ipv6 bool) net.ListenConfig {
	return net.ListenConfig{Control: func(network, address string, raw syscall.RawConn) error {
		var setErr error
		err := raw.Control(func(fd uintptr) {
			level, option := unix.SOL_IP, unix.IP_TRANSPARENT
			if ipv6 {
				level, option = unix.SOL_IPV6, unix.IPV6_TRANSPARENT
			}
			setErr = unix.SetsockoptInt(int(fd), level, option, 1)
		})
		if err != nil {
			return err
		}
		return setErr
	}}
}

func TestTCIsolatedRoundTripIntegration(t *testing.T) {
	for _, rawIP := range []bool{false, true} {
		for _, shared := range []bool{false, true} {
			if rawIP && shared {
				continue
			}
			for _, ipv6 := range []bool{false, true} {
				// A plain TCP listener is placed in the SOCKMAP; an MPTCP
				// listener cannot be and is found by port instead.
				for _, mptcp := range []bool{false, true} {
					t.Run(fmt.Sprintf("raw_ip=%v/shared=%v/ipv6=%v/mptcp=%v", rawIP, shared, ipv6, mptcp), func(t *testing.T) {
						testTCIsolatedRoundTrip(t, rawIP, shared, ipv6, false, false, mptcp)
					})
				}
			}
		}
	}
}

func TestTCIsolatedExistingSNATIntegration(t *testing.T) {
	testTCIsolatedRoundTrip(t, false, true, false, true, false, true)
}

func TestTCIsolatedListenerPortCollisionIntegration(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		t.Run(fmt.Sprint(ipv6), func(t *testing.T) {
			testTCIsolatedRoundTrip(t, false, true, ipv6, false, true, true)
		})
	}
}

func testTCIsolatedRoundTrip(t *testing.T, rawIP, shared, ipv6, seeded, listenerPortCollision, mptcp bool) {
	enterTestNetworkNamespace(t)
	var host, peer netlink.Link
	if rawIP {
		tun := &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: "sbiso0"}, Mode: netlink.TUNTAP_MODE_TUN, Flags: netlink.TUNTAP_DEFAULTS | netlink.TUNTAP_NO_PI, NonPersist: true, Queues: 1}
		if err := netlink.LinkAdd(tun); err != nil {
			t.Fatal(err)
		}
		for _, fd := range tun.Fds {
			defer fd.Close()
		}
		var err error
		host, err = netlink.LinkByName("sbiso0")
		if err != nil {
			t.Fatal(err)
		}
		if err = netlink.LinkSetUp(host); err != nil {
			t.Fatal(err)
		}
		peer = host
	} else {
		host, peer = createTestVethPair(t, "sbiso0", "sbiso1")
	}
	clientDo := func(block func() error) error { return block() }
	clientLink, gatewayMAC := host, peer.Attrs().HardwareAddr
	if shared {
		clientNS, err := NewTCNamespace()
		if err != nil {
			t.Fatal(err)
		}
		defer clientNS.Close()
		if err = netlink.LinkSetNsFd(peer, int(clientNS.handle)); err != nil {
			t.Fatal(err)
		}
		clientDo = clientNS.with
		if err = clientDo(func() error {
			var err error
			clientLink, err = netlink.LinkByName("sbiso1")
			if err != nil {
				return err
			}
			return netlink.LinkSetUp(clientLink)
		}); err != nil {
			t.Fatal(err)
		}
		gatewayMAC = host.Attrs().HardwareAddr
	}
	family, network, source, remote := unix.AF_INET, "4", "192.0.2.2/24", "203.0.113.10"
	if ipv6 {
		family, network, source, remote = unix.AF_INET6, "6", "fd00:1::2/64", "2001:db8:2::10"
	}
	address, _ := netlink.ParseAddr(source)
	address.Flags = unix.IFA_F_NODAD
	if err := clientDo(func() error { return netlink.AddrAdd(clientLink, address) }); err != nil {
		t.Fatal(err)
	}
	remoteIP := net.ParseIP(remote)
	bits := 128
	if !ipv6 {
		remoteIP = remoteIP.To4()
		bits = 32
	}
	route := netlink.Route{LinkIndex: clientLink.Attrs().Index, Family: family, Dst: &net.IPNet{IP: remoteIP, Mask: net.CIDRMask(bits, bits)}, Scope: netlink.SCOPE_LINK}
	if err := clientDo(func() error { return netlink.RouteAdd(&route) }); err != nil {
		t.Fatal(err)
	}
	if err := clientDo(func() error {
		if rawIP {
			return nil
		}
		return netlink.NeighSet(&netlink.Neigh{LinkIndex: clientLink.Attrs().Index, Family: family, IP: remoteIP, HardwareAddr: gatewayMAC, State: netlink.NUD_PERMANENT})
	}); err != nil {
		t.Fatal(err)
	}
	n, err := NewTCNamespace()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	config := isolatedTestListenConfig(ipv6)
	config.SetMultipathTCP(mptcp)
	var tcp net.Listener
	var udp net.PacketConn
	var port int
	err = n.with(func() error {
		var err error
		tcp, err = config.Listen(context.Background(), "tcp"+network, ":0")
		if err != nil {
			return err
		}
		port = tcp.Addr().(*net.TCPAddr).Port
		loopback := "127.0.0.1"
		if ipv6 {
			loopback = "::1"
		}
		udp, err = config.ListenPacket(context.Background(), "udp"+network, net.JoinHostPort(loopback, fmt.Sprint(port)))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	defer udp.Close()
	policy, err := commonEBPF.CompileActionPolicy(commonEBPF.ActionPolicy{Local: commonEBPF.ActionScope{Default: commonEBPF.DecisionIntercept}, Shared: commonEBPF.ActionScope{Default: commonEBPF.DecisionIntercept}})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := commonEBPF.PrepareTC(commonEBPF.TCConfig{ListenerPort: uint16(port), EnableLocal: !shared, EnableShared: shared, EnableIPv4: true, EnableLocalIPv6: ipv6 && !shared, EnableSharedIPv6: ipv6 && shared, EnableTCP: true, EnableUDP: true, Policy: policy, AssignmentCapacity: 64})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	sockmapBackend := backend.SelectionSnapshot().ListenerLookupMode == "sockmap"
	raw, _ := tcp.(*net.TCPListener).SyscallConn()
	var registerErr error
	var listenerProtocol int
	if err = raw.Control(func(fd uintptr) {
		listenerProtocol, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PROTOCOL)
		registerErr = backend.RegisterTCPListener(ipv6, int(fd))
	}); err != nil {
		t.Fatal(err)
	}
	t.Logf("TCP listener protocol=%d lookup=%s", listenerProtocol, backend.SelectionSnapshot().ListenerLookupMode)
	if mptcp && listenerProtocol != unix.IPPROTO_MPTCP {
		t.Skip("the kernel does not provide MPTCP listeners")
	}
	if registerErr != nil {
		t.Fatal(registerErr)
	}
	wantMode := "direct"
	if sockmapBackend && !mptcp {
		wantMode = "sockmap"
	}
	if mode := backend.SelectionSnapshot().ListenerLookupMode; mode != wantMode {
		t.Fatalf("listener lookup mode = %q, want %q", mode, wantMode)
	}
	udpRaw, err := udp.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err = udpRaw.Control(func(fd uintptr) {
		registerErr = backend.RegisterUDPListener(ipv6, int(fd))
	}); err != nil {
		t.Fatal(err)
	}
	if registerErr != nil {
		t.Fatal(registerErr)
	}
	skLookupReady := rawTCBackend(backend).UDPSKLookupReady()
	if shared {
		selectTransportClassifier(t, backend)
	}
	localInterface := host.Attrs().Name
	var sharedInterfaces []string
	if shared {
		localInterface = ""
		sharedInterfaces = []string{host.Attrs().Name}
	}
	d, err := startTCDataPlane(backend, ipv6, localInterface, sharedInterfaces, nil, false, 2, n)
	if d != nil {
		defer d.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	if skLookupReady && d.delivery.udpLookupMode != "sk_lookup" && d.delivery.udpLookupMode != "private_sk_lookup" {
		t.Logf("UDP SK_LOOKUP attach fell back to %s (%s)", d.delivery.udpLookupMode, d.delivery.udpLookupFallback)
	}
	checkRedirect := func() {
		t.Helper()
		state, present := d.TCDiagnostics().Selections["shared_redirect"]
		if present != shared || shared && !state.Verified {
			t.Fatalf("shared=%v redirect=%+v", shared, state)
		}
		if !shared {
			return
		}
		if mode := os.Getenv("SING_EBPF_TEST_NETKIT"); mode != "" {
			requireNetkitMode(t, d.delivery, mode)
			return
		}
		if d.delivery.deliverySelection.Selected == "netkit" && (state.Selected != "bpf_redirect" || len(state.FallbackAttempts) != 0) {
			t.Fatalf("unexpected netkit redirect: %+v", state)
		}
		switch os.Getenv("SING_EBPF_TEST_SHARED_REDIRECT") {
		case "peer", "gate", "udp_peer":
			if state.Selected != "bpf_redirect_peer" {
				t.Fatalf("expected peer redirect, got %+v", state)
			}
		case "ordinary":
			if state.Selected != "bpf_redirect" || state.FallbackReason != "redirect_peer_delivery_failed" || len(state.FallbackAttempts) != 1 {
				t.Fatalf("expected probe fallback, got %+v", state)
			}
		}
	}
	checkRedirect()
	var checkTransmit func(bool)
	if mode := transportTestMode(); shared && !ipv6 && (mode == "gate" || mode == "udp_peer") {
		checkTransmit = countTestTransmits(t, d.delivery)
	}
	if shared && (os.Getenv("SING_EBPF_TEST_SHARED_REDIRECT") == "peer" || os.Getenv("SING_EBPF_TEST_NETKIT") == "peer") {
		blockTestVethTransmit(t, d.delivery)
	}
	selection := d.delivery.deliverySelection.Selected
	t.Logf("isolated delivery_link=%s", selection)
	if want := os.Getenv("SING_EBPF_TEST_DELIVERY_LINK"); want != "" && selection != want {
		t.Fatalf("delivery selection=%+v, want %s", d.delivery.deliverySelection, want)
	}
	if want := os.Getenv("SING_EBPF_TEST_DELIVERY_HOOK"); want != "" && rawTCBackend(backend).PrivateLookupReady() && d.delivery.hookSelection.Selected != want {
		t.Fatalf("delivery hook=%+v, want %s", d.delivery.hookSelection, want)
	}
	t.Logf("delivery hook=%+v", d.delivery.hookSelection)
	if d.delivery.privateLookup != nil {
		resources := d.RuntimeResources()
		if resources.Error != nil {
			t.Fatal(resources.Error)
		}
		found := false
		for _, program := range resources.Programs {
			found = found || program.Name == "sb_private_lkup"
		}
		if !found {
			t.Fatal("native private lookup missing from owned resource diagnostics")
		}
	}
	t.Logf("UDP listener=%s sk_lookup_ready=%v delivery_mode=%s fallback=%s", backend.UDPListenerLookupMode(), skLookupReady, d.delivery.udpLookupMode, d.delivery.udpLookupFallback)
	if err = backend.Enable(); err != nil {
		t.Fatal(err)
	}
	endpoint := net.JoinHostPort(remote, "9681")
	if listenerPortCollision {
		endpoint = net.JoinHostPort(remote, fmt.Sprint(port))
	}
	// Occupy the same remote port in the host namespace. Only isolation
	// allows a transparent response socket to bind without SO_REUSEPORT.
	occupied, err := net.ListenPacket("udp"+network, ":9681")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	var client net.Conn
	err = clientDo(func() error {
		var err error
		client, err = net.DialTimeout("udp"+network, endpoint, 2*time.Second)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if seeded {
		if err = backend.Disable(); err != nil {
			t.Fatal(err)
		}
		seedIsolatedTestSNAT(t, host, client, remoteIP)
		if err = backend.Enable(); err != nil {
			t.Fatal(err)
		}
	}
	client.SetDeadline(time.Now().Add(3 * time.Second))
	udp.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = client.Write([]byte("udp request")); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 128)
	count, clientAddress, err := udp.ReadFrom(buffer)
	if err != nil {
		stats, _ := backend.Stats()
		t.Fatalf("UDP receive: %v; stats=%+v", err, stats)
	}
	if string(buffer[:count]) != "udp request" || clientAddress.String() != client.LocalAddr().String() {
		t.Fatalf("tuple/payload changed: %v %q", clientAddress, buffer[:count])
	}
	assignment, err := backend.LookupAssignment(commonEBPF.ProtocolUDP, netip.MustParseAddrPort(clientAddress.String()), netip.MustParseAddrPort(endpoint), 0, false)
	if err != nil || assignment.InterfaceIndex != uint32(host.Attrs().Index) {
		t.Fatalf("assignment=%+v err=%v", assignment, err)
	}
	if !shared && assignment.SocketCookie == 0 {
		t.Fatal("local UDP assignment lost its socket identity")
	}
	if shared && assignment.SocketCookie != 0 {
		t.Fatalf("shared UDP assignment has local socket cookie %d", assignment.SocketCookie)
	}
	var reply net.PacketConn
	err = n.with(func() error {
		var err error
		reply, err = config.ListenPacket(context.Background(), "udp"+network, endpoint)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer reply.Close()
	if _, err = reply.WriteTo([]byte("udp reply"), clientAddress); err != nil {
		t.Fatal(err)
	}
	count, err = client.Read(buffer)
	if err != nil || string(buffer[:count]) != "udp reply" {
		t.Fatalf("UDP reply: %q %v", buffer[:count], err)
	}
	// The reply route must fragment in the private IP stack, not emit an
	// oversized Ethernet frame at the host's TC redirect. Includes IPv6 tails.
	largeReply := bytes.Repeat([]byte("large-udp-reply"), 600)
	rawReply, err := reply.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var fragmentErr error
	if err = rawReply.Control(func(fd uintptr) {
		level, option := unix.SOL_IP, unix.IP_MTU_DISCOVER
		if ipv6 {
			level, option = unix.SOL_IPV6, unix.IPV6_MTU_DISCOVER
		}
		fragmentErr = unix.SetsockoptInt(int(fd), level, option, unix.IP_PMTUDISC_DONT)
	}); err != nil || fragmentErr != nil {
		t.Fatalf("enable reply fragmentation: %v %v", err, fragmentErr)
	}
	if _, err = reply.WriteTo(largeReply, clientAddress); err != nil {
		t.Fatal(err)
	}
	largeBuffer := make([]byte, len(largeReply)+1)
	if count, err = client.Read(largeBuffer); err != nil || !bytes.Equal(largeReply, largeBuffer[:count]) {
		stats, _ := backend.Stats()
		t.Fatalf("large UDP reply: bytes=%d err=%v stats=%+v", count, err, stats)
	}
	if checkTransmit != nil {
		checkTransmit(transportTestMode() == "gate")
	}
	// TCP's setup metadata is consumed on accept when the map supports it;
	// otherwise bounded maintenance owns it. Its return record must survive.
	var tcpClient net.Conn
	err = clientDo(func() error {
		var err error
		tcpClient, err = net.DialTimeout("tcp"+network, endpoint, 3*time.Second)
		return err
	})
	if err != nil {
		stats, _ := backend.Stats()
		t.Fatalf("TCP dial: %v; stats=%+v", err, stats)
	}
	defer tcpClient.Close()
	tcp.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
	accepted, err := tcp.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	if checkTransmit != nil {
		checkTransmit(true)
	}
	if accepted.LocalAddr().String() != endpoint || accepted.RemoteAddr().String() != tcpClient.LocalAddr().String() {
		t.Fatalf("TCP tuple changed: %v -> %v", accepted.RemoteAddr(), accepted.LocalAddr())
	}
	tcpAssignment, err := backend.LookupAssignment(commonEBPF.ProtocolTCP, netip.MustParseAddrPort(accepted.RemoteAddr().String()), netip.MustParseAddrPort(endpoint), 0, true)
	if err != nil {
		t.Fatal(err)
	}
	accepted.SetDeadline(time.Now().Add(3 * time.Second))
	tcpClient.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = accepted.Write([]byte("tcp reply")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(tcpClient, buffer[:9]); err != nil || string(buffer[:9]) != "tcp reply" {
		t.Fatalf("TCP reply %q: %v", buffer[:9], err)
	}
	// Only connection setup records a TCP assignment, so the established
	// segments that follow its consumption must not recreate it.
	if _, err = tcpClient.Write([]byte("tcp request")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(accepted, buffer[:11]); err != nil || string(buffer[:11]) != "tcp request" {
		t.Fatalf("TCP request %q: %v", buffer[:11], err)
	}
	assignment, err = backend.LookupAssignment(commonEBPF.ProtocolTCP, netip.MustParseAddrPort(accepted.RemoteAddr().String()), netip.MustParseAddrPort(endpoint), 0, false)
	switch selection := backend.SelectionSnapshot().Selections["tcp_assignment_consume"]; selection.Selected {
	case "lookup_and_delete":
		if !errors.Is(err, unix.ENOENT) {
			t.Fatalf("established TCP segments recreated the consumed assignment: %+v err=%v", assignment, err)
		}
	case "lookup_only":
		if err != nil || assignment != tcpAssignment {
			t.Fatalf("established TCP segments changed retained metadata: before=%+v after=%+v err=%v", tcpAssignment, assignment, err)
		}
	default:
		t.Fatalf("TCP consume command was not verified: %+v", selection)
	}
	// The listener side closing first must not leave a TIME_WAIT socket for
	// the tuple. A client reusing it would send a SYN that the delivery lookup
	// assigns to that socket, and the kernel only recycles TIME_WAIT for a
	// listener on the original destination port, which the transparent
	// listener is not; under load the client then waits for its one-second
	// SYN retransmission.
	reusedAddress := tcpClient.LocalAddr().(*net.TCPAddr)
	accepted.Close()
	if _, err = tcpClient.Read(buffer); err != io.EOF {
		t.Fatalf("TCP close: %v", err)
	}
	tcpClient.Close()
	time.Sleep(50 * time.Millisecond)
	if count := isolatedTimeWaitSockets(t, n, reusedAddress.Port); count != 0 {
		t.Fatalf("%d TIME_WAIT sockets remain for %v in the namespace", count, reusedAddress)
	}
	var reused net.Conn
	err = clientDo(func() error {
		dialer := net.Dialer{Timeout: 3 * time.Second, LocalAddr: reusedAddress, Control: func(_, _ string, raw syscall.RawConn) error {
			var setErr error
			if err := raw.Control(func(fd uintptr) {
				setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
			}); err != nil {
				return err
			}
			return setErr
		}}
		var err error
		reused, err = dialer.Dial("tcp"+network, endpoint)
		return err
	})
	if err != nil {
		t.Fatalf("TCP dial reusing %v: %v", reusedAddress, err)
	}
	defer reused.Close()
	tcp.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
	acceptedAgain, err := tcp.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer acceptedAgain.Close()
	if acceptedAgain.RemoteAddr().String() != reusedAddress.String() {
		t.Fatalf("reused TCP tuple changed: %v", acceptedAgain.RemoteAddr())
	}
	if _, err = backend.LookupAssignment(commonEBPF.ProtocolTCP, netip.MustParseAddrPort(acceptedAgain.RemoteAddr().String()), netip.MustParseAddrPort(endpoint), 0, true); err != nil {
		t.Fatal(err)
	}
	checkRedirect()
	if healthy, err := d.healthCheck(localInterface, sharedInterfaces, nil); err != nil || !healthy {
		t.Fatalf("health=%v err=%v", healthy, err)
	}
	for _, fault := range []string{"mtu", "return_filter", "delivery_filter", "delivery_mac", "time_wait", "generation", "veth"} {
		switch fault {
		case "time_wait":
			err = n.with(func() error {
				_, err := setTCSysctl(tcNamespaceTimeWaitPath, "4096")
				return err
			})
		case "mtu":
			err = netlink.LinkSetMTU(host, 1280)
		case "generation":
			// Model a caller advancing the backend directly. The watchdog must
			// replace a revoked private gate instead of declaring it healthy.
			if d.delivery.privateLookup == nil {
				continue
			}
			err = backend.SetNetworkGeneration(d.delivery.privateGeneration + 1)
			if err == nil {
				// The old, still-attached gate must reject a new-generation
				// packet before the watchdog replaces the delivery pair.
				if _, err = client.Write([]byte("revoked-entry")); err != nil {
					t.Fatal(err)
				}
				udp.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				if _, _, readErr := udp.ReadFrom(make([]byte, 64)); readErr == nil {
					t.Fatal("retired private entry delivered a packet")
				} else if timeout, ok := readErr.(net.Error); !ok || !timeout.Timeout() {
					t.Fatal(readErr)
				}
				udp.SetReadDeadline(time.Time{})
			}
		case "return_filter":
			if d.delivery.returnHook != nil {
				err = d.delivery.returnHook.Close()
			} else {
				err = netlink.FilterDel(d.delivery.returnFilter)
			}
		case "delivery_filter":
			if d.delivery.deliveryHook != nil {
				err = d.delivery.deliveryHook.Close()
			} else {
				err = n.with(func() error { return netlink.FilterDel(d.delivery.filter) })
			}
		case "delivery_mac":
			// The backend must follow a changed private-end address, or every
			// redirected frame is dropped as PACKET_OTHERHOST.
			err = n.with(func() error {
				return netlink.LinkSetHardwareAddr(d.delivery.delivery, net.HardwareAddr{0x02, 0x5b, 0x00, 0x00, 0x00, 0x01})
			})
		case "veth":
			err = netlink.LinkDel(d.delivery.redirect)
		}
		if err != nil {
			t.Fatal(err)
		}
		if healthy, err := d.healthCheck(localInterface, sharedInterfaces, nil); err != nil || healthy {
			t.Fatalf("%s not detected: health=%v err=%v", fault, healthy, err)
		}
		if changed, err := d.repairInfrastructure(); err != nil || !changed {
			t.Fatalf("%s not repaired: changed=%v err=%v", fault, changed, err)
		}
		if want := os.Getenv("SING_EBPF_TEST_DELIVERY_LINK"); want != "" && d.delivery.deliverySelection.Selected != want {
			t.Fatalf("%s changed delivery backend: %+v, want %s", fault, d.delivery.deliverySelection, want)
		}
		checkRedirect()
		if healthy, err := d.healthCheck(localInterface, sharedInterfaces, nil); err != nil || !healthy {
			t.Fatalf("%s unhealthy after repair: %v", fault, err)
		}
		client.SetDeadline(time.Now().Add(3 * time.Second))
		udp.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err = client.Write([]byte(fault)); err != nil {
			t.Fatal(err)
		}
		count, clientAddress, err = udp.ReadFrom(buffer)
		if err != nil || string(buffer[:count]) != fault {
			t.Fatalf("%s receive: %q %v", fault, buffer[:count], err)
		}
		if _, err = reply.WriteTo(buffer[:count], clientAddress); err != nil {
			t.Fatal(err)
		}
		count, err = client.Read(buffer)
		if err != nil || string(buffer[:count]) != fault {
			t.Fatalf("%s return: %q %v", fault, buffer[:count], err)
		}
		if _, err = reply.WriteTo(largeReply, clientAddress); err != nil {
			t.Fatal(err)
		}
		if count, err = client.Read(largeBuffer); err != nil || !bytes.Equal(largeReply, largeBuffer[:count]) {
			t.Fatalf("%s large UDP return: bytes=%d err=%v", fault, count, err)
		}
	}
	if stats, err := backend.Stats(); err != nil || stats.ReturnFlowMissing|stats.ReturnGenerationMismatch|stats.ReturnFragmentMissing|stats.ReturnFragmentExpired != 0 || stats.ReturnUpdateFailures != 0 || stats.ReturnConflicts != 0 {
		t.Fatalf("return stats=%+v err=%v", stats, err)
	}
	if err = d.Close(); err != nil || !d.IsClosed() {
		t.Fatalf("runtime cleanup: closed=%v err=%v", d.IsClosed(), err)
	}
	if left := deliveryPairLeftBehind(t); len(left) != 0 {
		t.Fatalf("leaked host links: %v", left)
	}
}

// Only invoked after enterTestNetworkNamespace. The old conntrack entry and
// SNAT rule remain installed throughout the round-trip and recovery tests.
func seedIsolatedTestSNAT(t *testing.T, host netlink.Link, client net.Conn, remote net.IP) {
	t.Helper()
	iptables, err := exec.LookPath("iptables")
	if err != nil {
		t.Skip("SNAT integration needs iptables")
	}
	address, _ := netlink.ParseAddr("192.0.2.1/24")
	if err = netlink.AddrAdd(host, address); err != nil {
		t.Fatal(err)
	}
	wan := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "sbnatwan"}}
	if err = netlink.LinkAdd(wan); err != nil {
		t.Fatal(err)
	}
	if err = netlink.LinkSetUp(wan); err != nil {
		t.Fatal(err)
	}
	address, _ = netlink.ParseAddr("198.51.100.1/24")
	if err = netlink.AddrAdd(wan, address); err != nil {
		t.Fatal(err)
	}
	if err = netlink.RouteAdd(&netlink.Route{LinkIndex: wan.Attrs().Index, Dst: &net.IPNet{IP: remote, Mask: net.CIDRMask(32, 32)}}); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"all", host.Attrs().Name, wan.Attrs().Name} {
		if _, err = setTCSysctl(tcInterfaceSysctlPath(name, "rp_filter"), "0"); err != nil {
			t.Fatal(err)
		}
	}
	if output, err := exec.Command(iptables, "-t", "nat", "-A", "POSTROUTING", "-o", "sbnatwan", "-p", "udp", "-j", "SNAT", "--to-source", "198.51.100.1:18094").CombinedOutput(); err != nil {
		t.Fatalf("SNAT setup: %v: %s", err, output)
	}
	if _, err = client.Write([]byte("seed NAT before interception")); err != nil {
		t.Fatal(err)
	}
	local := client.LocalAddr().(*net.UDPAddr)
	for attempt := 0; attempt < 100; attempt++ {
		flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, netlink.InetFamily(unix.AF_INET))
		if err != nil {
			t.Fatal(err)
		}
		for _, flow := range flows {
			if flow.Forward.SrcIP.Equal(local.IP) && int(flow.Forward.SrcPort) == local.Port && flow.Forward.DstPort == 9681 {
				if flow.Reverse.DstIP.String() != "198.51.100.1" || flow.Reverse.DstPort != 18094 {
					t.Fatalf("not SNAT: %s", flow)
				}
				t.Logf("existing SNAT kept: %s", flow)
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("SNAT state was not established")
}

// isolatedTimeWaitSockets counts TIME_WAIT TCP sockets in the namespace whose
// remote port is clientPort.
func isolatedTimeWaitSockets(t *testing.T, n *TCNamespace, clientPort int) int {
	t.Helper()
	count := 0
	err := n.with(func() error {
		for _, table := range []string{"/proc/thread-self/net/tcp", "/proc/thread-self/net/tcp6"} {
			content, err := os.ReadFile(table)
			if err != nil {
				return err
			}
			for _, line := range strings.Split(string(content), "\n")[1:] {
				fields := strings.Fields(line)
				if len(fields) < 4 || fields[3] != "06" {
					continue
				}
				remote := fields[2]
				if port, err := strconv.ParseUint(remote[strings.LastIndexByte(remote, ':')+1:], 16, 16); err == nil && int(port) == clientPort {
					count++
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return count
}

func TestTCIsolatedTCPOnlyOmitsUDPDeliveryDiagnosticsIntegration(t *testing.T) {
	enterTestNetworkNamespace(t)
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "sbtcp0"},
		PeerName:  "sbtcp1",
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = netlink.LinkDel(veth) }()
	host, err := netlink.LinkByName("sbtcp0")
	if err != nil {
		t.Fatal(err)
	}
	if err = netlink.LinkSetUp(host); err != nil {
		t.Fatal(err)
	}
	n, err := NewTCNamespace()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	config := isolatedTestListenConfig(false)
	var tcp net.Listener
	var port int
	err = n.with(func() error {
		var listenErr error
		tcp, listenErr = config.Listen(context.Background(), "tcp4", ":0")
		if listenErr != nil {
			return listenErr
		}
		port = tcp.Addr().(*net.TCPAddr).Port
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	policy, err := commonEBPF.CompileActionPolicy(commonEBPF.ActionPolicy{
		Local: commonEBPF.ActionScope{Default: commonEBPF.DecisionIntercept},
	})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := commonEBPF.PrepareTC(commonEBPF.TCConfig{
		ListenerPort:       uint16(port),
		EnableLocal:        true,
		EnableIPv4:         true,
		EnableTCP:          true,
		EnableUDP:          false,
		Policy:             policy,
		AssignmentCapacity: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	raw, _ := tcp.(*net.TCPListener).SyscallConn()
	var registerErr error
	if err = raw.Control(func(fd uintptr) {
		registerErr = backend.RegisterTCPListener(false, int(fd))
	}); err != nil {
		t.Fatal(err)
	}
	if registerErr != nil {
		t.Fatal(registerErr)
	}
	if mode := backend.UDPListenerLookupMode(); mode != "" {
		t.Fatalf("TCP-only backend UDPListenerLookupMode = %q, want empty", mode)
	}
	d, err := startTCDataPlane(backend, false, host.Attrs().Name, nil, nil, false, 2, n)
	if d != nil {
		defer d.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	diagnostics := d.TCDiagnostics()
	if diagnostics.UDPListenerLookupMode != "" {
		t.Fatalf("TCP-only TCDiagnostics UDPListenerLookupMode = %q, want empty", diagnostics.UDPListenerLookupMode)
	}
	for _, key := range []string{"udp_delivery", "udp_listener", "udp_sk_lookup"} {
		if selection, ok := diagnostics.Selections[key]; ok {
			t.Fatalf("TCP-only TCDiagnostics unexpectedly reported %s: %+v", key, selection)
		}
	}
}
