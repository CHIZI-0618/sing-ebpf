//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/sagernet/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

type udpStressFixture struct {
	backend  *commonEBPF.TCBackend
	n        *TCNamespace
	listener *net.UDPConn
	tcp      net.Listener
	reply    *net.UDPConn
	endpoint netip.AddrPort
	clientDo func(func() error) error
}

// setupUDPStress builds an isolated socket-assignment runtime with one UDP
// listener, a transparent reply socket bound to the remote endpoint, and a
// client namespace (shared) or the test namespace (local) as the source.
func setupUDPStress(t *testing.T, shared bool) *udpStressFixture {
	return setupTCStress(t, shared, false)
}

// Only enable the listener family the fixture registers. An unregistered
// IPv4 slot would force IPv6 away from private lookup.
func setupTCStress(t *testing.T, shared, ipv6 bool) *udpStressFixture {
	var err error
	var mode string
	if shared {
		mode = netkitTestMode(t)
		forceTestSharedRedirect(t, os.Getenv("SING_EBPF_TEST_SHARED_REDIRECT"))
	}
	enterTestNetworkNamespace(t)
	host, peer := createTestVethPair(t, "sbiso0", "sbiso1")
	// Worker goroutines run on other OS threads: enter this namespace there.
	testNamespace, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { testNamespace.Close() })
	clientDo := func(block func() error) error { return runTCNamespaceThread(testNamespace, block) }
	clientLink, gatewayMAC := host, peer.Attrs().HardwareAddr
	if shared {
		clientNS, err := NewTCNamespace()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { clientNS.Close() })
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
	family, network, local, remote, loopback := unix.AF_INET, "4", "192.0.2.2/24", "203.0.113.10", "127.0.0.1"
	if ipv6 {
		family, network, local, remote, loopback = unix.AF_INET6, "6", "fd00:1::2/64", "2001:db8:2::10", "::1"
	}
	address, _ := netlink.ParseAddr(local)
	address.Flags = unix.IFA_F_NODAD
	remoteAddr := netip.MustParseAddr(remote)
	remoteIP := net.IP(remoteAddr.AsSlice())
	if err = clientDo(func() error {
		if err := netlink.AddrAdd(clientLink, address); err != nil {
			return err
		}
		route := netlink.Route{LinkIndex: clientLink.Attrs().Index, Family: family, Dst: &net.IPNet{IP: remoteIP, Mask: net.CIDRMask(remoteAddr.BitLen(), remoteAddr.BitLen())}, Scope: netlink.SCOPE_LINK}
		if err := netlink.RouteAdd(&route); err != nil {
			return err
		}
		return netlink.NeighSet(&netlink.Neigh{LinkIndex: clientLink.Attrs().Index, Family: family, IP: remoteIP, HardwareAddr: gatewayMAC, State: netlink.NUD_PERMANENT})
	}); err != nil {
		t.Fatal(err)
	}
	n, err := NewTCNamespace()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	config := isolatedTestListenConfig(ipv6)
	// Go listens with MPTCP where the kernel has it. Such a listener cannot join
	// a SOCKMAP, which would silently select TCX instead of the netkit hook.
	config.SetMultipathTCP(false)
	var tcp net.Listener
	var listener *net.UDPConn
	var port int
	if err = n.with(func() error {
		var err error
		tcp, err = config.Listen(context.Background(), "tcp"+network, ":0")
		if err != nil {
			return err
		}
		port = tcp.Addr().(*net.TCPAddr).Port
		packet, err := config.ListenPacket(context.Background(), "udp"+network, net.JoinHostPort(loopback, fmt.Sprint(port)))
		if err != nil {
			return err
		}
		listener = packet.(*net.UDPConn)
		return listener.SetReadBuffer(8 << 20)
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close(); listener.Close() })
	policy, err := commonEBPF.CompileActionPolicy(commonEBPF.ActionPolicy{Local: commonEBPF.ActionScope{Default: commonEBPF.DecisionIntercept}, Shared: commonEBPF.ActionScope{Default: commonEBPF.DecisionIntercept}})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := commonEBPF.PrepareTC(commonEBPF.TCConfig{ListenerPort: uint16(port), EnableLocal: !shared, EnableShared: shared, EnableIPv4: !ipv6, EnableSharedIPv6: shared && ipv6, EnableLocalIPv6: !shared && ipv6, EnableTCP: true, EnableUDP: true, Policy: policy, AssignmentCapacity: 65536})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { backend.Close() })
	tcpRaw, _ := tcp.(*net.TCPListener).SyscallConn()
	var registerErr error
	_ = tcpRaw.Control(func(fd uintptr) { registerErr = backend.RegisterTCPListener(ipv6, int(fd)) })
	if registerErr != nil {
		t.Fatal(registerErr)
	}
	udpRaw, _ := listener.SyscallConn()
	_ = udpRaw.Control(func(fd uintptr) { registerErr = backend.RegisterUDPListener(ipv6, int(fd)) })
	if registerErr != nil {
		t.Fatal(registerErr)
	}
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
		t.Cleanup(func() { d.Close() })
	}
	if err != nil {
		t.Fatal(err)
	}
	requireNetkitMode(t, d.delivery, mode)
	t.Logf("shared=%v delivery_link=%s hook=%s redirect=%+v udp_mode=%s",
		shared, d.delivery.deliverySelection.Selected, d.delivery.hookSelection.Selected, d.delivery.sharedRedirect, d.delivery.udpLookupMode)
	if expected := os.Getenv("SING_EBPF_TEST_DELIVERY_LINK"); expected != "" && d.delivery.deliverySelection.Selected != expected {
		t.Fatalf("delivery link %s, want %s", d.delivery.deliverySelection.Selected, expected)
	}
	if expected := os.Getenv("SING_EBPF_TEST_DELIVERY_HOOK"); expected != "" && rawTCBackend(backend).PrivateLookupReady() && d.delivery.hookSelection.Selected != expected {
		t.Fatalf("delivery hook %+v, want %s", d.delivery.hookSelection, expected)
	}
	if expected := os.Getenv("SING_EBPF_TEST_SHARED_REDIRECT"); shared && expected == "peer" && d.delivery.sharedRedirect.Selected != "bpf_redirect_peer" {
		t.Fatalf("shared redirect %+v, want bpf_redirect_peer", d.delivery.sharedRedirect)
	} else if shared && expected == "ordinary" && d.delivery.sharedRedirect.Selected != "bpf_redirect" {
		t.Fatalf("shared redirect %+v, want bpf_redirect", d.delivery.sharedRedirect)
	}
	if err = backend.Enable(); err != nil {
		t.Fatal(err)
	}
	endpoint := netip.AddrPortFrom(remoteAddr, 9681)
	var reply *net.UDPConn
	if err = n.with(func() error {
		packet, err := config.ListenPacket(context.Background(), "udp"+network, endpoint.String())
		if err != nil {
			return err
		}
		reply = packet.(*net.UDPConn)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reply.Close() })

	return &udpStressFixture{backend: backend, n: n, listener: listener, tcp: tcp, reply: reply, endpoint: endpoint, clientDo: clientDo}
}

// TestTCIsolatedUDPNewFlowStressIntegration opens many UDP sessions through
// socket assignment and reports every lost request or reply. The proxy
// mirrors the consumer: a new session looks up its assignment and pins its
// return route; a session idle for the idle timeout releases the route and
// conditionally removes its assignment; maintenance sweeps concurrently.
// Requests on a reused client socket are spaced around the idle timeout, so
// a session often closes while the next request of its tuple is in flight.
// A lost request whose kernel counters stay zero was delivered elsewhere,
// e.g. to the transparent reply socket bound to the remote endpoint.
//
// Enabled with SING_EBPF_UDP_STRESS=1. SING_EBPF_UDP_STRESS_FLOWS,
// _WORKERS, _PORT_POOL (0 = ephemeral ports), _SHARED, _BURST (two distinct
// first datagrams sent concurrently), _PER_SOCKET (sessions per client
// socket) and _IDLE_MS tune the workload.
func TestTCIsolatedUDPNewFlowStressIntegration(t *testing.T) {
	if os.Getenv("SING_EBPF_UDP_STRESS") != "1" {
		t.Skip("set SING_EBPF_UDP_STRESS=1")
	}
	flows := stressEnvInt("SING_EBPF_UDP_STRESS_FLOWS", 20000)
	workers := stressEnvInt("SING_EBPF_UDP_STRESS_WORKERS", 64)
	portPool := stressEnvInt("SING_EBPF_UDP_STRESS_PORT_POOL", 0)
	shared := os.Getenv("SING_EBPF_UDP_STRESS_SHARED") == "1"
	datagrams := 1
	if os.Getenv("SING_EBPF_UDP_STRESS_BURST") == "1" {
		datagrams = 2
	}
	burst := datagrams > 1
	// Requests sent on one client socket before it is replaced.
	perSocket := max(stressEnvInt("SING_EBPF_UDP_STRESS_PER_SOCKET", 1), 1)
	// Proxy session idle timeout. Consecutive requests on one socket are
	// spaced around it so that closing a session races with its reopening.
	idleTimeout := time.Duration(max(stressEnvInt("SING_EBPF_UDP_STRESS_IDLE_MS", 20), 4)) * time.Millisecond
	if portPool != 0 && portPool < workers {
		portPool = workers
	}

	fixture := setupUDPStress(t, shared)
	backend, n, listener, reply, endpoint, clientDo := fixture.backend, fixture.n, fixture.listener, fixture.reply, fixture.endpoint, fixture.clientDo
	t.Logf("flows=%d workers=%d port_pool=%d burst=%v per_socket=%d", flows, workers, portPool, burst, perSocket)

	noPorts := func() uint64 {
		var value uint64
		_ = n.with(func() error { value = readUDPNoPorts(); return nil })
		return value
	}
	statsBefore, _ := backend.Stats()
	noPortsBefore := noPorts()

	received := make([]atomic.Uint32, flows*datagrams)
	var proxyErrors sync.Map
	recordProxyError := func(kind string) {
		counter, _ := proxyErrors.LoadOrStore(kind, new(atomic.Uint64))
		counter.(*atomic.Uint64).Add(1)
	}
	// Sessions close after idleTimeout without traffic, like the consumer's
	// NAT timeout: release the return route, then remove the assignment only
	// if it is still this session's incarnation.
	type proxySession struct {
		assignment commonEBPF.TCAssignment
		handle     commonEBPF.TCReturnHandle
		lastSeen   atomic.Int64
	}
	var sessionAccess sync.Mutex
	sessions := make(map[netip.AddrPort]*proxySession)
	closeSession := func(client netip.AddrPort, session *proxySession) {
		session.handle.Release()
		_, _ = backend.RemoveAssignmentIfMatch(commonEBPF.ProtocolUDP, client, endpoint, 0, session.assignment)
	}
	var proxyGroup sync.WaitGroup
	proxyGroup.Add(1)
	go func() {
		defer proxyGroup.Done()
		buffer := make([]byte, 64)
		for {
			count, client, err := listener.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			if count < 4 {
				continue
			}
			id := binary.BigEndian.Uint32(buffer)
			if int(id) >= len(received) {
				continue
			}
			if received[id].Add(1) > 1 {
				continue
			}
			client = netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
			assignment, err := backend.LookupAssignment(commonEBPF.ProtocolUDP, client, endpoint, 0, false)
			if err != nil {
				recordProxyError("assignment:" + errorClass(err))
				continue
			}
			sessionAccess.Lock()
			session := sessions[client]
			if session == nil || session.assignment.Generation != assignment.Generation {
				if session != nil {
					delete(sessions, client)
					closeSession(client, session)
				}
				handle, err := backend.AcquireReturnRoute(commonEBPF.ProtocolUDP, client, endpoint)
				if err != nil {
					sessionAccess.Unlock()
					recordProxyError("return:" + errorClass(err))
					continue
				}
				session = &proxySession{assignment: assignment, handle: handle}
				sessions[client] = session
			}
			session.lastSeen.Store(time.Now().UnixNano())
			sessionAccess.Unlock()
			if _, err = reply.WriteToUDPAddrPort(buffer[:count], client); err != nil {
				recordProxyError("reply:" + errorClass(err))
			}
		}
	}()
	reaperDone := make(chan struct{})
	var reaperGroup sync.WaitGroup
	reaperGroup.Add(1)
	go func() {
		defer reaperGroup.Done()
		ticker := time.NewTicker(idleTimeout / 4)
		defer ticker.Stop()
		type closing struct {
			client  netip.AddrPort
			session *proxySession
		}
		var expired []closing
		for {
			select {
			case <-reaperDone:
				return
			case <-ticker.C:
			}
			before := time.Now().Add(-idleTimeout).UnixNano()
			expired = expired[:0]
			sessionAccess.Lock()
			for client, session := range sessions {
				if session.lastSeen.Load() <= before {
					delete(sessions, client)
					expired = append(expired, closing{client, session})
				}
			}
			sessionAccess.Unlock()
			for _, entry := range expired {
				closeSession(entry.client, entry.session)
			}
		}
	}()
	sweepDone := make(chan struct{})
	var sweepGroup sync.WaitGroup
	sweepGroup.Add(1)
	go func() {
		defer sweepGroup.Done()
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-sweepDone:
				return
			case <-ticker.C:
				_, _ = backend.SweepFlows(2*time.Second, 4096)
			}
		}
	}()

	var lostRequest, lostReply, socketFailures atomic.Uint64
	var next atomic.Int64
	start := time.Now()
	var group sync.WaitGroup
	for worker := range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			_ = clientDo(func() error {
				buffer := make([]byte, 64)
				destination := net.UDPAddrFromAddrPort(endpoint)
				var conn *net.UDPConn
				defer func() {
					if conn != nil {
						conn.Close()
					}
				}()
				for iteration := 0; ; iteration++ {
					id := next.Add(int64(datagrams)) - int64(datagrams)
					if id >= int64(len(received)) {
						return nil
					}
					if conn != nil && iteration%perSocket == 0 {
						conn.Close()
						conn = nil
					}
					if conn == nil {
						localPort := 0
						if portPool != 0 {
							perWorker := portPool / workers
							localPort = 20000 + worker*perWorker + (iteration/perSocket)%perWorker
						}
						var err error
						for attempt := 0; attempt < 50; attempt++ {
							conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: localPort})
							if err == nil {
								break
							}
							time.Sleep(time.Millisecond)
						}
						if err != nil {
							conn = nil
							socketFailures.Add(1)
							continue
						}
					}
					if iteration%perSocket != 0 {
						time.Sleep(time.Duration(rand.Int64N(int64(2 * idleTimeout))))
					}
					// A burst sends distinct first datagrams of one new flow
					// concurrently, as resolvers sending A and AAAA queries do.
					var sendGroup sync.WaitGroup
					for index := range datagrams {
						sendGroup.Add(1)
						go func() {
							defer sendGroup.Done()
							message := make([]byte, 4)
							binary.BigEndian.PutUint32(message, uint32(id)+uint32(index))
							_, _ = conn.WriteToUDP(message, destination)
						}()
					}
					sendGroup.Wait()
					got := make([]bool, datagrams)
					deadline := time.Now().Add(time.Second)
					for remaining := datagrams; remaining > 0; {
						_ = conn.SetReadDeadline(deadline)
						count, _, err := conn.ReadFromUDPAddrPort(buffer)
						if err != nil {
							break
						}
						if count < 4 {
							continue
						}
						index := int64(binary.BigEndian.Uint32(buffer)) - id
						if index >= 0 && index < int64(datagrams) && !got[index] {
							got[index] = true
							remaining--
						}
					}
					for index, ok := range got {
						if ok {
							continue
						}
						if received[id+int64(index)].Load() == 0 {
							lostRequest.Add(1)
						} else {
							lostReply.Add(1)
						}
					}
				}
			})
		}()
	}
	group.Wait()
	elapsed := time.Since(start)
	close(sweepDone)
	sweepGroup.Wait()
	close(reaperDone)
	reaperGroup.Wait()
	statsAfter, _ := backend.Stats()
	noPortsAfter := noPorts()
	listener.Close()
	proxyGroup.Wait()

	var proxySummary []string
	proxyErrors.Range(func(key, value any) bool {
		proxySummary = append(proxySummary, fmt.Sprintf("%s=%d", key, value.(*atomic.Uint64).Load()))
		return true
	})
	delta := func(after, before uint64) uint64 { return after - before }
	t.Logf("datagrams=%d elapsed=%s rate=%.0f/s lost_request=%d lost_reply=%d socket_failures=%d proxy_errors=%v",
		len(received), elapsed.Round(time.Millisecond), float64(len(received))/elapsed.Seconds(), lostRequest.Load(), lostReply.Load(), socketFailures.Load(), proxySummary)
	t.Logf("tc_stats delta: socket_lookup=%d sk_assign=%d assignment_update=%d return_update=%d return_conflict=%d return_flow_missing=%d return_generation=%d no_ports=%d",
		delta(statsAfter.SocketLookupFailures, statsBefore.SocketLookupFailures),
		delta(statsAfter.SKAssignFailures, statsBefore.SKAssignFailures),
		delta(statsAfter.AssignmentUpdateFailures, statsBefore.AssignmentUpdateFailures),
		delta(statsAfter.ReturnUpdateFailures, statsBefore.ReturnUpdateFailures),
		delta(statsAfter.ReturnConflicts, statsBefore.ReturnConflicts),
		delta(statsAfter.ReturnFlowMissing, statsBefore.ReturnFlowMissing),
		delta(statsAfter.ReturnGenerationMismatch, statsBefore.ReturnGenerationMismatch),
		noPortsAfter-noPortsBefore)
	if os.Getenv("SING_EBPF_UDP_STRESS_STRICT") == "1" && lostRequest.Load()+lostReply.Load() != 0 {
		t.Fatal("UDP new flows were lost")
	}
}

func stressEnvInt(name string, fallback int) int {
	if value, err := strconv.Atoi(os.Getenv(name)); err == nil && value >= 0 {
		return value
	}
	return fallback
}

func errorClass(err error) string {
	switch {
	case errors.Is(err, unix.ENOENT):
		return "ENOENT"
	case errors.Is(err, commonEBPF.ErrTCAssignmentNotFound):
		return "not_found"
	default:
		message := err.Error()
		if len(message) > 40 {
			message = message[:40]
		}
		return message
	}
}

// readUDPNoPorts reads the calling thread's network namespace counter.
func readUDPNoPorts() uint64 {
	file, err := os.Open("/proc/thread-self/net/snmp")
	if err != nil {
		return 0
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	var header []string
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 || fields[0] != "Udp:" {
			continue
		}
		if header == nil {
			header = fields
			continue
		}
		for index, name := range header {
			if name == "NoPorts" && index < len(fields) {
				value, _ := strconv.ParseUint(fields[index], 10, 64)
				return value
			}
		}
	}
	return 0
}

// TestTCIsolatedUDPThroughputIntegration measures steady UDP flows through
// socket assignment in both directions: clients send continuously, the proxy
// echoes every datagram through its transparent reply socket. It reports
// delivered packets per second, host CPU time per delivered round trip and,
// when kernel BPF statistics are enabled, the run time of each program.
//
// Enabled with SING_EBPF_UDP_THROUGHPUT=1; _FLOWS, _SECONDS, _SHARED and
// _SIZE tune it. Results are comparative on one host, not absolute.
func TestTCIsolatedUDPThroughputIntegration(t *testing.T) {
	if os.Getenv("SING_EBPF_UDP_THROUGHPUT") != "1" {
		t.Skip("set SING_EBPF_UDP_THROUGHPUT=1")
	}
	flows := max(stressEnvInt("SING_EBPF_UDP_THROUGHPUT_FLOWS", 8), 1)
	duration := time.Duration(max(stressEnvInt("SING_EBPF_UDP_THROUGHPUT_SECONDS", 5), 1)) * time.Second
	size := min(max(stressEnvInt("SING_EBPF_UDP_THROUGHPUT_SIZE", 64), 8), 1400)
	shared := os.Getenv("SING_EBPF_UDP_THROUGHPUT_SHARED") == "1"
	fixture := setupUDPStress(t, shared)
	backend, listener, reply, endpoint := fixture.backend, fixture.listener, fixture.reply, fixture.endpoint
	_ = reply.SetWriteBuffer(8 << 20)

	var routes sync.Map
	var proxied, echoed atomic.Uint64
	var proxyGroup sync.WaitGroup
	for range 4 {
		proxyGroup.Add(1)
		go func() {
			defer proxyGroup.Done()
			buffer := make([]byte, 2048)
			for {
				count, client, err := listener.ReadFromUDPAddrPort(buffer)
				if err != nil {
					return
				}
				proxied.Add(1)
				client = netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
				if _, loaded := routes.Load(client); !loaded {
					if _, err = backend.LookupAssignment(commonEBPF.ProtocolUDP, client, endpoint, 0, false); err != nil {
						continue
					}
					handle, err := backend.AcquireReturnRoute(commonEBPF.ProtocolUDP, client, endpoint)
					if err != nil {
						continue
					}
					if _, loaded = routes.LoadOrStore(client, handle); loaded {
						handle.Release()
					}
				}
				if _, err = reply.WriteToUDPAddrPort(buffer[:count], client); err == nil {
					echoed.Add(1)
				}
			}
		}()
	}

	cpuBefore := readCPUBusyNS()
	statsBefore, _ := backend.Stats()
	var sent, returned atomic.Uint64
	stop := make(chan struct{})
	var group sync.WaitGroup
	for range flows {
		group.Add(1)
		go func() {
			defer group.Done()
			_ = fixture.clientDo(func() error {
				conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(endpoint))
				if err != nil {
					return err
				}
				defer conn.Close()
				_ = conn.SetReadBuffer(8 << 20)
				var readers sync.WaitGroup
				readers.Add(1)
				go func() {
					defer readers.Done()
					buffer := make([]byte, 2048)
					for {
						if _, err := conn.Read(buffer); err != nil {
							return
						}
						returned.Add(1)
					}
				}()
				payload := make([]byte, size)
				for {
					select {
					case <-stop:
						time.Sleep(200 * time.Millisecond)
						_ = conn.SetReadDeadline(time.Now())
						readers.Wait()
						return nil
					default:
					}
					for range 64 {
						if _, err := conn.Write(payload); err == nil {
							sent.Add(1)
						}
					}
				}
			})
		}()
	}
	time.Sleep(duration)
	close(stop)
	group.Wait()
	cpu := readCPUBusyNS() - cpuBefore
	statsAfter, _ := backend.Stats()
	listener.Close()
	proxyGroup.Wait()
	routes.Range(func(_, value any) bool {
		value.(commonEBPF.TCReturnHandle).Release()
		return true
	})
	seconds := duration.Seconds()
	t.Logf("flows=%d size=%d sent=%.0f/s proxied=%.0f/s echoed=%.0f/s returned=%.0f/s cpu_per_round_trip=%.0fns loss_fwd=%.4f%% loss_ret=%.4f%%",
		flows, size, float64(sent.Load())/seconds, float64(proxied.Load())/seconds, float64(echoed.Load())/seconds,
		float64(returned.Load())/seconds, float64(cpu)/float64(max(returned.Load(), 1)),
		100*float64(sent.Load()-min(sent.Load(), proxied.Load()))/float64(max(sent.Load(), 1)),
		100*float64(echoed.Load()-min(echoed.Load(), returned.Load()))/float64(max(echoed.Load(), 1)))
	t.Logf("tc_stats delta: socket_lookup=%d sk_assign=%d assignment_update=%d return_update=%d return_flow_missing=%d",
		statsAfter.SocketLookupFailures-statsBefore.SocketLookupFailures,
		statsAfter.SKAssignFailures-statsBefore.SKAssignFailures,
		statsAfter.AssignmentUpdateFailures-statsBefore.AssignmentUpdateFailures,
		statsAfter.ReturnUpdateFailures-statsBefore.ReturnUpdateFailures,
		statsAfter.ReturnFlowMissing-statsBefore.ReturnFlowMissing)
	logBPFProgramStats(t)
}

// readCPUBusyNS returns the host's non-idle CPU time across all CPUs.
func readCPUBusyNS() uint64 {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	line, _, _ := strings.Cut(string(data), "\n")
	fields := strings.Fields(line)
	var busy uint64
	for index, field := range fields[1:] {
		value, _ := strconv.ParseUint(field, 10, 64)
		if index == 3 || index == 4 || index >= 8 { // idle, iowait, guest already included in user/nice
			continue
		}
		busy += value
	}
	return busy * uint64(time.Second) / 100
}

// logBPFProgramStats reports per-program averages when the kernel collects
// BPF run statistics (kernel.bpf_stats_enabled=1) and bpftool is installed.
func logBPFProgramStats(t *testing.T) {
	output, err := exec.Command("bpftool", "prog", "show", "--json").Output()
	if err != nil {
		return
	}
	var programs []struct {
		Name      string `json:"name"`
		Type      string `json:"type"`
		RunTimeNS uint64 `json:"run_time_ns"`
		RunCount  uint64 `json:"run_cnt"`
	}
	if json.Unmarshal(output, &programs) != nil {
		return
	}
	for _, program := range programs {
		if program.RunCount == 0 {
			continue
		}
		t.Logf("bpf %-16s %-10s runs=%d avg=%.1fns", program.Name, program.Type, program.RunCount, float64(program.RunTimeNS)/float64(program.RunCount))
	}
}

// TestTCIsolatedTCPThroughputIntegration moves bulk TCP data in both
// directions through socket assignment: each connection uploads and downloads
// at once. It reports throughput, host CPU time per transferred GiB and, when
// kernel BPF statistics are enabled, the run time of each program.
//
// Enabled with SING_EBPF_TCP_THROUGHPUT=1; _CONNECTIONS, _SECONDS and _SHARED
// tune it. Results are comparative on one host, not absolute.
func TestTCIsolatedTCPThroughputIntegration(t *testing.T) {
	if os.Getenv("SING_EBPF_TCP_THROUGHPUT") != "1" {
		t.Skip("set SING_EBPF_TCP_THROUGHPUT=1")
	}
	connections := max(stressEnvInt("SING_EBPF_TCP_THROUGHPUT_CONNECTIONS", 4), 1)
	duration := time.Duration(max(stressEnvInt("SING_EBPF_TCP_THROUGHPUT_SECONDS", 5), 1)) * time.Second
	shared := os.Getenv("SING_EBPF_TCP_THROUGHPUT_SHARED") == "1"
	fixture := setupUDPStress(t, shared)
	endpoint := net.JoinHostPort(fixture.endpoint.Addr().String(), "443")
	var uploaded, downloaded atomic.Uint64
	stop := make(chan struct{})
	pump := func(conn net.Conn, write bool, counter *atomic.Uint64) {
		buffer := make([]byte, 256<<10)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
			var count int
			var err error
			if write {
				count, err = conn.Write(buffer)
			} else {
				count, err = conn.Read(buffer)
			}
			counter.Add(uint64(count))
			if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
				return
			}
		}
	}
	var group sync.WaitGroup
	group.Add(1)
	go func() {
		defer group.Done()
		for range connections {
			accepted, err := fixture.tcp.Accept()
			if err != nil {
				return
			}
			group.Add(2)
			go func() { defer group.Done(); pump(accepted, false, &uploaded) }()
			go func() { defer group.Done(); defer accepted.Close(); pump(accepted, true, &downloaded) }()
		}
	}()
	cpuBefore := readCPUBusyNS()
	for range connections {
		group.Add(1)
		go func() {
			defer group.Done()
			_ = fixture.clientDo(func() error {
				conn, err := net.DialTimeout("tcp4", endpoint, 3*time.Second)
				if err != nil {
					t.Errorf("dial: %v", err)
					return err
				}
				defer conn.Close()
				var sink atomic.Uint64
				done := make(chan struct{})
				go func() { defer close(done); pump(conn, false, &sink) }()
				pump(conn, true, &sink)
				<-done
				return nil
			})
		}()
	}
	time.Sleep(duration)
	close(stop)
	cpu := readCPUBusyNS() - cpuBefore
	fixture.tcp.Close()
	group.Wait()
	seconds := duration.Seconds()
	total := uploaded.Load() + downloaded.Load()
	t.Logf("connections=%d upload=%.0fMiB/s download=%.0fMiB/s cpu_per_GiB=%.0fms",
		connections, float64(uploaded.Load())/seconds/(1<<20), float64(downloaded.Load())/seconds/(1<<20),
		float64(cpu)/1e6/(float64(max(total, 1))/(1<<30)))
	logBPFProgramStats(t)
}

// TestTCIsolatedUDPUnpublishedDatagramIntegration sends the first datagram of a
// flow whose record another datagram of the same socket is publishing, or that
// userspace is retiring. Either claim keeps the datagram from publishing a
// record itself, and it has to reach the listener all the same. Holding the
// claim makes the race of a burst of first datagrams certain.
func TestTCIsolatedUDPUnpublishedDatagramIntegration(t *testing.T) {
	const publish, retire = 1, 2
	for _, test := range []struct {
		name  string
		state uint32
	}{{"publishing", publish}, {"retiring", retire}} {
		t.Run(test.name, func(t *testing.T) {
			fixture := setupUDPStress(t, false)
			claims := fixture.ownedMap(t, "sb_tc_claim")
			var client *net.UDPConn
			if err := fixture.clientDo(func() (err error) {
				client, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2)})
				return err
			}); err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			var cookie uint64
			raw, _ := client.SyscallConn()
			var cookieErr error
			_ = raw.Control(func(fd uintptr) {
				cookie, cookieErr = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
			})
			if cookieErr != nil {
				t.Fatal(cookieErr)
			}
			key := struct {
				Family, Protocol                      uint8
				SourcePort, DestinationPort, Reserved uint16
				InterfaceIndex                        uint32
				SourceAddress, DestinationAddress     [16]byte
			}{
				Family: unix.AF_INET, Protocol: unix.IPPROTO_UDP,
				SourcePort:      uint16(client.LocalAddr().(*net.UDPAddr).Port),
				DestinationPort: fixture.endpoint.Port(),
			}
			copy(key.SourceAddress[:], []byte{192, 0, 2, 2})
			copy(key.DestinationAddress[:], fixture.endpoint.Addr().AsSlice())
			claim := struct {
				SocketCookie, Generation uint64
				State, Reserved          uint32
			}{SocketCookie: cookie, Generation: 1, State: test.state}
			if err := claims.Put(key, claim); err != nil {
				t.Fatal(err)
			}
			if _, err := client.WriteToUDPAddrPort([]byte("first"), fixture.endpoint); err != nil {
				t.Fatal(err)
			}
			buffer := make([]byte, 16)
			_ = fixture.listener.SetReadDeadline(time.Now().Add(time.Second))
			count, err := fixture.listener.Read(buffer)
			if err != nil || string(buffer[:count]) != "first" {
				t.Fatalf("the datagram did not reach the listener: %q err=%v", buffer[:count], err)
			}
			// It arrived without a record: the claim was in the way as intended.
			if _, err = fixture.backend.LookupAssignment(commonEBPF.ProtocolUDP, client.LocalAddr().(*net.UDPAddr).AddrPort(), fixture.endpoint, 0, false); !errors.Is(err, commonEBPF.ErrTCAssignmentNotFound) {
				t.Fatalf("the claim did not hold the record back: %v", err)
			}
		})
	}
}

// Parallel kernel tests may own identically named maps. Only inject
// claims into the backend whose sockets are used by this fixture.
func (f *udpStressFixture) ownedMap(t *testing.T, name string) *CiliumEBPF.Map {
	t.Helper()
	resources := f.backend.RuntimeResources()
	if resources.Error != nil {
		t.Fatal(resources.Error)
	}
	for _, resource := range resources.Maps {
		candidate, err := CiliumEBPF.NewMapFromID(resource.ID)
		if err != nil {
			t.Fatal(err)
		}
		info, err := candidate.Info()
		if err == nil && info.Name == name {
			t.Cleanup(func() { candidate.Close() })
			return candidate
		}
		candidate.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatalf("backend has no BPF map named %s", name)
	return nil
}
