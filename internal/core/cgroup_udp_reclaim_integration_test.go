//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
	"unsafe"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func openTestUDPSocket(t *testing.T, network, address string) (*net.UDPConn, uint64) {
	t.Helper()
	conn, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(address)))
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := udpSocketCookie(conn)
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	return conn, cookie
}

func closedTestUDPSocketCookie(t *testing.T) uint64 {
	t.Helper()
	conn, cookie := openTestUDPSocket(t, "udp4", "127.0.0.1:0")
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	return cookie
}

func requireUDPSocketDiag(t *testing.T) {
	t.Helper()
	err := dumpLiveUDPSocketCookies(make(map[uint64]struct{}))
	if udpSocketDiagUnavailable(err) {
		t.Skipf("UDP socket diagnostics are unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestDumpLiveUDPSocketCookiesIntegration(t *testing.T) {
	requireEBPFIntegration(t, "dump live UDP socket cookies")
	requireUDPSocketDiag(t)
	ipv4, ipv4Cookie := openTestUDPSocket(t, "udp4", "127.0.0.1:0")
	defer ipv4.Close()
	ipv6, ipv6Cookie := openTestUDPSocket(t, "udp6", "[::1]:0")
	defer ipv6.Close()
	closedCookie := closedTestUDPSocketCookie(t)
	live := make(map[uint64]struct{})
	if err := dumpLiveUDPSocketCookies(live); err != nil {
		t.Fatal(err)
	}
	for _, cookie := range []uint64{ipv4Cookie, ipv6Cookie} {
		if _, loaded := live[cookie]; !loaded {
			t.Fatalf("live socket cookie %d is missing from %d dumped sockets", cookie, len(live))
		}
	}
	if _, loaded := live[closedCookie]; loaded {
		t.Fatalf("closed socket cookie %d was reported live", closedCookie)
	}
}

type udpReclaimTestBackend struct {
	backend  *CgroupBackend
	redirect *CiliumEBPF.Map
	token    *CiliumEBPF.Map
	reverse  *CiliumEBPF.Map
	recovery *CiliumEBPF.Map
	flow     *CiliumEBPF.Map
}

func newUDPReclaimTestBackend(t *testing.T, socketRelease bool) *udpReclaimTestBackend {
	t.Helper()
	create := func(keySize, valueSize uintptr) *CiliumEBPF.Map {
		m, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{
			Type: CiliumEBPF.LRUHash, KeySize: uint32(keySize), ValueSize: uint32(valueSize), MaxEntries: 64,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	maps := &udpReclaimTestBackend{
		redirect: create(unsafe.Sizeof(listenerLookupKey{}), unsafe.Sizeof(originalDestinationValue{})),
		token:    create(unsafe.Sizeof(uint64(0)), unsafe.Sizeof(listenerLookupKey{})),
		reverse:  create(unsafe.Sizeof(listenerLookupKey{}), unsafe.Sizeof(udpTokenReverseValue{})),
		recovery: create(unsafe.Sizeof(listenerLookupKey{}), unsafe.Sizeof(originalDestinationValue{})),
		flow:     create(unsafe.Sizeof(udpFlowKey{}), unsafe.Sizeof(udpFlowValue{})),
	}
	maps.backend = &CgroupBackend{
		runtime: &cgroupRuntime{
			maps: map[string]*CiliumEBPF.Map{
				"cgroup_udp_redirect": maps.redirect, "cgroup_udp_token": maps.token,
				"cgroup_udp_token_reverse": maps.reverse, "cgroup_udp_recovery": maps.recovery,
				"cgroup_udp_flow": maps.flow,
			},
			enable_udp:               true,
			socket_release_supported: socketRelease,
			udp_token_map_fd:         maps.token.FD(),
			udp_token_reverse_map_fd: maps.reverse.FD(),
		},
		udpRedirectMapFD: maps.redirect.FD(), udpRecoveryMapFD: maps.recovery.FD(), udpFlowMapFD: maps.flow.FD(),
		mapCapacity: CgroupMapCapacity{UDPRedirect: 64},
	}
	if socketRelease {
		maps.backend.runtime.programs = make([]*CiliumEBPF.Program, cgroupProgramCount)
	}
	return maps
}

func testUDPReclaimKey(t *testing.T, port uint16) listenerLookupKey {
	t.Helper()
	key, err := makeListenerLookupKey(ProtocolUDP, netip.AddrPortFrom(netip.MustParseAddr("127.128.0.9"), port))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testUDPReclaimOriginal(cookie uint64, connected bool) originalDestinationValue {
	value := originalDestinationValue{Family: addressFamilyIPv4, Protocol: ProtocolUDP, Port: 53, SocketCookie: cookie}
	address := netip.MustParseAddr("192.0.2.53").As4()
	copy(value.Addr[:4], address[:])
	if connected {
		value.Flags = originalDestinationFlagConnectedUDP
	}
	return value
}

func (m *udpReclaimTestBackend) publishConnected(t *testing.T, key listenerLookupKey, cookie uint64) {
	t.Helper()
	if err := m.redirect.Put(key, testUDPReclaimOriginal(cookie, true)); err != nil {
		t.Fatal(err)
	}
	m.publishToken(t, key, cookie)
}

func (m *udpReclaimTestBackend) publishToken(t *testing.T, key listenerLookupKey, cookie uint64) {
	t.Helper()
	if err := m.token.Put(cookie, key); err != nil {
		t.Fatal(err)
	}
	if err := m.reverse.Put(key, udpTokenReverseValue{SocketCookie: cookie}); err != nil {
		t.Fatal(err)
	}
}

func (m *udpReclaimTestBackend) reclaimAll(t *testing.T, collect func(map[uint64]struct{}) (string, error)) (uint32, string) {
	t.Helper()
	var reclaimed uint32
	for pass := 0; pass < 16; pass++ {
		result, err := m.backend.reclaimReleasedUDPSockets(2, collect)
		if err != nil {
			t.Fatal(err)
		}
		reclaimed += result.Reclaimed
		if result.Complete {
			return reclaimed, result.Skipped
		}
	}
	t.Fatal("released UDP socket reclaim did not complete")
	return 0, ""
}

func assertTestMapEntry[K any](t *testing.T, m *CiliumEBPF.Map, key K, present bool, name string) {
	t.Helper()
	value := make([]byte, m.ValueSize())
	err := m.Lookup(key, value)
	if present && err != nil {
		t.Fatalf("%s missing: %v", name, err)
	}
	if !present && !errors.Is(err, CiliumEBPF.ErrKeyNotExist) {
		t.Fatalf("%s retained: %v", name, err)
	}
}

func TestReclaimDestroyedUDPSocketIntegration(t *testing.T) {
	requireEBPFIntegration(t, "reclaim positively identified destroyed UDP sockets")
	maps := newUDPReclaimTestBackend(t, false)
	key := testUDPReclaimKey(t, 42001)
	oldCookie := closedTestUDPSocketCookie(t)
	live, newCookie := openTestUDPSocket(t, "udp4", "127.0.0.1:0")
	defer live.Close()
	// A queued old event must not remove a replacement socket's tuple state.
	maps.publishToken(t, key, oldCookie)
	maps.publishConnected(t, key, newCookie)
	if reclaimed, err := maps.backend.ReclaimDestroyedUDPSocket(oldCookie); err != nil || !reclaimed {
		t.Fatalf("old token reclaim: %v %v", reclaimed, err)
	}
	assertTestMapEntry(t, maps.token, newCookie, true, "new token")
	assertTestMapEntry(t, maps.reverse, key, true, "new reverse owner")
	assertTestMapEntry(t, maps.redirect, key, true, "new redirect")
	assertTestMapEntry(t, maps.recovery, key, false, "old recovery")
	if reclaimed, err := maps.backend.ReclaimDestroyedUDPSocket(oldCookie); err != nil || reclaimed {
		t.Fatalf("duplicate notification: %v %v", reclaimed, err)
	}

	// Verified positive evidence also works for an IPv6 cookie without any
	// absence-based namespace inspection. Retain recovery for queued packets.
	ipv6, cookie := openTestUDPSocket(t, "udp6", "[::1]:0")
	reader, err := newUDPDestroyReader(true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err = reader.file.SetReadDeadline(time.Now().Add(socketDiagDumpTimeout)); err != nil {
		t.Fatal(err)
	}
	maps.publishConnected(t, key, cookie)
	if err = ipv6.Close(); err != nil {
		t.Fatal(err)
	}
	for {
		got, readErr := reader.Read()
		if readErr != nil {
			t.Fatal(readErr)
		}
		if got == cookie {
			break
		}
	}
	if reclaimed, reclaimErr := maps.backend.ReclaimDestroyedUDPSocket(cookie); reclaimErr != nil || !reclaimed {
		t.Fatalf("destroyed socket reclaim: %v %v", reclaimed, reclaimErr)
	}
	assertTestMapEntry(t, maps.token, cookie, false, "destroyed token")
	assertTestMapEntry(t, maps.reverse, key, false, "destroyed reverse owner")
	assertTestMapEntry(t, maps.redirect, key, false, "destroyed redirect")
	assertTestMapEntry(t, maps.recovery, key, true, "queued packet recovery")
}

func TestReclaimReleasedUDPSocketsIntegration(t *testing.T) {
	requireEBPFIntegration(t, "reclaim UDP state of released sockets")
	requireUDPSocketDiag(t)
	maps := newUDPReclaimTestBackend(t, false)
	liveConn, liveCookie := openTestUDPSocket(t, "udp4", "127.0.0.1:0")
	defer liveConn.Close()
	deadCookie := closedTestUDPSocketCookie(t)
	orphanCookie := closedTestUDPSocketCookie(t)

	liveKey := testUDPReclaimKey(t, 41001)
	deadConnectedKey := testUDPReclaimKey(t, 41002)
	deadUnconnectedKey := testUDPReclaimKey(t, 41003)
	reservedKey := testUDPReclaimKey(t, 41004)
	orphanKey := testUDPReclaimKey(t, 41005)
	maps.publishConnected(t, liveKey, liveCookie)
	maps.publishConnected(t, deadConnectedKey, deadCookie)
	deadUnconnected := testUDPReclaimOriginal(deadCookie, false)
	deadUnconnected.Port = 443
	if err := maps.redirect.Put(deadUnconnectedKey, deadUnconnected); err != nil {
		t.Fatal(err)
	}
	flowKey := makeUDPFlowKey(deadUnconnected)
	if err := maps.flow.Put(flowKey, udpFlowValue{Listener: deadUnconnectedKey}); err != nil {
		t.Fatal(err)
	}
	if err := maps.redirect.Put(reservedKey, testUDPReclaimOriginal(0, false)); err != nil {
		t.Fatal(err)
	}
	maps.publishToken(t, orphanKey, orphanCookie)

	reclaimed, skipped := maps.reclaimAll(t, func(live map[uint64]struct{}) (string, error) {
		clear(live)
		return "", dumpLiveUDPSocketCookies(live)
	})
	if skipped != "" || reclaimed != 3 {
		t.Fatalf("reclaimed=%d skipped=%q, want 3 entries without skip", reclaimed, skipped)
	}
	assertTestMapEntry(t, maps.redirect, liveKey, true, "live redirect")
	assertTestMapEntry(t, maps.token, liveCookie, true, "live token")
	assertTestMapEntry(t, maps.reverse, liveKey, true, "live token owner")
	assertTestMapEntry(t, maps.redirect, reservedKey, true, "reserved reply redirect")
	assertTestMapEntry(t, maps.redirect, deadConnectedKey, false, "released connected redirect")
	assertTestMapEntry(t, maps.redirect, deadUnconnectedKey, false, "released unconnected redirect")
	assertTestMapEntry(t, maps.token, deadCookie, false, "released token")
	assertTestMapEntry(t, maps.reverse, deadConnectedKey, false, "released token owner")
	assertTestMapEntry(t, maps.token, orphanCookie, false, "orphan token")
	assertTestMapEntry(t, maps.reverse, orphanKey, false, "orphan token owner")
	assertTestMapEntry(t, maps.flow, flowKey, false, "released flow cache")
	assertTestMapEntry(t, maps.recovery, liveKey, false, "live recovery")
	for _, key := range []listenerLookupKey{deadConnectedKey, deadUnconnectedKey} {
		var recovery originalDestinationValue
		if err := maps.recovery.Lookup(key, &recovery); err != nil {
			t.Fatalf("released redirect was not retained for recovery: %v", err)
		}
		if recovery.SocketCookie != deadCookie || recovery.CreatedAtNS == 0 {
			t.Fatalf("recovery value = %+v", recovery)
		}
	}
}

func TestReclaimReleasedUDPSocketsSkipsUnverifiedLiveness(t *testing.T) {
	requireEBPFIntegration(t, "skip UDP reclaim without complete liveness")
	maps := newUDPReclaimTestBackend(t, false)
	key := testUDPReclaimKey(t, 41010)
	maps.publishConnected(t, key, closedTestUDPSocketCookie(t))
	reclaimed, skipped := maps.reclaimAll(t, func(map[uint64]struct{}) (string, error) {
		return UDPSocketReclaimForeignNamespace, nil
	})
	if reclaimed != 0 || skipped != UDPSocketReclaimForeignNamespace {
		t.Fatalf("reclaimed=%d skipped=%q", reclaimed, skipped)
	}
	assertTestMapEntry(t, maps.redirect, key, true, "unverified redirect")

	maps = newUDPReclaimTestBackend(t, true)
	maps.backend.runtime.programs[cgroupProgramSocketRelease] = &CiliumEBPF.Program{}
	maps.publishConnected(t, key, closedTestUDPSocketCookie(t))
	result, err := maps.backend.reclaimReleasedUDPSockets(2, func(map[uint64]struct{}) (string, error) {
		t.Fatal("liveness collected while the socket-release hook owns cleanup")
		return "", nil
	})
	if err != nil || !result.Complete || result.Skipped != UDPSocketReclaimNotRequired {
		t.Fatalf("socket-release result=%+v err=%v", result, err)
	}
}

func TestUDPDestroyReclaimsAfterNamespaceBlockedScan(t *testing.T) {
	requireEBPFIntegration(t, "reclaim destroyed sockets despite incomplete namespace coverage")
	// Keep a real process and socket in another netns. The process leader is
	// visible to the conservative procfs check, unlike a temporary setns thread.
	command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSelfBypassHelperProcess$")
	command.Env = append(os.Environ(), selfBypassHelperEnv+"=1")
	command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	command.Stderr = os.Stderr
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	})
	helper := &selfBypassTestHelper{command: command, input: input, output: bufio.NewScanner(output)}
	foreignCookie := helper.cookie(t, false)
	maps := newUDPReclaimTestBackend(t, false)
	reader, err := newUDPDestroyReader(true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	conn, cookie := openTestUDPSocket(t, "udp4", "127.0.0.1:0")
	defer conn.Close()
	live, liveCookie := openTestUDPSocket(t, "udp6", "[::1]:0")
	defer live.Close()
	key, liveKey := testUDPReclaimKey(t, 41011), testUDPReclaimKey(t, 41012)
	maps.publishConnected(t, key, cookie)
	maps.publishConnected(t, liveKey, liveCookie)
	foreignKey := testUDPReclaimKey(t, 41013)
	maps.publishConnected(t, foreignKey, foreignCookie)
	result, err := maps.backend.ReclaimReleasedUDPSockets(64)
	if err != nil || result.Skipped != UDPSocketReclaimForeignNamespace || result.Reclaimed != 0 {
		t.Fatalf("unverified scan=%+v err=%v", result, err)
	}
	if err = reader.file.SetReadDeadline(time.Now().Add(socketDiagDumpTimeout)); err != nil {
		t.Fatal(err)
	}
	if err = conn.Close(); err != nil {
		t.Fatal(err)
	}
	for {
		got, readErr := reader.Read()
		if readErr != nil {
			t.Fatal(readErr)
		}
		if got == cookie {
			break
		}
	}
	if reclaimed, reclaimErr := maps.backend.ReclaimDestroyedUDPSocket(cookie); reclaimErr != nil || !reclaimed {
		t.Fatalf("targeted reclaim=%v err=%v", reclaimed, reclaimErr)
	}
	assertTestMapEntry(t, maps.token, cookie, false, "destroyed token")
	assertTestMapEntry(t, maps.reverse, key, false, "destroyed reverse")
	assertTestMapEntry(t, maps.redirect, key, false, "destroyed redirect")
	assertTestMapEntry(t, maps.recovery, key, true, "queued-packet recovery")
	assertTestMapEntry(t, maps.token, liveCookie, true, "live token")
	assertTestMapEntry(t, maps.reverse, liveKey, true, "live reverse")
	assertTestMapEntry(t, maps.redirect, liveKey, true, "live redirect")
	assertTestMapEntry(t, maps.token, foreignCookie, true, "foreign live token")
	assertTestMapEntry(t, maps.redirect, foreignKey, true, "foreign live redirect")
}

func TestReclaimReleasedUDPSocketsBudgetProgressIntegration(t *testing.T) {
	requireEBPFIntegration(t, "bounded UDP reclaim progress across both maps")
	for _, fallback := range []bool{false, true} {
		for _, budget := range []uint32{1, 2, 5} {
			t.Run(fmt.Sprintf("fallback=%v/budget=%d", fallback, budget), func(t *testing.T) {
				maps := newUDPReclaimTestBackend(t, false)
				if fallback {
					maps.backend.recovery.redirectScratch.lookupSupport.mode.Store(mapBatchUnsupported)
					maps.backend.recovery.tokenScratch.lookupSupport.mode.Store(mapBatchUnsupported)
				}
				for i := range 12 {
					maps.publishConnected(t, testUDPReclaimKey(t, uint16(42000+i)), uint64(i+1))
				}
				orphanKey := testUDPReclaimKey(t, 43000)
				maps.publishToken(t, orphanKey, 100)
				var total uint32
				for pass := range 128 {
					result, err := maps.backend.reclaimReleasedUDPSockets(budget, func(live map[uint64]struct{}) (string, error) {
						clear(live)
						for cookie := uint64(1); cookie <= 12; cookie++ {
							live[cookie] = struct{}{}
						}
						return "", nil
					})
					if err != nil || result.Scanned > budget {
						t.Fatalf("pass %d result=%+v err=%v", pass, result, err)
					}
					total += result.Reclaimed
					if result.Complete {
						if total != 1 || result.Usage.Capacity != 64 || result.Usage.Entries < 12 {
							t.Fatalf("complete traversal reclaimed=%d result=%+v", total, result)
						}
						assertTestMapEntry(t, maps.token, uint64(100), false, "orphan token")
						assertTestMapEntry(t, maps.reverse, orphanKey, false, "orphan reverse")
						return
					}
				}
				t.Fatal("token phase starved behind live redirect entries")
			})
		}
	}
}

func TestReclaimReleasedUDPSocketsRetainsNewOwnerIntegration(t *testing.T) {
	requireEBPFIntegration(t, "UDP token reuse during liveness collection")
	maps := newUDPReclaimTestBackend(t, false)
	key := testUDPReclaimKey(t, 44000)
	maps.publishConnected(t, key, 7)
	result, err := maps.backend.reclaimReleasedUDPSockets(64, func(live map[uint64]struct{}) (string, error) {
		clear(live)
		maps.publishConnected(t, key, 8)
		return "", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	assertTestMapEntry(t, maps.redirect, key, true, "new owner redirect")
	assertTestMapEntry(t, maps.token, uint64(8), true, "new owner token")
	assertTestMapEntry(t, maps.reverse, key, true, "new owner reverse")
	assertTestMapEntry(t, maps.recovery, key, false, "stale owner recovery")
	if result.Duplicates != 1 {
		t.Fatalf("duplicate candidates = %d, want 1", result.Duplicates)
	}
}

func TestReclaimReleasedUDPSocketsRejectsIncompleteDumpIntegration(t *testing.T) {
	requireEBPFIntegration(t, "preserve UDP state after incomplete socket dumps")
	for _, dumpErr := range []error{unix.EINTR, unix.ENOBUFS, unix.ETIMEDOUT, unix.EBADMSG} {
		t.Run(dumpErr.Error(), func(t *testing.T) {
			maps := newUDPReclaimTestBackend(t, false)
			key := testUDPReclaimKey(t, 45000)
			maps.publishConnected(t, key, 7)
			result, err := maps.backend.reclaimReleasedUDPSockets(64, func(live map[uint64]struct{}) (string, error) {
				clear(live)
				return "", dumpErr
			})
			if !errors.Is(err, dumpErr) || result.Reclaimed != 0 {
				t.Fatalf("partial dump result=%+v err=%v", result, err)
			}
			assertTestMapEntry(t, maps.redirect, key, true, "unverified redirect")
			assertTestMapEntry(t, maps.token, uint64(7), true, "unverified token")
			assertTestMapEntry(t, maps.reverse, key, true, "unverified reverse")
			assertTestMapEntry(t, maps.recovery, key, false, "unverified recovery")
		})
	}
}
