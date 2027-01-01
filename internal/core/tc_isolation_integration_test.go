//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestTCPListenerDirectFallbackIntegration(t *testing.T) {
	requireEBPFIntegration(t, "verify listener fallback before program exposure")
	policy, err := CompileActionPolicy(ActionPolicy{
		Local: ActionScope{Default: DecisionIntercept}, Shared: ActionScope{Default: DecisionIntercept}})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := PrepareTC(TCConfig{ListenerPort: 65530, EnableLocal: true,
		EnableShared: true, EnableIPv4: true, EnableTCP: true, EnableUDP: true, Policy: policy, AssignmentCapacity: 32})
	if err != nil {
		t.Fatal(err)
	}
	old := backend.runtime.programs[tcProgramDeliveryIngress]
	backend.access.Lock()
	err = backend.useDirectTCPListenersLocked()
	backend.access.Unlock()
	if err != nil {
		backend.Close()
		t.Fatal(err)
	}
	if backend.SelectionSnapshot().ListenerLookupMode != "direct" || old.FD() != -1 || backend.DeliveryIngressProgramFD() < 0 {
		t.Fatal("fallback did not replace/close the old delivery program")
	}
	backend.access.Lock()
	err = backend.useDirectTCPListenersLocked()
	backend.access.Unlock()
	if err == nil {
		t.Fatal("fallback replaced an exposed program")
	}
	if err = backend.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestUDPListenerSockmapFallbackIntegration(t *testing.T) {
	requireEBPFIntegration(t, "register a UDP listener in the optional SOCKMAP")
	policy, err := CompileActionPolicy(ActionPolicy{Local: ActionScope{Default: DecisionIntercept}})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := PrepareTC(TCConfig{ListenerPort: 65530, EnableLocal: true,
		EnableIPv4: true, EnableTCP: false, EnableUDP: true, Policy: policy, AssignmentCapacity: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	raw, err := listener.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var registerErr error
	if err = raw.Control(func(fd uintptr) {
		registerErr = backend.RegisterUDPListener(false, int(fd))
	}); err != nil {
		t.Fatal(err)
	}
	if registerErr != nil {
		t.Fatal(registerErr)
	}
	if mode := backend.UDPListenerLookupMode(); mode != "sockmap" && mode != "direct" {
		t.Fatalf("unexpected UDP listener lookup mode %q", mode)
	}
	if state := backend.SelectionSnapshot().Selections["udp_listener"]; !state.Verified || state.Selected != backend.UDPListenerLookupMode() {
		t.Fatalf("actual listener registration not reflected in selection: %+v", state)
	}
}

func TestTCIsolatedVerifierIntegration(t *testing.T) {
	requireEBPFIntegration(t, "load tuple-preserving namespace TC programs")
	for _, legacy := range []bool{false, true} {
		for _, tcp := range []bool{false, true} {
			for _, process := range []bool{false, true} {
				policy, err := CompileActionPolicy(ActionPolicy{
					Local: ActionScope{Default: DecisionIntercept}, Shared: ActionScope{Default: DecisionIntercept}})
				if err != nil {
					t.Fatal(err)
				}
				backend, err := prepareTC(TCConfig{ListenerPort: 65530, EnableLocal: true, EnableShared: true,
					EnableIPv4: true, EnableLocalIPv6: true, EnableSharedIPv6: true, EnableTCP: tcp, EnableUDP: true,
					Policy: policy, TrackProcess: process, AssignmentCapacity: 32}, legacy)
				if err != nil {
					t.Fatalf("legacy=%v tcp=%v process=%v: %+v", legacy, tcp, process, err)
				}
				if backend.DeliveryIngressProgramFD() < 0 || backend.IsolatedReturnProgramFD() < 0 {
					t.Fatal("missing isolation programs")
				}
				if err = backend.Close(); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

func TestTCLocalMarkAndNetnsFilterVerifierIntegration(t *testing.T) {
	requireEBPFIntegration(t, "load local TC mark and network namespace filters")
	if err := probeTCNetnsCookie(); errors.Is(err, CiliumEBPF.ErrNotSupported) {
		t.Skip("kernel lacks bpf_get_netns_cookie for TC classifiers")
	} else if err != nil {
		t.Fatalf("probe bpf_get_netns_cookie for TC: %v", err)
	}
	cookie, err := currentNetnsCookie()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := CompileActionPolicy(ActionPolicy{Local: ActionScope{Default: DecisionIntercept}})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := PrepareTC(TCConfig{
		ListenerPort: 65530,
		EnableLocal:  true,
		EnableIPv4:   true,
		EnableTCP:    true,
		Policy:       policy,
		BypassMarks:  []MarkMatch{{Mark: 0x40000000, Mask: 0xf0000000}},
		FilterNetns:  true,
		NetnsCookie:  cookie,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = backend.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestTCLocalBypassMarkProgramRunIntegration(t *testing.T) {
	requireEBPFIntegration(t, "run local TC mark bypass in the kernel")
	requireTCSocketAssignment(t)
	policy, err := CompileActionPolicy(ActionPolicy{Local: ActionScope{Default: DecisionIntercept}})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := PrepareTC(TCConfig{
		ListenerPort:      65530,
		EnableLocal:       true,
		EnableIPv4:        true,
		EnableTCP:         true,
		EnableUDP:         true,
		EnableLocalIPv6:   true,
		DeliveryInterface: 1,
		Policy:            policy,
		BypassMarks:       []MarkMatch{{Mark: 0x40000000, Mask: 0xf0000000}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	if err = backend.Enable(); err != nil {
		t.Fatal(err)
	}
	program := backend.LocalEgressProgram(TCLinkFramingEthernet)
	src4, dst4 := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.10")
	src6, dst6 := netip.MustParseAddr("2001:db8:1::10"), netip.MustParseAddr("2001:db8:2::10")
	for name, packet := range map[string][]byte{
		"tcp4": testIPv4TCPPacket(src4, dst4, 53000, 443),
		"udp4": checksumTestUDPPacket(src4, dst4, 53001, 443, false),
		"tcp6": testIPv6TCPPacket(src6, dst6, 53002, 443, nil),
		"udp6": checksumTestUDPPacket(src6, dst6, 53003, 443, false),
	} {
		for _, test := range []struct {
			name string
			mark uint32
			want uint32
		}{
			{name: "matched mark bypasses", mark: 0x4abc1234, want: testTCActUnspec},
			{name: "cleared mark follows policy", mark: 0, want: testTCActRedirect},
			{name: "lower routing bits alone follow policy", mark: 0x000f1234, want: testTCActRedirect},
			{name: "unmatched mark follows policy", mark: 0x1abc1234, want: testTCActRedirect},
		} {
			t.Run(name+"/"+test.name, func(t *testing.T) {
				context := tcTestRunContext{Mark: test.mark}
				// Leave room for newer kernels to return the full __sk_buff.
				var output struct {
					tcTestRunContext
					Padding [64]uint32
				}
				options := &CiliumEBPF.RunOptions{ContextOut: &output, Data: packet, DataOut: make([]byte, len(packet)+256), Context: context}
				action, runErr := program.Run(options)
				if runErr != nil {
					t.Fatal(runErr)
				}
				if output.Mark != test.mark {
					t.Fatalf("mark changed from %#x to %#x", test.mark, output.Mark)
				}
				if action != test.want {
					t.Fatalf("TC action=%d, want %d", action, test.want)
				}
			})
		}
	}
}

// tcTestRunContext matches the input prefix of the kernel's __sk_buff test-run
// context through tc_index. The test varies only mark; all other fields remain
// zero so the packet is treated as local egress.
type tcTestRunContext struct {
	Len            uint32
	PacketType     uint32
	Mark           uint32
	QueueMapping   uint32
	Protocol       uint32
	VLANPresent    uint32
	VLANTCI        uint32
	VLANProto      uint32
	Priority       uint32
	IngressIfindex uint32
	Ifindex        uint32
	TCIndex        uint32
}

func TestTCPListenerMixedLookupModeIntegration(t *testing.T) {
	requireEBPFIntegration(t, "register a plain TCP and an MPTCP listener")
	policy, err := CompileActionPolicy(ActionPolicy{Local: ActionScope{Default: DecisionIntercept}})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := PrepareTC(TCConfig{ListenerPort: 65530, EnableLocal: true, EnableIPv4: true,
		EnableLocalIPv6: true, EnableTCP: true, EnableUDP: true, Policy: policy, AssignmentCapacity: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	if backend.SelectionSnapshot().ListenerLookupMode != "sockmap" {
		t.Skip("the kernel has no SOCKMAP listener lookup")
	}
	register := func(network string, mptcp bool) int {
		var config net.ListenConfig
		config.SetMultipathTCP(mptcp)
		listener, err := config.Listen(context.Background(), network, ":0")
		if err != nil {
			t.Skipf("listen on %s: %v", network, err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		raw, err := listener.(*net.TCPListener).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var protocol int
		var registerErr error
		if err = raw.Control(func(fd uintptr) {
			protocol, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PROTOCOL)
			registerErr = backend.RegisterTCPListener(network == "tcp6", int(fd))
		}); err != nil {
			t.Fatal(err)
		}
		if registerErr != nil {
			t.Fatal(registerErr)
		}
		return protocol
	}
	register("tcp4", false)
	if mode := backend.SelectionSnapshot().ListenerLookupMode; mode != "sockmap" {
		t.Fatalf("lookup mode with a plain listener = %q, want sockmap", mode)
	}
	if register("tcp6", true) != unix.IPPROTO_MPTCP {
		t.Skip("the kernel does not provide MPTCP listeners")
	}
	if mode := backend.SelectionSnapshot().ListenerLookupMode; mode != "mixed" {
		t.Fatalf("lookup mode = %q, want mixed", mode)
	}
	// Re-registering the IPv4 family with an MPTCP listener clears its
	// SOCKMAP slot, leaving both families found by port.
	register("tcp4", true)
	if mode := backend.SelectionSnapshot().ListenerLookupMode; mode != "direct" {
		t.Fatalf("lookup mode = %q, want direct", mode)
	}
}
