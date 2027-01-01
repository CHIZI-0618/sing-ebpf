//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	CiliumEBPF "github.com/cilium/ebpf"
)

func TestTCProgramRunIntegration(t *testing.T) {
	requireEBPFIntegration(t, "run unified TC eBPF programs in the kernel")
	requireTCSocketAssignment(t)
	policy, err := CompileActionPolicy(ActionPolicy{
		Local: ActionScope{Default: DecisionIntercept},
		Shared: ActionScope{
			DestinationPort: []PortDecision{{Protocol: ProtocolTCP, Port: 53, Action: DecisionIntercept, AfterSelectors: true}},
			Default:         DecisionPass,
			DestinationCIDR: []CIDRDecision{{Prefix: netip.MustParsePrefix("192.168.0.0/16"), Action: DecisionPass}, {Prefix: netip.MustParsePrefix("198.18.0.0/15"), Action: DecisionIntercept}},
			SourceMAC:       []MACDecision{{Address: MACAddress{0x02, 0, 0, 0, 0, 1}, Action: DecisionIntercept}},
			SourceCIDR:      []CIDRDecision{{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Action: DecisionIntercept}, {Prefix: netip.MustParsePrefix("203.0.113.0/24"), Action: DecisionPass}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := PrepareTC(TCConfig{
		DeliveryInterface: 1,
		ListenerPort:      65531,
		EnableShared:      true,
		EnableIPv4:        true,
		EnableTCP:         true,
		Policy:            policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	if got := backend.runtime.maps["tc_udp_lookup"].MaxEntries(); got != 1 {
		t.Fatalf("TCP-only UDP mirror capacity = %d", got)
	}
	if err = backend.Enable(); err != nil {
		t.Fatal(err)
	}
	sharedIngress := backend.runtime.programs[tcProgramSharedIngressEthernet]

	selected := testIPv4TCPPacket(
		netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("203.0.113.10"), 53000, 443,
	)
	action, _ := runTCProgram(t, sharedIngress, selected)
	if action != testTCActRedirect {
		t.Fatalf("selected flow did not reach socket assignment: action=%d", action)
	}
	assignmentMap := backend.runtime.maps["tc_assignment"]
	var assignmentKey tcAssignKey
	var firstAssignment TCAssignment
	iterator := assignmentMap.Iterate()
	found := iterator.Next(&assignmentKey, &firstAssignment)
	if err = iterator.Err(); err != nil {
		t.Fatal(err)
	}
	if !found || firstAssignment.Generation == 0 {
		t.Fatalf("selected flow has no generation: found=%v assignment=%+v", found, firstAssignment)
	}
	if err = assignmentMap.Delete(&assignmentKey); err != nil {
		t.Fatal(err)
	}
	action, _ = runTCProgram(t, sharedIngress, selected)
	if action != testTCActRedirect {
		t.Fatalf("recreated flow did not reach socket assignment: action=%d", action)
	}
	var recreatedAssignment TCAssignment
	if err = assignmentMap.Lookup(&assignmentKey, &recreatedAssignment); err != nil {
		t.Fatal(err)
	}
	if recreatedAssignment.Generation == 0 || recreatedAssignment.Generation == firstAssignment.Generation {
		t.Fatalf("assignment generation repeated after delete/recreate: before=%d after=%d", firstAssignment.Generation, recreatedAssignment.Generation)
	}

	matchedCIDR := append([]byte(nil), selected...)
	matchedCIDR[11] = 2
	// A different client must use a distinct tuple: return routes deliberately
	// reject one tuple claimed by different source MACs.
	binary.BigEndian.PutUint16(matchedCIDR[34:36], 54000)
	action, _ = runTCProgram(t, sharedIngress, matchedCIDR)
	if action != testTCActRedirect {
		t.Fatalf("source CIDR match did not select a client without the included MAC: action=%d", action)
	}

	unselectedClient := testIPv4TCPPacket(
		netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("203.0.113.10"), 53001, 443,
	)
	// testIPv4TCPPacket uses the included MAC by default. Change it here so
	// this case really exercises a client matching neither source selector.
	unselectedClient[11] = 2
	action, _ = runTCProgram(t, sharedIngress, unselectedClient)
	if action != testTCActUnspec {
		t.Fatalf("client matching neither source selector was intercepted: action=%d", action)
	}

	excludedCIDR := testIPv4TCPPacket(
		netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("203.0.113.20"), 53002, 443,
	)
	action, _ = runTCProgram(t, sharedIngress, excludedCIDR)
	if action != testTCActUnspec {
		t.Fatalf("excluded source CIDR was intercepted despite matching the included MAC: action=%d", action)
	}

	private := testIPv4TCPPacket(
		netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.168.1.1"), 53003, 443,
	)
	action, _ = runTCProgram(t, sharedIngress, private)
	if action != testTCActUnspec {
		t.Fatalf("private destination was intercepted: action=%d", action)
	}

	forceIntercept := testIPv4TCPPacket(
		netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.18.1.1"), 53004, 443,
	)
	forceIntercept[11] = 2
	action, _ = runTCProgram(t, sharedIngress, forceIntercept)
	if action != testTCActRedirect {
		t.Fatalf("ForceIntercept did not override source and private bypass: action=%d", action)
	}

	if _, err = backend.UpdateSharedDestinationDecisions([]CIDRDecision{{Prefix: netip.MustParsePrefix("1.1.1.0/24"), Action: DecisionPass}}); err != nil {
		t.Fatal(err)
	}
	bypassedHTTPS := testIPv4TCPPacket(
		netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("1.1.1.1"), 53005, 443,
	)
	action, _ = runTCProgram(t, sharedIngress, bypassedHTTPS)
	if action != testTCActUnspec {
		t.Fatalf("destination bypass policy did not bypass HTTPS: action=%d", action)
	}
	respectedDNS := testIPv4TCPPacket(
		netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("1.1.1.1"), 53006, 53,
	)
	action, _ = runTCProgram(t, sharedIngress, respectedDNS)
	if action != testTCActRedirect {
		t.Fatalf("respect_policy DNS did not override destination bypass: action=%d", action)
	}

}

func TestForceInterceptPolicyPrecedenceIntegration(t *testing.T) {
	requireEBPFIntegration(t, "verify ForceIntercept policy precedence in every TC data plane")
	// Each family carries two force-intercept prefixes, and only the first
	// of each is answered by ICMP echo reply.
	destinations := []CIDRDecision{
		{Prefix: netip.MustParsePrefix("192.168.0.0/16"), Action: DecisionPass},
		{Prefix: netip.MustParsePrefix("198.18.0.0/15"), Action: DecisionIntercept, EchoReply: true},
		{Prefix: netip.MustParsePrefix("fd00:198:18::/48"), Action: DecisionIntercept, EchoReply: true},
		{Prefix: netip.MustParsePrefix("100.64.0.0/10"), Action: DecisionIntercept},
		{Prefix: netip.MustParsePrefix("fd7a:115c:a1e0::/48"), Action: DecisionIntercept},
	}
	policy, err := CompileActionPolicy(ActionPolicy{
		Local:  ActionScope{Default: DecisionIntercept, DestinationPort: []PortDecision{{Protocol: ProtocolTCP, Port: 53, Action: DecisionPass}}, DestinationCIDR: destinations},
		Shared: ActionScope{Default: DecisionIntercept, DestinationPort: []PortDecision{{Protocol: ProtocolTCP, Port: 53, Action: DecisionPass}}, DestinationCIDR: destinations, SourceMAC: []MACDecision{{Address: MACAddress{0x02, 0, 0, 0, 0, 3}, Action: DecisionIntercept}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	bypass := []CIDRDecision{
		{Prefix: netip.MustParsePrefix("198.18.0.0/15"), Action: DecisionPass},
		{Prefix: netip.MustParsePrefix("fd00:198:18::/48"), Action: DecisionPass},
		{Prefix: netip.MustParsePrefix("100.64.0.0/10"), Action: DecisionPass},
		{Prefix: netip.MustParsePrefix("fd7a:115c:a1e0::/48"), Action: DecisionPass},
	}

	t.Run("socket_assign", func(t *testing.T) {
		requireTCSocketAssignment(t)
		backend, err := PrepareTC(TCConfig{
			DeliveryInterface: 1,
			ListenerPort:      65531,
			EnableShared:      true,
			EnableIPv4:        true,
			EnableSharedIPv6:  true,
			EnableTCP:         true,
			Policy:            policy,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = backend.Close() })
		if _, err = backend.UpdateSharedDestinationDecisions(bypass); err != nil {
			t.Fatal(err)
		}
		if err = backend.Enable(); err != nil {
			t.Fatal(err)
		}
		program := backend.runtime.programs[tcProgramSharedIngressEthernet]
		for name, packet := range forceInterceptPolicyPrecedencePackets() {
			t.Run(name, func(t *testing.T) {
				action, _ := runTCProgram(t, program, packet)
				if action != testTCActRedirect {
					t.Fatalf("ForceIntercept did not override DNS, source, port, private, and CIDR bypass: action=%d", action)
				}
			})
		}
	})

	t.Run("packet_rewrite", func(t *testing.T) {
		backend, err := PrepareSharedPacketRewrite(SharedPacketRewriteConfig{
			ListenerPort: 65531,
			EnableTCP:    true,
			RedirectIPv4: netip.MustParsePrefix("127.128.0.0/9"),
			RedirectIPv6: netip.MustParsePrefix("fd53:696e:672d:626f::/64"),
			Policy:       policy,
			MapCapacity:  DefaultSharedPacketRewriteMapCapacity(),
			UDPTimeout:   time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = backend.Close() })
		if _, err = backend.UpdateDestinationDecisions(bypass); err != nil {
			t.Fatal(err)
		}
		if err = backend.Enable(); err != nil {
			t.Fatal(err)
		}
		program := backend.runtime.programs[sharedNetworkProgramIngress]
		for name, packet := range forceInterceptPolicyPrecedencePackets() {
			t.Run(name, func(t *testing.T) {
				_, output := runTCProgram(t, program, packet)
				if bytes.Equal(output, packet) {
					t.Fatal("ForceIntercept packet was not rewritten after matching lower-priority bypass policies")
				}
			})
		}
	})
}

func forceInterceptPolicyPrecedencePackets() map[string][]byte {
	return map[string][]byte{
		"IPv4": testIPv4TCPPacket(
			netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.18.1.1"), 53000, 53,
		),
		"IPv6": testIPv6TCPPacket(
			netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("fd00:198:18::1"), 53001, 53, nil,
		),
		"IPv4 second prefix": testIPv4TCPPacket(
			netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("100.64.1.1"), 53002, 53,
		),
		"IPv6 second prefix": testIPv6TCPPacket(
			netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("fd7a:115c:a1e0::1"), 53003, 53, nil,
		),
	}
}

func TestTCIPv6PathIsolationIntegration(t *testing.T) {
	requireEBPFIntegration(t, "verify TC eBPF IPv6 path isolation")
	requireTCSocketAssignment(t)
	packet := testIPv6TCPPacket(
		netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("2001:4860:4860::8888"), 53000, 443, nil,
	)
	for _, testCase := range []struct {
		name       string
		config     TCConfig
		program    int
		wantAction uint32
	}{
		{
			// IPv6 selection is scoped to the ingress/egress role.
			"shared IPv6 disabled on shared program",
			TCConfig{EnableShared: true, EnableIPv4: true, EnableTCP: true},
			tcProgramSharedIngressEthernet,
			testTCActUnspec,
		},
		{
			"shared enabled on shared program",
			TCConfig{EnableShared: true, EnableIPv4: true, EnableSharedIPv6: true, EnableTCP: true},
			tcProgramSharedIngressEthernet,
			testTCActRedirect,
		},
		{
			"local enabled on local program",
			TCConfig{EnableLocal: true, EnableIPv4: true, EnableLocalIPv6: true, EnableTCP: true},
			tcProgramLocalEgressEthernet,
			testTCActRedirect,
		},
		{
			"local IPv6 disabled on local program",
			TCConfig{EnableLocal: true, EnableIPv4: true, EnableTCP: true},
			tcProgramLocalEgressEthernet,
			testTCActUnspec,
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			testCase.config.ListenerPort = 65531
			testCase.config.DeliveryInterface = 1
			backend, err := PrepareTC(testCase.config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = backend.Close() })
			if err = backend.Enable(); err != nil {
				t.Fatal(err)
			}
			action, _ := runTCProgram(t, backend.runtime.programs[testCase.program], packet)
			if action != testCase.wantAction {
				t.Fatalf("unexpected action: %d != %d", action, testCase.wantAction)
			}
		})
	}
}

func TestTCFragmentPolicyIntegration(t *testing.T) {
	requireEBPFIntegration(t, "verify TC eBPF fragment policy")
	requireTCSocketAssignment(t)
	backend, err := PrepareTC(TCConfig{
		DeliveryInterface: 1,
		ListenerPort:      65531,
		EnableShared:      true,
		EnableIPv4:        true,
		EnableSharedIPv6:  true,
		EnableTCP:         true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	if err = backend.Enable(); err != nil {
		t.Fatal(err)
	}
	sharedIngress := backend.runtime.programs[tcProgramSharedIngressEthernet]

	ipv4First := testIPv4TCPPacket(
		netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("203.0.113.10"), 53000, 443,
	)
	binary.BigEndian.PutUint16(ipv4First[20:22], 0x2000)
	ipv4Later := append([]byte(nil), ipv4First...)
	binary.BigEndian.PutUint16(ipv4Later[20:22], 1)
	for name, packet := range map[string][]byte{
		"IPv4 first fragment": ipv4First,
		"IPv4 later fragment": ipv4Later,
	} {
		t.Run(name, func(t *testing.T) {
			action, _ := runTCProgram(t, sharedIngress, packet)
			if action != testTCActUnspec {
				t.Fatalf("fragment was intercepted: action=%d", action)
			}
		})
	}

	moreFragments := uint16(1)
	laterFragment := uint16(8)
	atomicFragment := uint16(0)
	for _, testCase := range []struct {
		name       string
		fragment   *uint16
		wantAction uint32
	}{
		{"IPv6 first fragment", &moreFragments, testTCActUnspec},
		{"IPv6 later fragment", &laterFragment, testTCActUnspec},
		{"IPv6 atomic fragment", &atomicFragment, testTCActRedirect},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			packet := testIPv6TCPPacket(
				netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("2001:4860:4860::8888"),
				53000, 443, testCase.fragment,
			)
			action, _ := runTCProgram(t, sharedIngress, packet)
			if action != testCase.wantAction {
				t.Fatalf("unexpected action: %d != %d", action, testCase.wantAction)
			}
		})
	}
}

func TestSharedPacketRewriteFragmentPolicyIntegration(t *testing.T) {
	requireEBPFIntegration(t, "verify shared packet-rewrite fragment policy")
	backend, err := PrepareSharedPacketRewrite(SharedPacketRewriteConfig{
		ListenerPort: 65531,
		EnableTCP:    true,
		RedirectIPv4: netip.MustParsePrefix("127.128.0.0/9"),
		RedirectIPv6: netip.MustParsePrefix("fd53:696e:672d:626f::/64"),
		Policy:       newTestSharedNetworkForceInterceptPolicy(t, "198.18.0.0/15"),
		MapCapacity:  DefaultSharedPacketRewriteMapCapacity(),
		UDPTimeout:   time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	if err = backend.Enable(); err != nil {
		t.Fatal(err)
	}

	ingress := backend.runtime.programs[sharedNetworkProgramIngress]
	egress := backend.runtime.programs[sharedNetworkProgramEgress]
	ipv4Ingress := testIPv4TCPPacket(
		netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.18.1.1"), 53000, 443,
	)
	binary.BigEndian.PutUint16(ipv4Ingress[20:22], 0x2000)
	ipv4Egress := testIPv4TCPPacket(
		netip.MustParseAddr("127.128.0.1"), netip.MustParseAddr("192.0.2.10"), 65531, 53000,
	)
	binary.BigEndian.PutUint16(ipv4Egress[20:22], 0x2000)
	moreFragments := uint16(1)
	ipv6Ingress := testIPv6TCPPacket(
		netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("fd00:198:18::1"), 53000, 443, &moreFragments,
	)
	ipv6Egress := testIPv6TCPPacket(
		netip.MustParseAddr("fd53:696e:672d:626f::1"), netip.MustParseAddr("2001:db8::10"), 65531, 53000, &moreFragments,
	)
	for _, testCase := range []struct {
		name    string
		program *CiliumEBPF.Program
		packet  []byte
	}{
		{"IPv4 ingress fragment", ingress, ipv4Ingress},
		{"IPv4 egress fragment", egress, ipv4Egress},
		{"IPv6 ingress fragment", ingress, ipv6Ingress},
		{"IPv6 egress fragment", egress, ipv6Egress},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			action, _ := runTCProgram(t, testCase.program, testCase.packet)
			if action != testTCActUnspec {
				t.Fatalf("fragment was not passed symmetrically: action=%d", action)
			}
		})
	}

	if passes, err := backend.IngressFragmentPasses(); err != nil {
		t.Fatal(err)
	} else if passes != 2 {
		t.Fatalf("ingress fragment passes = %d, want 2", passes)
	}
	if passes, err := backend.EgressFragmentPasses(); err != nil {
		t.Fatal(err)
	} else if passes != 2 {
		t.Fatalf("egress fragment passes = %d, want 2", passes)
	}
}

// The shared return path grows and shrinks headroom before bpf_redirect; the
// reply must still leave byte-identical apart from the rewritten MACs.
func TestTCIsolatedReturnFailureClassificationIntegration(t *testing.T) {
	requireEBPFIntegration(t, "classify isolated TC return lookup failures")
	requireTCSocketAssignment(t)
	policy, err := CompileActionPolicy(ActionPolicy{Shared: ActionScope{Default: DecisionIntercept}})
	if err != nil {
		t.Fatal(err)
	}
	for _, reason := range []string{"flow_missing", "generation_mismatch", "fragment_missing", "fragment_expired"} {
		t.Run(reason, func(t *testing.T) {
			backend, err := PrepareTC(TCConfig{DeliveryInterface: 1, ListenerPort: 65532, EnableShared: true, EnableIPv4: true, EnableTCP: true, Policy: policy})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = backend.Close() })
			if err = backend.Enable(); err != nil {
				t.Fatal(err)
			}
			client, server := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("203.0.113.10")
			reply := testIPv4TCPPacket(server, client, 443, 53000)
			key, err := makeTCAssignKey(ProtocolTCP, netip.AddrPortFrom(server, 443), netip.AddrPortFrom(client, 53000), 0)
			if err != nil {
				t.Fatal(err)
			}
			switch reason {
			case "generation_mismatch":
				key.InterfaceIndex = backend.control.NetworkGeneration
				if err = backend.runtime.maps["tc_return"].Put(key, tcReturnValue{NetworkGeneration: backend.control.NetworkGeneration + 1}); err != nil {
					t.Fatal(err)
				}
			case "fragment_missing", "fragment_expired":
				binary.BigEndian.PutUint16(reply[18:20], 0x1234)
				binary.BigEndian.PutUint16(reply[20:22], 1)
				key.SourcePort, key.DestinationPort = 0, 0
				key.InterfaceIndex = 0x1234
				if reason == "fragment_expired" {
					if err = backend.runtime.maps["tc_return_frag"].Put(key, tcReturnValue{LastSeenNS: 1, NetworkGeneration: backend.control.NetworkGeneration}); err != nil {
						t.Fatal(err)
					}
				}
			}
			if action, _ := runTCProgram(t, backend.runtime.programs[tcProgramIsolatedReturn], reply); action != testTCActShot {
				t.Fatalf("invalid reply action = %d, want drop", action)
			}
			stats, err := backend.Stats()
			if err != nil {
				t.Fatal(err)
			}
			classified := map[string]uint64{
				"flow_missing": stats.ReturnFlowMissing, "generation_mismatch": stats.ReturnGenerationMismatch,
				"fragment_missing": stats.ReturnFragmentMissing, "fragment_expired": stats.ReturnFragmentExpired,
			}
			if classified[reason] != 1 || stats.ReturnFlowMissing+stats.ReturnGenerationMismatch+stats.ReturnFragmentMissing+stats.ReturnFragmentExpired != 1 {
				t.Fatalf("return failure classified incorrectly: %+v", stats)
			}
		})
	}
}

func TestTCIsolatedSharedReturnIntegration(t *testing.T) {
	requireEBPFIntegration(t, "run the isolated return program on a shared reply")
	requireTCSocketAssignment(t)
	policy, err := CompileActionPolicy(ActionPolicy{Local: ActionScope{Default: DecisionIntercept}, Shared: ActionScope{Default: DecisionIntercept}})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := PrepareTC(TCConfig{DeliveryInterface: 1, ListenerPort: 65532, EnableShared: true, EnableIPv4: true, EnableTCP: true, Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	if err = backend.Enable(); err != nil {
		t.Fatal(err)
	}
	client, server := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("203.0.113.10")
	request := testIPv4TCPPacket(client, server, 53000, 443)
	if action, _ := runTCProgram(t, backend.runtime.programs[tcProgramSharedIngressEthernet], request); action != testTCActRedirect {
		t.Fatalf("request did not reach socket assignment: action=%d", action)
	}
	reply := testIPv4TCPPacket(server, client, 443, 53000)
	copy(reply[0:12], []byte{0xaa, 0, 0, 0, 0, 1, 0xaa, 0, 0, 0, 0, 2})
	action, output := runTCProgram(t, backend.runtime.programs[tcProgramIsolatedReturn], reply)
	if action != testTCActRedirect {
		t.Fatalf("reply was not redirected: action=%d", action)
	}
	if !bytes.Equal(output[0:6], request[6:12]) || !bytes.Equal(output[6:12], request[0:6]) {
		t.Fatalf("reply MACs = %x, want destination %x source %x", output[0:12], request[6:12], request[0:6])
	}
	if !bytes.Equal(output[12:], reply[12:]) {
		t.Fatalf("reply payload changed:\n got %x\nwant %x", output[12:], reply[12:])
	}
}

// Drive the same tuple through both delivery modes. The consumer sees the
// same path and cookie, while lookup must never depend on an absent mirror.
func TestTCPrivateUDPMirrorTransitionIntegration(t *testing.T) {
	requireEBPFIntegration(t, "test private UDP assignment publication")
	requireTCSocketAssignment(t)
	policy, err := CompileActionPolicy(ActionPolicy{Shared: ActionScope{Default: DecisionIntercept}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := PrepareTC(TCConfig{ListenerPort: 65531, EnableShared: true, EnableIPv4: true, EnableUDP: true, Policy: policy, AssignmentCapacity: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	source, dest := netip.MustParseAddrPort("192.0.2.1:42000"), netip.MustParseAddrPort("203.0.113.22:443")
	packet := checksumTestUDPPacket(source.Addr(), dest.Addr(), source.Port(), dest.Port(), false)
	key, err := makeTCAssignKey(ProtocolUDP, source, dest, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Enable(); err != nil {
		t.Fatal(err)
	}
	var previous TCAssignment
	for i, step := range []struct{ private, release, mirrored bool }{
		{true, false, false}, {false, false, false}, {false, true, true}, {true, true, false}, {false, true, true},
	} {
		if err = b.SetDeliveryTarget(1, MACAddress{}, false, step.private); err != nil {
			t.Fatal(err)
		}
		if step.release {
			if ok, err := b.RemoveAssignmentIfMatch(ProtocolUDP, source, dest, 0, previous); err != nil || !ok {
				t.Fatalf("step %d release=%v err=%v", i, ok, err)
			}
		}
		action, _ := runTCProgram(t, b.runtime.programs[tcProgramSharedIngressEthernet], packet)
		if action != testTCActRedirect {
			t.Fatalf("step %d action=%d", i, action)
		}
		current, err := b.LookupAssignment(ProtocolUDP, source, dest, 0, false)
		if err != nil || current.Path != TCPathShared || current.SourceMACValid != 1 || (i > 0 && (current.Generation == previous.Generation) == step.release) {
			t.Fatalf("step %d assignment=%+v previous=%+v err=%v", i, current, previous, err)
		}
		var mirror TCAssignment
		err = b.runtime.maps["tc_udp_lookup"].Lookup(&key, &mirror)
		if step.mirrored && (err != nil || current.Generation != mirror.Generation) || !step.mirrored && !errors.Is(err, CiliumEBPF.ErrKeyNotExist) {
			t.Fatalf("step %d mirror=%+v err=%v", i, mirror, err)
		}
		previous = current
	}
}

// Compare actual non-preallocated map entries after identical bursts. Memlock
// accounting varies by kernel, so only the entry counts are assertions.
func TestTCPrivateUDPMirrorFootprintIntegration(t *testing.T) {
	requireEBPFIntegration(t, "measure UDP listener mirror occupancy")
	requireTCSocketAssignment(t)
	const flows = 4096
	for _, private := range []bool{false, true} {
		t.Run(map[bool]string{false: "tuple", true: "private"}[private], func(t *testing.T) {
			policy, err := CompileActionPolicy(ActionPolicy{Shared: ActionScope{Default: DecisionIntercept}})
			if err != nil {
				t.Fatal(err)
			}
			b, err := PrepareTC(TCConfig{ListenerPort: 65531, EnableShared: true, EnableIPv4: true, EnableUDP: true, Policy: policy, AssignmentCapacity: flows})
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			if err = b.SetDeliveryTarget(1, MACAddress{}, false, private); err != nil {
				t.Fatal(err)
			}
			if err = b.Enable(); err != nil {
				t.Fatal(err)
			}
			for i := range flows {
				packet := checksumTestUDPPacket(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("203.0.113.22"), uint16(20000+i), 443, false)
				if action, _ := runTCProgram(t, b.runtime.programs[tcProgramSharedIngressEthernet], packet); action != testTCActRedirect {
					t.Fatalf("flow %d action %d", i, action)
				}
			}
			for _, name := range []string{"tc_assignment", "tc_udp_lookup"} {
				m := b.runtime.maps[name]
				info, err := m.Info()
				if err != nil {
					t.Fatal(err)
				}
				memory, available := info.Memlock()
				iterator := m.Iterate()
				var key tcAssignKey
				var value TCAssignment
				count := 0
				for iterator.Next(&key, &value) {
					count++
				}
				if err = iterator.Err(); err != nil {
					t.Fatal(err)
				}
				want := flows
				if name == "tc_udp_lookup" && private {
					want = 0
				}
				t.Logf("%s entries=%d memlock_bytes=%d available=%v", name, count, memory, available)
				if count != want {
					t.Fatalf("%s: want %d entries", name, want)
				}
			}
		})
	}
}
