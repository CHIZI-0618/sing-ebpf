//go:build with_ebpf && (linux || android)

package singebpf_test

import (
	"fmt"
	"net/netip"

	ebpf "github.com/CHIZI-0618/sing-ebpf"
)

func ExampleCompileActionPolicy() {
	// The TC drop applies only to selected packets. The source exclusion
	// passes unless the destination requires interception.
	scope := ebpf.ActionScope{
		Default:         ebpf.DecisionIntercept,
		SourceCIDR:      []ebpf.CIDRDecision{{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Action: ebpf.DecisionPass}},
		DestinationCIDR: []ebpf.CIDRDecision{{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Action: ebpf.DecisionIntercept}},
		DestinationPort: []ebpf.PortDecision{{Protocol: ebpf.ProtocolUDP, Port: 443, Action: ebpf.DecisionIntercept, DropIfSelected: true}},
	}
	_, err := ebpf.CompileActionPolicy(ebpf.ActionPolicy{Shared: scope})
	fmt.Println(err == nil)

	// DropIfSelected cannot be combined with AfterSelectors.
	scope.DestinationPort[0].AfterSelectors = true
	_, err = ebpf.CompileActionPolicy(ebpf.ActionPolicy{Shared: scope})
	fmt.Println(err != nil)
	// Output:
	// true
	// true
}
