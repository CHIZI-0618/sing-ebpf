//go:build with_ebpf && (linux || android)

package core

import (
	"net/netip"

	E "github.com/sagernet/sing/common/exceptions"
)

func compileDestinationPassDecisions(decisions []CIDRDecision) (dualStackCIDRPrefixes, error) {
	prefixes := make([]netip.Prefix, 0, len(decisions))
	for _, decision := range decisions {
		if !decision.Prefix.IsValid() || !decision.Action.Valid() {
			return dualStackCIDRPrefixes{}, E.New("invalid eBPF destination decision")
		}
		if decision.Action != DecisionPass {
			return dualStackCIDRPrefixes{}, E.New("destination decision updates require pass actions")
		}
		prefixes = append(prefixes, decision.Prefix)
	}
	ipv4, ipv6, err := compileCIDRPrefixes(prefixes)
	return dualStackCIDRPrefixes{ipv4: ipv4, ipv6: ipv6}, err
}
