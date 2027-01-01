//go:build with_ebpf && (linux || android)

package core

import E "github.com/sagernet/sing/common/exceptions"

// Each update owns its canonical slices. A backend can retain them after
// publication without aliasing the caller or another backend.
func compileDestinationPassDecisions(decisions []CIDRDecision) (dualStackCIDRPrefixes, error) {
	for _, decision := range decisions {
		if !decision.Prefix.IsValid() || !decision.Action.Valid() {
			return dualStackCIDRPrefixes{}, E.New("invalid eBPF destination decision")
		}
		if decision.Action != DecisionPass {
			return dualStackCIDRPrefixes{}, E.New("destination decision updates require pass actions")
		}
	}
	return compileCIDRDecisions(decisions, DecisionPass, false)
}
