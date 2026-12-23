//go:build with_ebpf && (linux || android)

package core

import (
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
)

// Linux ifindex is a positive int32. Match SB_TC_DELIVERY_PEER.
const tcDeliveryPeer = 1 << 31

const sharedPeerSection = "classifier/shared_ingress_ethernet_peer"

var probeRedirectPeer = func() error {
	return features.HaveProgramHelper(CiliumEBPF.SchedCLS, asm.FnRedirectPeer)
}

// A peer-capable classifier still uses ordinary redirect until the runtime
// verifies the pair. Retry just this choice before giving up listener fast paths.
func loadTCIngressPrograms(programs []programSelection, states BackendSelections, load func([]programSelection) ([]*CiliumEBPF.Program, error)) ([]*CiliumEBPF.Program, error) {
	for index, candidate := range programs {
		if candidate.section != "classifier/shared_ingress_ethernet_isolated" {
			continue
		}
		state := BackendSelection{Requested: "bpf_redirect_peer", Probed: "fail", Stage: "probe"}
		if err := probeRedirectPeer(); err == nil {
			state.Probed, state.Stage = "pass", "object_load"
			programs[index].section = sharedPeerSection
			loaded, loadErr := load(programs)
			programs[index] = candidate
			if loadErr == nil {
				states["shared_redirect"] = state
				return loaded, nil
			}
			state.Reject("bpf_redirect_peer", "object_load", "redirect_peer_load_failed", loadErr)
		} else {
			state.FallbackReason = "redirect_peer_unavailable"
		}
		states["shared_redirect"] = state
		break
	}
	return load(programs)
}

func peerProgramLoaded(state BackendSelection) bool {
	return state.Probed == "pass" && state.FallbackReason == ""
}

// SharedRedirectCandidate is object-load evidence only. The private veth
// transaction must verify actual cross-namespace forwarding before activation.
func (b *TCBackend) SharedRedirectCandidate() (BackendSelection, bool) {
	b.access.RLock()
	defer b.access.RUnlock()
	return b.sharedRedirect.Snapshot(), peerProgramLoaded(b.sharedRedirect)
}
