//go:build with_ebpf && (linux || android)

package core

import (
	selectionModel "github.com/CHIZI-0618/sing-ebpf/internal/selection"
	CiliumEBPF "github.com/cilium/ebpf"
)

type (
	BackendSelections = selectionModel.BackendSelections
	BackendSelection  = selectionModel.BackendSelection
)

type tcLoadCandidate struct {
	LegacyTCP bool
	Storage   bool
	Sockmap   bool
}

// selectTCResources preserves the production retry order while making actual
// load failures testable without privileged maps or global test hooks.
func selectTCResources(candidate tcLoadCandidate, states BackendSelections,
	load func(tcLoadCandidate) (map[string]*CiliumEBPF.Map, []*CiliumEBPF.Program, error),
) (map[string]*CiliumEBPF.Map, []*CiliumEBPF.Program, tcLoadCandidate, error) {
	preferredStorage := candidate.Storage
	for {
		maps, programs, err := load(candidate)
		if err == nil {
			return maps, programs, candidate, nil
		}
		switch {
		case candidate.Storage:
			rejectBackend(states, "self_visibility", "sk_storage", "object_load", "tc_storage_object_load_failed", err)
			candidate.Storage = false
		case !candidate.LegacyTCP:
			rejectBackend(states, "tcp_listener", "sockmap", "object_load", "tcp_sockmap_object_load_failed", err)
			candidate.LegacyTCP, candidate.Storage = true, preferredStorage
		case candidate.Sockmap:
			rejectBackend(states, "tcp_listener", "sockmap", "object_load", "tcp_sockmap_unavailable", err)
			rejectBackend(states, "udp_listener", "sockmap", "object_load", "udp_sockmap_unavailable", err)
			rejectBackend(states, "udp_sk_lookup", "sk_lookup", "object_load", "sockmap_unavailable", nil)
			candidate.Sockmap, candidate.LegacyTCP, candidate.Storage = false, true, preferredStorage
		default:
			return nil, nil, candidate, err
		}
	}
}

func probeStatus(supported bool) string {
	if supported {
		return "pass"
	}
	return "fail"
}

func rejectBackend(states BackendSelections, name, candidate, stage, reason string, err error) {
	if states == nil {
		return
	}
	s := states[name]
	s.Reject(candidate, stage, reason, err)
	states[name] = s
}

// Selections reads the effective object and listener state under one lock.
// It performs no feature probes, map inspection or syscalls.
func (b *TCBackend) Selections() BackendSelections {
	if b == nil {
		return nil
	}
	b.access.RLock()
	defer b.access.RUnlock()
	return b.selectionsLocked()
}

func (b *TCBackend) selectionsLocked() BackendSelections {
	states := b.selections.Snapshot()
	if b.runtime == nil {
		return states
	}
	if b.control.Flags&tcFlagTCP != 0 {
		states["tcp_assignment_consume"] = mapConsumeSelection(b.flowStore.assignment.consumeMode.Load())
		s := states["tcp_listener"]
		ready := true
		for family, enabled := range b.tcpListenerEnabled {
			if enabled && b.tcpListenerMap && b.tcpListenerModes[family] == tcListenerUnregistered {
				ready = false
			}
		}
		if ready {
			s.Activate(b.tcpListenerLookupModeLocked(), "registration")
		}
		states["tcp_listener"] = s
	} else {
		delete(states, "tcp_listener")
		delete(states, "tcp_assignment_consume")
	}
	if b.control.Flags&tcFlagUDP != 0 {
		s := states["udp_listener"]
		ready := true
		for family, enabled := range b.udpListenerEnabled {
			if enabled && b.udpListenerMap && b.udpListenerModes[family] == tcListenerUnregistered {
				ready = false
			}
		}
		if ready {
			s.Activate(b.udpListenerLookupModeLocked(), "registration")
		}
		states["udp_listener"] = s
		s = states["udp_sk_lookup"]
		if len(b.runtime.programs) > tcProgramUDPSKLookup && b.runtime.programs[tcProgramUDPSKLookup] != nil {
			s.Activate("sk_lookup", "object_load")
		}
		states["udp_sk_lookup"] = s
	} else {
		delete(states, "udp_listener")
		delete(states, "udp_sk_lookup")
	}
	if s, ok := states["self_visibility"]; ok {
		backend := "cookie_hash"
		if b.selfStorageActive {
			backend = "sk_storage"
		}
		s.Activate(backend, "object_load")
		states["self_visibility"] = s
	}
	states["tc_stats_batch"] = b.statsBatch.selection()
	states["assignment_batch"] = b.flowStore.assignment.sweepScratch.lookupSupport.selection()
	appendPolicySelections(states)
	return states
}

func appendPolicySelections(states BackendSelections) {
	states["policy_uid_update_batch"] = uidPolicyUpdateBatchSupport.selection()
	states["policy_cidr_update_batch"] = bypassCIDRUpdateBatchSupport.selection()
	states["policy_cidr_delete_batch"] = bypassCIDRDeleteBatchSupport.selection()
	states["policy_mac_update_batch"] = sourceMACUpdateBatchSupport.selection()
}

func (b *SharedPacketRewriteBackend) Selections() BackendSelections {
	if b == nil {
		return nil
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil {
		return nil
	}
	states := make(BackendSelections)
	appendPolicySelections(states)
	return states
}

// SelectionSnapshot reads listener registration, rebuild state and selections
// under the same owner lock. It does not probe the kernel or inspect maps.
func (b *TCBackend) SelectionSnapshot() TCDiagnostics {
	if b == nil {
		return TCDiagnostics{}
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil {
		return TCDiagnostics{}
	}
	return TCDiagnostics{
		Selections:            b.selectionsLocked(),
		ListenerLookupMode:    b.tcpListenerLookupModeLocked(),
		UDPListenerLookupMode: b.udpListenerLookupModeLocked(),
		RequiresRebuild:       b.health.rebuildRequired != nil,
	}
}

func mapConsumeSelection(mode int32) BackendSelection {
	selection := selectedBackend("lookup_and_delete", "", "operation", false)
	switch mode {
	case mapLookupAndDeleteSupported:
		selection.Activate("lookup_and_delete", "operation")
	case mapLookupAndDeleteUnsupported:
		selection.Activate("lookup_only", "operation")
		selection.Reject("lookup_and_delete", "operation", "lookup_and_delete_unavailable", nil)
	}
	return selection
}

func (s *mapBatchSupport) selection() BackendSelection {
	selection := selectedBackend("batch", "", "operation", false)
	switch s.mode.Load() {
	case mapBatchSupported:
		selection.Activate("batch", "operation")
	case mapBatchUnsupported:
		selection.Activate("per_key", "operation")
		selection.Reject("batch", "operation", "batch_unavailable", nil)
	}
	return selection
}

func (r *cgroupRuntime) rejectSelection(name, candidate, stage, reason string, err error) {
	if r.selections == nil {
		r.selections = make(BackendSelections)
	}
	s := r.selections[name]
	s.Reject(candidate, stage, reason, err)
	r.selections[name] = s
}

func selectedBackend(requested, selected, stage string, verified bool) BackendSelection {
	return selectionModel.SelectedBackend(requested, selected, stage, verified)
}
