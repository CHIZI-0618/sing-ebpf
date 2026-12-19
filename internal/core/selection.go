//go:build with_ebpf && (linux || android)

package core

import (
	"strings"
	"unicode/utf8"

	CiliumEBPF "github.com/cilium/ebpf"
)

// selectTCResources preserves the production retry order while making actual
// load failures testable without privileged maps or global test hooks.
func selectTCResources(legacy, storage, sockmap bool, states BackendSelections,
	load func(bool, bool, bool) (map[string]*CiliumEBPF.Map, []*CiliumEBPF.Program, error),
) (map[string]*CiliumEBPF.Map, []*CiliumEBPF.Program, bool, bool, bool, error) {
	preferredStorage := storage
	for {
		maps, programs, err := load(legacy, storage, sockmap)
		if err == nil {
			return maps, programs, legacy, storage, sockmap, nil
		}
		switch {
		case storage:
			rejectBackend(states, "self_visibility", "sk_storage", "object_load", "tc_storage_object_load_failed", err)
			storage = false
		case !legacy:
			rejectBackend(states, "tcp_listener", "sockmap", "object_load", "tcp_sockmap_object_load_failed", err)
			legacy, storage = true, preferredStorage
		case sockmap:
			rejectBackend(states, "tcp_listener", "sockmap", "object_load", "tcp_sockmap_unavailable", err)
			rejectBackend(states, "udp_listener", "sockmap", "object_load", "udp_sockmap_unavailable", err)
			rejectBackend(states, "udp_sk_lookup", "sk_lookup", "object_load", "sockmap_unavailable", nil)
			sockmap, legacy, storage = false, true, preferredStorage
		default:
			return nil, nil, legacy, storage, sockmap, err
		}
	}
}

// BackendSelections is keyed by mechanism, never by kernel object names.
type BackendSelections map[string]BackendSelection

func (s BackendSelections) Snapshot() BackendSelections {
	result := make(BackendSelections, len(s))
	for name, selection := range s {
		result[name] = selection.Snapshot()
	}
	return result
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
	s.rejected(candidate, stage, reason, err)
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
			s.activate(b.tcpListenerLookupModeLocked(), "registration")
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
			s.activate(b.udpListenerLookupModeLocked(), "registration")
		}
		states["udp_listener"] = s
		s = states["udp_sk_lookup"]
		if len(b.runtime.programs) > tcProgramUDPSKLookup && b.runtime.programs[tcProgramUDPSKLookup] != nil {
			s.activate("sk_lookup", "object_load")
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
		s.activate(backend, "object_load")
		states["self_visibility"] = s
	}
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
func (b *TCBackend) SelectionSnapshot() (BackendSelections, string, string, bool) {
	if b == nil {
		return nil, "", "", false
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil {
		return nil, "", "", false
	}
	return b.selectionsLocked(), b.tcpListenerLookupModeLocked(), b.udpListenerLookupModeLocked(), b.health.rebuildRequired != nil
}

func mapConsumeSelection(mode int32) BackendSelection {
	selection := selectedBackend("lookup_and_delete", "", "operation", false)
	switch mode {
	case mapLookupAndDeleteSupported:
		selection.activate("lookup_and_delete", "operation")
	case mapLookupAndDeleteUnsupported:
		selection.activate("lookup_only", "operation")
		selection.rejected("lookup_and_delete", "operation", "lookup_and_delete_unavailable", nil)
	}
	return selection
}

func (s *mapBatchSupport) selection() BackendSelection {
	selection := selectedBackend("batch", "", "operation", false)
	switch s.mode.Load() {
	case mapBatchSupported:
		selection.activate("batch", "operation")
	case mapBatchUnsupported:
		selection.activate("per_key", "operation")
		selection.rejected("batch", "operation", "batch_unavailable", nil)
	}
	return selection
}

func (r *cgroupRuntime) rejectSelection(name, candidate, stage, reason string, err error) {
	if r.selections == nil {
		r.selections = make(BackendSelections)
	}
	s := r.selections[name]
	s.rejected(candidate, stage, reason, err)
	r.selections[name] = s
}

// BackendSelection separates an advisory feature probe from a successful
// runtime operation. Selected is empty until the candidate is usable. A
// successful probe never sets Verified: only loading, attachment or an actual
// operation can do so. Snapshots must be copied before leaving their owner lock.
type BackendSelection struct {
	Requested        string                      `json:"requested"`
	Probed           string                      `json:"probed"`
	Verified         bool                        `json:"verified"`
	Selected         string                      `json:"selected,omitempty"`
	Stage            string                      `json:"stage"`
	FallbackReason   string                      `json:"fallback_reason,omitempty"`
	FallbackAttempts []SelfBypassFallbackAttempt `json:"fallback_attempts,omitempty"`
}

func selectedBackend(requested, selected, stage string, verified bool) BackendSelection {
	if !verified {
		selected = ""
	}
	return BackendSelection{Requested: requested, Probed: "unknown", Verified: verified, Selected: selected, Stage: stage}
}

func (s BackendSelection) Snapshot() BackendSelection {
	s.FallbackAttempts = append([]SelfBypassFallbackAttempt(nil), s.FallbackAttempts...)
	return s
}

// rejected records an attempted runtime transition, never a preliminary
// feature probe. Error payloads use the same bound as self-bypass diagnostics.
func (s *BackendSelection) rejected(candidate, stage, reason string, err error) {
	s.FallbackReason = reason
	if len(s.FallbackAttempts) >= maxSelfBypassFallbackAttempts {
		return
	}
	s.FallbackAttempts = append(s.FallbackAttempts, fallbackAttempt(candidate, stage, reason, err))
}

func (s *BackendSelection) activate(backend, stage string) {
	s.Selected, s.Stage, s.Verified = backend, stage, true
}

// Verify records a successful runtime operation. Callers own synchronization.
func (s *BackendSelection) Verify(backend, stage string) { s.activate(backend, stage) }

// Reject records a bounded runtime fallback. Preliminary feature probes must
// update Probed instead. Callers own synchronization.
func (s *BackendSelection) Reject(candidate, stage, reason string, err error) {
	s.rejected(candidate, stage, reason, err)
}

func fallbackAttempt(candidate, stage, reason string, err error) SelfBypassFallbackAttempt {
	detail := ""
	if err != nil {
		detail = strings.Join(strings.Fields(err.Error()), " ")
		if len(detail) > maxSelfBypassFallbackDetail {
			detail = detail[:maxSelfBypassFallbackDetail]
			for !utf8.ValidString(detail) {
				detail = detail[:len(detail)-1]
			}
			detail += "..."
		}
	}
	return SelfBypassFallbackAttempt{Candidate: candidate, Stage: stage, Reason: reason, Detail: detail}
}
