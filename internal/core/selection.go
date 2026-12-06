//go:build with_ebpf && (linux || android)

package core

import (
	"strings"
	"unicode/utf8"
)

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
	states := b.selections.Snapshot()
	if b.runtime == nil {
		return states
	}
	if b.control.Flags&tcFlagTCP != 0 {
		s := states["tcp_listener"]
		ready := !b.tcpListenerMap || b.tcpListenerModes[0] != tcListenerUnregistered || b.tcpListenerModes[1] != tcListenerUnregistered
		if ready {
			s.activate(b.tcpListenerLookupModeLocked(), "registration")
		}
		states["tcp_listener"] = s
	} else {
		delete(states, "tcp_listener")
	}
	if b.control.Flags&tcFlagUDP != 0 {
		s := states["udp_listener"]
		ready := true
		for family, enabled := range b.udpListenerEnabled {
			if enabled && b.udpListenerModes[family] == tcListenerUnregistered {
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
	return states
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
	if len(s.FallbackAttempts) >= maxSelfBypassFallbackAttempts {
		return
	}
	s.FallbackReason = reason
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
