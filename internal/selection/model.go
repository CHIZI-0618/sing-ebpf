//go:build with_ebpf && (linux || android)

// Package selection models capability and runtime backend selection without
// depending on a particular eBPF data plane.
package selection

import (
	"strings"
	"unicode/utf8"
)

const (
	MaxFallbackAttempts = 16
	MaxFallbackDetail   = 240
)

// FallbackAttempt records a rejected runtime candidate. Preliminary feature
// probes are not fallback attempts.
type FallbackAttempt struct {
	Candidate string `json:"candidate"`
	Stage     string `json:"stage"`
	Reason    string `json:"reason"`
	Detail    string `json:"detail,omitempty"`
}

// BackendSelection separates an advisory feature probe from a successful
// runtime operation. Selected is empty until the candidate is usable.
type BackendSelection struct {
	Requested        string            `json:"requested"`
	Probed           string            `json:"probed"`
	Verified         bool              `json:"verified"`
	Selected         string            `json:"selected,omitempty"`
	Stage            string            `json:"stage"`
	FallbackReason   string            `json:"fallback_reason,omitempty"`
	FallbackAttempts []FallbackAttempt `json:"fallback_attempts,omitempty"`
}

// BackendSelections is keyed by mechanism, never by kernel object names.
type BackendSelections map[string]BackendSelection

// Snapshot copies mutable fallback history so callers cannot mutate owner
// state through a diagnostic result.
func (s BackendSelection) Snapshot() BackendSelection {
	s.FallbackAttempts = append([]FallbackAttempt(nil), s.FallbackAttempts...)
	return s
}

// SelectedBackend creates the initial state for a requested mechanism.
func SelectedBackend(requested, selected, stage string, verified bool) BackendSelection {
	if !verified {
		selected = ""
	}
	return BackendSelection{Requested: requested, Probed: "unknown", Verified: verified, Selected: selected, Stage: stage}
}

// Activate records a usable runtime backend.
func (s *BackendSelection) Activate(backend, stage string) {
	s.Selected, s.Stage, s.Verified = backend, stage, true
}

// Verify records a successful runtime operation. Callers own synchronization.
func (s *BackendSelection) Verify(backend, stage string) {
	s.Activate(backend, stage)
}

// Reject records a bounded runtime fallback. Preliminary feature probes must
// update Probed instead.
func (s *BackendSelection) Reject(candidate, stage, reason string, err error) {
	s.FallbackReason = reason
	if len(s.FallbackAttempts) >= MaxFallbackAttempts {
		return
	}
	s.FallbackAttempts = append(s.FallbackAttempts, fallbackAttempt(candidate, stage, reason, err))
}

// NewFallbackAttempt bounds and normalizes an error detail for diagnostics.
func NewFallbackAttempt(candidate, stage, reason string, err error) FallbackAttempt {
	return fallbackAttempt(candidate, stage, reason, err)
}

// Snapshot returns a copy of all backend selections.
func (s BackendSelections) Snapshot() BackendSelections {
	result := make(BackendSelections, len(s))
	for name, state := range s {
		result[name] = state.Snapshot()
	}
	return result
}

func fallbackAttempt(candidate, stage, reason string, err error) FallbackAttempt {
	detail := ""
	if err != nil {
		detail = strings.Join(strings.Fields(err.Error()), " ")
		if len(detail) > MaxFallbackDetail {
			detail = detail[:MaxFallbackDetail]
			for !utf8.ValidString(detail) {
				detail = detail[:len(detail)-1]
			}
			detail += "..."
		}
	}
	return FallbackAttempt{Candidate: candidate, Stage: stage, Reason: reason, Detail: detail}
}
