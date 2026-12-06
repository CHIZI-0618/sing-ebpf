//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
)

func TestTCSelectionLoadFailures(t *testing.T) {
	for successAt := 0; successAt < 4; successAt++ {
		states := BackendSelections{"tcp_listener": {Requested: "sockmap"}, "self_visibility": {Requested: "sk_storage"}}
		var calls [][2]bool
		_, _, legacy, storage, err := selectTCResources(false, true, states,
			func(legacy, storage bool) (map[string]*CiliumEBPF.Map, []*CiliumEBPF.Program, error) {
				calls = append(calls, [2]bool{legacy, storage})
				if len(calls)-1 == successAt {
					return nil, nil, nil
				}
				return nil, nil, errors.New("injected verifier failure")
			})
		want := [][2]bool{{false, true}, {false, false}, {true, true}, {true, false}}
		if err != nil || !reflect.DeepEqual(calls, want[:successAt+1]) || [2]bool{legacy, storage} != want[successAt] {
			t.Fatalf("unexpected selection: calls=%v legacy=%v storage=%v err=%v", calls, legacy, storage, err)
		}
		attempts := len(states["tcp_listener"].FallbackAttempts) + len(states["self_visibility"].FallbackAttempts)
		if attempts != successAt {
			t.Fatalf("history includes unattempted candidates: %d, want %d", attempts, successAt)
		}
	}
}

func TestBackendSelectionTransitions(t *testing.T) {
	s := BackendSelection{Requested: "sk_storage", Probed: "pass", Stage: "probe"}
	if s.Verified || s.Selected != "" {
		t.Fatal("preflight advertised an active backend")
	}
	s.Reject("sk_storage", "object_load", "verifier_rejected", errors.New(strings.Repeat("x", 4096)))
	s.Verify("cookie_hash", "object_load")
	if !s.Verified || s.Selected != "cookie_hash" || s.FallbackReason != "verifier_rejected" || len(s.FallbackAttempts) != 1 {
		t.Fatalf("lost actual fallback transition: %+v", s)
	}
	copy := s.Snapshot()
	copy.FallbackAttempts[0].Reason = "changed"
	if s.FallbackAttempts[0].Reason != "verifier_rejected" || len(s.FallbackAttempts[0].Detail) > maxSelfBypassFallbackDetail+3 {
		t.Fatal("snapshot aliases the owner or error is unbounded")
	}
}

func TestTCSelectionExhaustedAndLegacy(t *testing.T) {
	failure := errors.New("injected verifier rejection")
	for _, legacy := range []bool{false, true} {
		states := BackendSelections{"tcp_listener": {Requested: "sockmap"}, "self_visibility": {Requested: "sk_storage"}}
		calls := 0
		maps, programs, _, _, err := selectTCResources(legacy, true, states,
			func(bool, bool) (map[string]*CiliumEBPF.Map, []*CiliumEBPF.Program, error) {
				calls++
				return nil, nil, failure
			})
		want := 4
		if legacy {
			want = 2
		}
		if !errors.Is(err, failure) || maps != nil || programs != nil || calls != want {
			t.Fatalf("wrong exhausted load result: legacy=%v calls=%d err=%v", legacy, calls, err)
		}
		for _, state := range states {
			if state.Verified || state.Selected != "" {
				t.Fatal("failed object load advertised a working backend")
			}
		}
	}
}

func TestDirectTGIDRequiresRepresentativeLoad(t *testing.T) {
	b := &SelfBypass{directTGID: 1, requestedDecision: "direct_tgid", decisionProbe: "pass"}
	b.mode.Store(uint32(SelfBypassDirectTGID))
	b.applySelfBypassPathLocked(selfBypassDirectTGIDPath)
	if s := b.Diagnostics().Selections["self_bypass"]; s.Verified || s.Selected != "" {
		t.Fatalf("helper success was treated as object success: %+v", s)
	}
	b.verifyDirectCgroup()
	if s := b.Diagnostics().Selections["self_bypass"]; !s.Verified || s.Selected != "direct_tgid" {
		t.Fatalf("loaded direct object not selected: %+v", s)
	}
}

func TestPreflightDoesNotAddFallbackHistory(t *testing.T) {
	b := new(SelfBypass)
	for _, stage := range []string{"helper_probe", "ownership", "owner", "path_detect"} {
		b.recordFallbackAttemptLocked("candidate", stage, "not_available", nil)
	}
	if len(b.Diagnostics().FallbackAttempts) != 0 {
		t.Fatal("preflight pollutes runtime history")
	}
	b.recordFallbackAttemptLocked("candidate", "map_create", "not_available", nil)
	if len(b.Diagnostics().FallbackAttempts) != 1 {
		t.Fatal("lost actual attempted fallback")
	}
}

func TestTCSelectionRequiresListenerRegistration(t *testing.T) {
	b := &TCBackend{runtime: &tcRuntime{programs: make([]*CiliumEBPF.Program, tcProgramCount)}, tcpListenerMap: true, udpListenerMap: true,
		control: tcControl{Flags: tcFlagTCP | tcFlagUDP}, tcpListenerEnabled: [2]bool{true, true}, udpListenerEnabled: [2]bool{true, false}}
	for _, name := range []string{"tcp_listener", "udp_listener", "udp_sk_lookup"} {
		if s := b.Selections()[name]; s.Verified {
			t.Fatalf("unregistered listener reported as verified: %s", name)
		}
	}
	b.tcpListenerModes[0] = tcListenerInSockmap
	if b.Selections()["tcp_listener"].Verified {
		t.Fatal("IPv4 registration hid an unregistered IPv6 listener")
	}
	b.tcpListenerModes[1] = tcListenerInSockmap
	b.udpListenerModes[0] = tcListenerByPort
	states := b.Selections()
	if states["tcp_listener"].Selected != "sockmap" || states["udp_listener"].Selected != "direct" {
		t.Fatalf("wrong runtime selection: %+v", states)
	}
}

func TestBatchSelectionUsesObservedCommandResult(t *testing.T) {
	var support mapBatchSupport
	if support.selection().Verified {
		t.Fatal("unknown batch support advertised as active")
	}
	support.mode.Store(mapBatchUnsupported)
	if s := support.selection(); !s.Verified || s.Selected != "per_key" || len(s.FallbackAttempts) != 1 {
		t.Fatalf("wrong fallback: %+v", s)
	}
}
