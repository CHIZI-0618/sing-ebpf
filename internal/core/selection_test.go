//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"reflect"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
)

func TestTCSelectionLoadFailures(t *testing.T) {
	for successAt := 0; successAt < 6; successAt++ {
		states := BackendSelections{"tcp_listener": {Requested: "sockmap"}, "self_visibility": {Requested: "sk_storage"}}
		var calls []tcLoadCandidate
		_, _, selected, err := selectTCResources(tcLoadCandidate{LegacyTCP: false, Storage: true, Sockmap: true}, states,
			func(candidate tcLoadCandidate) (map[string]*CiliumEBPF.Map, []*CiliumEBPF.Program, error) {
				calls = append(calls, candidate)
				if len(calls)-1 == successAt {
					return nil, nil, nil
				}
				return nil, nil, errors.New("injected verifier failure")
			})
		want := []tcLoadCandidate{{false, true, true}, {false, false, true}, {true, true, true}, {true, false, true}, {true, true, false}, {true, false, false}}
		if err != nil || !reflect.DeepEqual(calls, want[:successAt+1]) || selected != want[successAt] {
			t.Fatalf("unexpected selection: calls=%v selected=%+v err=%v", calls, selected, err)
		}
		attempts := len(states["tcp_listener"].FallbackAttempts) + len(states["self_visibility"].FallbackAttempts)
		if attempts != successAt {
			t.Fatalf("history includes unattempted candidates: %d, want %d", attempts, successAt)
		}
	}
}

func TestTCSelectionSockmapFallback(t *testing.T) {
	sockmapErr := errors.New("create eBPF maps: invalid argument")
	states := BackendSelections{
		"tcp_listener":    {Requested: "sockmap"},
		"udp_listener":    {Requested: "sockmap"},
		"udp_sk_lookup":   {Requested: "sk_lookup"},
		"self_visibility": {Requested: "sk_storage"},
	}
	var calls []tcLoadCandidate
	_, _, selected, err := selectTCResources(tcLoadCandidate{LegacyTCP: false, Storage: false, Sockmap: true}, states,
		func(candidate tcLoadCandidate) (map[string]*CiliumEBPF.Map, []*CiliumEBPF.Program, error) {
			calls = append(calls, candidate)
			if candidate.Sockmap {
				return nil, nil, sockmapErr
			}
			return nil, nil, nil
		})
	want := []tcLoadCandidate{{false, false, true}, {true, false, true}, {true, false, false}}
	if err != nil || !reflect.DeepEqual(calls, want) || !selected.LegacyTCP || selected.Storage || selected.Sockmap {
		t.Fatalf("unexpected sockmap fallback: calls=%v selected=%+v err=%v", calls, selected, err)
	}
	for name, reason := range map[string]string{
		"tcp_listener":  "tcp_sockmap_unavailable",
		"udp_listener":  "udp_sockmap_unavailable",
		"udp_sk_lookup": "sockmap_unavailable",
	} {
		attempts := states[name].FallbackAttempts
		if len(attempts) == 0 || attempts[len(attempts)-1].Reason != reason {
			t.Fatalf("%s rejection = %+v, want final reason %q", name, attempts, reason)
		}
	}
	if attempts := states["self_visibility"].FallbackAttempts; len(attempts) != 0 {
		t.Fatalf("sockmap fallback recorded a storage rejection: %+v", attempts)
	}
}

func TestTCSelectionDoesNotDropWorkingSockmap(t *testing.T) {
	states := BackendSelections{"tcp_listener": {Requested: "sockmap"}}
	calls := 0
	_, _, selected, err := selectTCResources(tcLoadCandidate{LegacyTCP: false, Storage: false, Sockmap: true}, states,
		func(candidate tcLoadCandidate) (map[string]*CiliumEBPF.Map, []*CiliumEBPF.Program, error) {
			calls++
			if !candidate.Sockmap {
				t.Fatal("working SOCKMAP path tried direct fallback")
			}
			return nil, nil, nil
		})
	if err != nil || calls != 1 || selected.LegacyTCP || selected.Storage || !selected.Sockmap {
		t.Fatalf("unexpected direct selection: calls=%d selected=%+v err=%v", calls, selected, err)
	}
	if attempts := len(states["tcp_listener"].FallbackAttempts); attempts != 0 {
		t.Fatalf("successful SOCKMAP path recorded %d fallback attempts", attempts)
	}
}

func TestTCSelectionExhaustedAndLegacy(t *testing.T) {
	failure := errors.New("injected verifier rejection")
	for _, legacy := range []bool{false, true} {
		states := BackendSelections{"tcp_listener": {Requested: "sockmap"}, "self_visibility": {Requested: "sk_storage"}}
		calls := 0
		maps, programs, _, err := selectTCResources(tcLoadCandidate{LegacyTCP: legacy, Storage: true, Sockmap: true}, states,
			func(tcLoadCandidate) (map[string]*CiliumEBPF.Map, []*CiliumEBPF.Program, error) {
				calls++
				return nil, nil, failure
			})
		want := 6
		if legacy {
			want = 4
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
	if len(b.Diagnostics().Selections["self_bypass"].FallbackAttempts) != 0 {
		t.Fatal("preflight pollutes runtime history")
	}
	b.recordFallbackAttemptLocked("candidate", "map_create", "not_available", nil)
	if len(b.Diagnostics().Selections["self_bypass"].FallbackAttempts) != 1 {
		t.Fatal("lost actual attempted fallback")
	}
}

func TestTCSelectionRequiresListenerRegistration(t *testing.T) {
	b := &TCBackend{runtime: &tcRuntime{programs: make([]*CiliumEBPF.Program, tcProgramCount)}, tcpListenerMap: true, udpListenerMap: true,
		control: tcControl{Flags: tcFlagTCP | tcFlagUDP}, tcpListenerEnabled: [2]bool{true, true}, udpListenerEnabled: [2]bool{true, false}}
	for _, name := range []string{"tcp_listener", "udp_listener", "udp_sk_lookup"} {
		if s := b.SelectionSnapshot().Selections[name]; s.Verified {
			t.Fatalf("unregistered listener reported as verified: %s", name)
		}
	}
	b.tcpListenerModes[0] = tcListenerInSockmap
	if b.SelectionSnapshot().Selections["tcp_listener"].Verified {
		t.Fatal("IPv4 registration hid an unregistered IPv6 listener")
	}
	b.tcpListenerModes[1] = tcListenerInSockmap
	b.udpListenerModes[0] = tcListenerByPort
	states := b.SelectionSnapshot().Selections
	if states["tcp_listener"].Selected != "sockmap" || states["udp_listener"].Selected != "direct" {
		t.Fatalf("wrong runtime selection: %+v", states)
	}
}

func TestBatchSelectionUsesObservedCommandResult(t *testing.T) {
	if mapBatchUnknown != 0 {
		t.Fatalf("mapBatchUnknown = %d, want 0 to match zero atomic.Int32", mapBatchUnknown)
	}
	var support mapBatchSupport
	if support.selection().Verified {
		t.Fatal("unknown batch support advertised as active")
	}
	if !support.mode.CompareAndSwap(mapBatchUnknown, mapBatchSupported) {
		t.Fatal("zero-value batch support failed to transition to supported")
	}
	if s := support.selection(); !s.Verified || s.Selected != "batch" {
		t.Fatalf("wrong supported selection: %+v", s)
	}
	support.mode.Store(mapBatchUnsupported)
	if s := support.selection(); !s.Verified || s.Selected != "per_key" || len(s.FallbackAttempts) != 1 {
		t.Fatalf("wrong fallback: %+v", s)
	}
}

func TestTCBackendDirectListenersSkipRegistration(t *testing.T) {
	b := &TCBackend{
		runtime:            &tcRuntime{programs: make([]*CiliumEBPF.Program, tcProgramCount)},
		udpEnabled:         true,
		control:            tcControl{Flags: tcFlagTCP | tcFlagUDP},
		tcpListenerEnabled: [2]bool{true, false},
		udpListenerEnabled: [2]bool{true, false},
	}
	if err := b.RegisterTCPListener(false, -1); err != nil {
		t.Fatalf("direct TCP listener registration failed: %v", err)
	}
	if err := b.RegisterUDPListener(false, -1); err != nil {
		t.Fatalf("direct UDP listener registration failed: %v", err)
	}
	if !b.UDPEnabled() {
		t.Fatal("direct UDP path reported UDP disabled")
	}
	if mode := b.UDPListenerLookupMode(); mode != "direct" {
		t.Fatalf("UDPListenerLookupMode = %q, want direct", mode)
	}
	if mode := b.SelectionSnapshot().ListenerLookupMode; mode != "direct" {
		t.Fatalf("TCPListenerLookupMode = %q, want direct", mode)
	}
	states := b.SelectionSnapshot().Selections
	for _, name := range []string{"tcp_listener", "udp_listener"} {
		if state := states[name]; !state.Verified || state.Selected != "direct" {
			t.Fatalf("%s selection = %+v, want verified direct", name, state)
		}
	}
}

func TestTCBackendTCPOnlyOmitsUDPLookupMode(t *testing.T) {
	for _, udpMap := range []bool{false, true} {
		b := &TCBackend{
			runtime:            &tcRuntime{programs: make([]*CiliumEBPF.Program, tcProgramCount)},
			tcpListenerMap:     true,
			udpListenerMap:     udpMap,
			control:            tcControl{Flags: tcFlagTCP},
			tcpListenerEnabled: [2]bool{true, false},
		}
		if mode := b.UDPListenerLookupMode(); mode != "" {
			t.Fatalf("TCP-only UDPListenerLookupMode (udpListenerMap=%v) = %q, want empty", udpMap, mode)
		}
		snapshot := b.SelectionSnapshot()
		selections, snapshotUDPMode := snapshot.Selections, snapshot.UDPListenerLookupMode
		if snapshotUDPMode != "" {
			t.Fatalf("TCP-only SelectionSnapshot UDP mode (udpListenerMap=%v) = %q, want empty", udpMap, snapshotUDPMode)
		}
		if _, ok := selections["udp_listener"]; ok {
			t.Fatalf("TCP-only selections unexpectedly contained udp_listener: %+v", selections)
		}
		if _, ok := selections["udp_sk_lookup"]; ok {
			t.Fatalf("TCP-only selections unexpectedly contained udp_sk_lookup: %+v", selections)
		}
	}
}
