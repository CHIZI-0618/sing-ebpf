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
		var calls [][3]bool
		_, _, legacy, storage, sockmap, err := selectTCResources(false, true, true, states,
			func(legacy, storage, sockmap bool) (map[string]*CiliumEBPF.Map, []*CiliumEBPF.Program, error) {
				calls = append(calls, [3]bool{legacy, storage, sockmap})
				if len(calls)-1 == successAt {
					return nil, nil, nil
				}
				return nil, nil, errors.New("injected verifier failure")
			})
		want := [][3]bool{{false, true, true}, {false, false, true}, {true, true, true}, {true, false, true}}
		if err != nil || !reflect.DeepEqual(calls, want[:successAt+1]) || [3]bool{legacy, storage, sockmap} != want[successAt] {
			t.Fatalf("unexpected selection: calls=%v legacy=%v storage=%v sockmap=%v err=%v", calls, legacy, storage, sockmap, err)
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
	var calls [][3]bool
	_, _, legacy, storage, sockmap, err := selectTCResources(false, false, true, states,
		func(legacy, storage, sockmap bool) (map[string]*CiliumEBPF.Map, []*CiliumEBPF.Program, error) {
			calls = append(calls, [3]bool{legacy, storage, sockmap})
			if sockmap {
				return nil, nil, sockmapErr
			}
			return nil, nil, nil
		})
	want := [][3]bool{{false, false, true}, {true, false, true}, {true, false, false}}
	if err != nil || !reflect.DeepEqual(calls, want) || !legacy || storage || sockmap {
		t.Fatalf("unexpected sockmap fallback: calls=%v legacy=%v storage=%v sockmap=%v err=%v", calls, legacy, storage, sockmap, err)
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
	_, _, legacy, storage, sockmap, err := selectTCResources(false, false, true, states,
		func(legacy, storage, sockmap bool) (map[string]*CiliumEBPF.Map, []*CiliumEBPF.Program, error) {
			calls++
			if !sockmap {
				t.Fatal("working SOCKMAP path tried direct fallback")
			}
			return nil, nil, nil
		})
	if err != nil || calls != 1 || legacy || storage || !sockmap {
		t.Fatalf("unexpected direct selection: calls=%d legacy=%v storage=%v sockmap=%v err=%v", calls, legacy, storage, sockmap, err)
	}
	if attempts := len(states["tcp_listener"].FallbackAttempts); attempts != 0 {
		t.Fatalf("successful SOCKMAP path recorded %d fallback attempts", attempts)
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
		maps, programs, _, _, _, err := selectTCResources(legacy, true, true, states,
			func(bool, bool, bool) (map[string]*CiliumEBPF.Map, []*CiliumEBPF.Program, error) {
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
	if mode := b.TCPListenerLookupMode(); mode != "direct" {
		t.Fatalf("TCPListenerLookupMode = %q, want direct", mode)
	}
	states := b.Selections()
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
		selections, _, snapshotUDPMode, _ := b.SelectionSnapshot()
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
