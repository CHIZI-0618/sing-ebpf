//go:build with_ebpf && (linux || android)

package selection

import (
	"errors"
	"strings"
	"testing"
)

func TestBackendSelectionTransitions(t *testing.T) {
	state := BackendSelection{Requested: "sk_storage", Probed: "pass", Stage: "probe"}
	if state.Verified || state.Selected != "" {
		t.Fatal("preflight advertised an active backend")
	}
	state.Reject("sk_storage", "object_load", "verifier_rejected", errors.New(strings.Repeat("x", 4096)))
	state.Verify("cookie_hash", "object_load")
	if !state.Verified || state.Selected != "cookie_hash" || state.FallbackReason != "verifier_rejected" || len(state.FallbackAttempts) != 1 {
		t.Fatalf("lost actual fallback transition: %+v", state)
	}
	snapshot := state.Snapshot()
	snapshot.FallbackAttempts[0].Reason = "changed"
	if state.FallbackAttempts[0].Reason != "verifier_rejected" || len(state.FallbackAttempts[0].Detail) > MaxFallbackDetail+3 {
		t.Fatal("snapshot aliases the owner or error is unbounded")
	}
}

func TestBackendSelectionsSnapshotCopiesHistory(t *testing.T) {
	states := BackendSelections{"cgroup": {Requested: "direct_tgid"}}
	state := states["cgroup"]
	state.Reject("direct_tgid", "object_load", "unsupported", nil)
	states["cgroup"] = state
	snapshot := states.Snapshot()
	snapshot["cgroup"].FallbackAttempts[0].Reason = "changed"
	if states["cgroup"].FallbackAttempts[0].Reason != "unsupported" {
		t.Fatal("selection snapshot aliases owner fallback history")
	}
}
