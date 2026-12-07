//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
)

// Explicit CI audit only: no production Info syscalls or verifier logging.
// Processed instructions measure verifier work, not data-plane execution time.
func auditVerifierPrograms(t *testing.T, programs []*CiliumEBPF.Program) {
	t.Helper()
	for _, program := range programs {
		if program == nil {
			continue
		}
		info, err := program.Info()
		if err != nil {
			t.Fatal(err)
		}
		processed, available := info.VerifiedInstructions()
		xlated, xlatedErr := info.TranslatedSize()
		jit, jitErr := info.JitedSize()
		t.Logf("verifier_audit name=%s processed=%d available=%v xlated_bytes=%d xlated_error=%v jit_bytes=%d jit_error=%v",
			info.Name, processed, available, xlated, xlatedErr, jit, jitErr)
		if available && processed >= 800000 {
			t.Errorf("%s consumes >=80%% of the modern million-instruction verifier budget: %d", info.Name, processed)
		}
	}
}
