//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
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
		// Static call sites include mutually exclusive branches. Some kernels
		// inline map operations, so these counts can differ from the ELF.
		if insns, err := info.Instructions(); err == nil {
			var calls, lookups, updates, deletes int
			for _, ins := range insns {
				if !ins.IsBuiltinCall() {
					continue
				}
				calls++
				switch asm.BuiltinFunc(ins.Constant) {
				case asm.FnMapLookupElem:
					lookups++
				case asm.FnMapUpdateElem:
					updates++
				case asm.FnMapDeleteElem:
					deletes++
				}
			}
			t.Logf("translated_sites name=%s helpers=%d lookups=%d updates=%d deletes=%d", info.Name, calls, lookups, updates, deletes)
		}
		if available && processed >= 800000 {
			t.Errorf("%s consumes >=80%% of the modern million-instruction verifier budget: %d", info.Name, processed)
		}
	}
}
