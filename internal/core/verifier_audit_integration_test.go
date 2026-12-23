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
		if available && processed >= 800000 {
			t.Errorf("%s consumes >=80%% of the modern million-instruction verifier budget: %d", info.Name, processed)
		}
	}
}

// The kernel may rewrite helper IDs and inline lookups. Count sites in
// the generated object, including mutually exclusive branches, before load.
func TestTCObjectCallSites(t *testing.T) {
	for _, variant := range []struct {
		name string
		load func() (*CiliumEBPF.CollectionSpec, error)
	}{{"cookie", loadTC}, {"storage", loadTCStorage}} {
		spec, err := variant.load()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range spec.Programs {
			insns := p.Instructions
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

			t.Logf("elf_sites variant=%s section=%s slots=%d helpers=%d lookups=%d updates=%d deletes=%d", variant.name, p.SectionName, insns.Size()/8, calls, lookups, updates, deletes)
		}
	}
}
