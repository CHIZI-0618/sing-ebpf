//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"slices"
	"strings"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"
)

func TestNormalizeCgroupBypassMarks(t *testing.T) {
	tailscale := MarkMatch{Mark: 0x80000, Mask: 0xff0000}
	exact := MarkMatch{Mark: 0xff, Mask: 0xffffffff}

	got, err := normalizeCgroupBypassMarks([]MarkMatch{tailscale, exact, tailscale})
	if err != nil {
		t.Fatal(err)
	}
	want := []MarkMatch{tailscale, exact}
	if !slices.Equal(got, want) {
		t.Fatalf("normalized = %+v, want %+v", got, want)
	}

	if got, err = normalizeCgroupBypassMarks(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty rules = %+v, err=%v", got, err)
	}

	for _, invalid := range []struct {
		name string
		rule MarkMatch
	}{
		{name: "zero mask", rule: MarkMatch{Mark: 0, Mask: 0}},
		{name: "non-zero mark zero mask", rule: MarkMatch{Mark: 0x80000, Mask: 0}},
		{name: "mark bits outside mask", rule: MarkMatch{Mark: 0x80001, Mask: 0xff0000}},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			if _, err := normalizeCgroupBypassMarks([]MarkMatch{invalid.rule}); err == nil {
				t.Fatalf("expected error for %+v", invalid.rule)
			}
		})
	}

	tooMany := make([]MarkMatch, MaxCgroupBypassMarks+1)
	for i := range tooMany {
		tooMany[i] = MarkMatch{Mark: uint32(i + 1), Mask: 0xffffffff}
	}
	if _, err := normalizeCgroupBypassMarks(tooMany); err == nil {
		t.Fatalf("expected error when exceeding MaxCgroupBypassMarks (%d)", MaxCgroupBypassMarks)
	}
}

func TestCgroupBypassMarkFailurePrecedesCgroupMutation(t *testing.T) {
	probe := probeCgroupGetsockopt
	t.Cleanup(func() { probeCgroupGetsockopt = probe })
	probeCgroupGetsockopt = func() error { return unix.EPERM }

	backend, err := PrepareCgroup(CgroupConfig{
		Path:        "/does-not-exist",
		BypassMarks: []MarkMatch{{Mark: 0x80000, Mask: 0xff0000}},
		MapCapacity: DefaultCgroupMapCapacity(),
	})
	if backend != nil || !errors.Is(err, unix.EPERM) || !strings.Contains(err.Error(), "bpf_getsockopt") {
		t.Fatalf("backend=%v err=%v; expected bpf_getsockopt failure before touching cgroup", backend, err)
	}
}

func TestCgroupBypassMarkObjectInstructions(t *testing.T) {
	for name, load := range map[string]func() (*CiliumEBPF.CollectionSpec, error){
		"normal":              loadCgroup,
		"coarse":              loadCgroupCoarse,
		"storage":             loadCgroupStorage,
		"storage_coarse":      loadCgroupStorageCoarse,
		"tgid":                loadCgroupTGID,
		"tgid_coarse":         loadCgroupTGIDCoarse,
		"tgid_storage":        loadCgroupTGIDStorage,
		"tgid_storage_coarse": loadCgroupTGIDStorageCoarse,
	} {
		t.Run(name, func(t *testing.T) {
			spec, err := load()
			if err != nil {
				t.Fatal(err)
			}
			checkedConnectSendmsg := 0
			checkedRecvmsg := 0
			for symbol, program := range spec.Programs {
				hasGetsockopt := false
				for _, ins := range program.Instructions {
					if ins.IsBuiltinCall() && asm.BuiltinFunc(ins.Constant) == asm.FnGetsockopt {
						hasGetsockopt = true
						break
					}
				}
				switch {
				case strings.HasPrefix(program.SectionName, "cgroup/connect"),
					strings.HasPrefix(program.SectionName, "cgroup/sendmsg"):
					checkedConnectSendmsg++
					if !hasGetsockopt {
						t.Fatalf("connect/sendmsg program %s (%s) missing bpf_getsockopt call", symbol, program.SectionName)
					}
				case strings.HasPrefix(program.SectionName, "cgroup/recvmsg"):
					checkedRecvmsg++
					if hasGetsockopt {
						t.Fatalf("recvmsg program %s (%s) must not call bpf_getsockopt", symbol, program.SectionName)
					}
				default:
					if hasGetsockopt {
						t.Fatalf("non-connect/sendmsg program %s (%s) unexpectedly calls bpf_getsockopt", symbol, program.SectionName)
					}
				}
			}
			if checkedConnectSendmsg < 12 {
				t.Fatalf("checked %d connect/sendmsg programs, want >= 12", checkedConnectSendmsg)
			}
			if checkedRecvmsg < 3 {
				t.Fatalf("checked %d recvmsg programs, want >= 3", checkedRecvmsg)
			}
		})
	}
}
