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

func TestNormalizeBypassMarks(t *testing.T) {
	tailscale := MarkMatch{Mark: 0x80000, Mask: 0xff0000}
	exact := MarkMatch{Mark: 0xff, Mask: 0xffffffff}

	got, err := normalizeBypassMarks([]MarkMatch{tailscale, exact, tailscale})
	if err != nil {
		t.Fatal(err)
	}
	want := []MarkMatch{tailscale, exact}
	if !slices.Equal(got, want) {
		t.Fatalf("normalized = %+v, want %+v", got, want)
	}

	if got, err = normalizeBypassMarks(nil); err != nil || len(got) != 0 {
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
			if _, err := normalizeBypassMarks([]MarkMatch{invalid.rule}); err == nil {
				t.Fatalf("expected error for %+v", invalid.rule)
			}
		})
	}

	tooMany := make([]MarkMatch, MaxBypassMarks+1)
	for i := range tooMany {
		tooMany[i] = MarkMatch{Mark: uint32(i + 1), Mask: 0xffffffff}
	}
	if _, err := normalizeBypassMarks(tooMany); err == nil {
		t.Fatalf("expected error when exceeding MaxBypassMarks (%d)", MaxBypassMarks)
	}
}

func TestCgroupBypassMarkFailurePrecedesCgroupMutation(t *testing.T) {
	probe := probeCgroupGetsockopt
	t.Cleanup(func() { probeCgroupGetsockopt = probe })
	probeCgroupGetsockopt = func(bool, bool) error { return unix.EPERM }

	backend, err := PrepareCgroup(CgroupConfig{
		Path:        "/does-not-exist",
		BypassMarks: []MarkMatch{{Mark: 0x80000, Mask: 0xff0000}},
		MapCapacity: DefaultCgroupMapCapacity(),
	})
	if backend != nil || !errors.Is(err, unix.EPERM) || !strings.Contains(err.Error(), "bpf_getsockopt") {
		t.Fatalf("backend=%v err=%v; expected bpf_getsockopt failure before touching cgroup", backend, err)
	}
}

func TestPrepareCgroupBypassMarksProbesOnlyConfiguredRules(t *testing.T) {
	probe := probeCgroupGetsockopt
	t.Cleanup(func() { probeCgroupGetsockopt = probe })
	calls := 0
	probeCgroupGetsockopt = func(udp, ipv6 bool) error {
		calls++
		if !udp || !ipv6 {
			t.Fatalf("probe udp=%v ipv6=%v", udp, ipv6)
		}
		return CiliumEBPF.ErrNotSupported
	}
	for _, rules := range [][]MarkMatch{nil, {{Mask: 0}}} {
		_, _ = prepareCgroupBypassMarks(rules, true, true)
	}
	if calls != 0 {
		t.Fatal("empty or invalid policy must not attach a mark probe")
	}
	_, err := prepareCgroupBypassMarks([]MarkMatch{{Mark: 1, Mask: 1}}, true, true)
	if calls != 1 || !errors.Is(err, CiliumEBPF.ErrNotSupported) {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}

func TestCgroupMarkProbeHooks(t *testing.T) {
	for _, test := range []struct {
		udp, ipv6 bool
		want      []CiliumEBPF.AttachType
	}{
		{want: []CiliumEBPF.AttachType{CiliumEBPF.AttachCGroupInet4Connect}},
		{ipv6: true, want: []CiliumEBPF.AttachType{CiliumEBPF.AttachCGroupInet4Connect, CiliumEBPF.AttachCGroupInet6Connect}},
		{udp: true, want: []CiliumEBPF.AttachType{CiliumEBPF.AttachCGroupInet4Connect, CiliumEBPF.AttachCGroupUDP4Sendmsg}},
		{udp: true, ipv6: true, want: []CiliumEBPF.AttachType{CiliumEBPF.AttachCGroupInet4Connect, CiliumEBPF.AttachCGroupInet6Connect, CiliumEBPF.AttachCGroupUDP4Sendmsg, CiliumEBPF.AttachCGroupUDP6Sendmsg}},
	} {
		if got := cgroupMarkProbeHooks(test.udp, test.ipv6); !slices.Equal(got, test.want) {
			t.Fatalf("udp=%v ipv6=%v: hooks=%v want=%v", test.udp, test.ipv6, got, test.want)
		}
	}
}

func TestCgroupBypassMarkObjectInstructions(t *testing.T) {
	for name, variant := range map[string]struct {
		load func() (*CiliumEBPF.CollectionSpec, error)
		mark bool
	}{
		"normal":                   {load: loadCgroup},
		"coarse":                   {load: loadCgroupCoarse},
		"storage":                  {load: loadCgroupStorage},
		"storage_coarse":           {load: loadCgroupStorageCoarse},
		"tgid":                     {load: loadCgroupTGID},
		"tgid_coarse":              {load: loadCgroupTGIDCoarse},
		"tgid_storage":             {load: loadCgroupTGIDStorage},
		"tgid_storage_coarse":      {load: loadCgroupTGIDStorageCoarse},
		"mark":                     {load: loadCgroupMark, mark: true},
		"mark_coarse":              {load: loadCgroupMarkCoarse, mark: true},
		"mark_storage":             {load: loadCgroupMarkStorage, mark: true},
		"mark_storage_coarse":      {load: loadCgroupMarkStorageCoarse, mark: true},
		"tgid_mark":                {load: loadCgroupTGIDMark, mark: true},
		"tgid_mark_coarse":         {load: loadCgroupTGIDMarkCoarse, mark: true},
		"tgid_mark_storage":        {load: loadCgroupTGIDMarkStorage, mark: true},
		"tgid_mark_storage_coarse": {load: loadCgroupTGIDMarkStorageCoarse, mark: true},
	} {
		t.Run(name, func(t *testing.T) {
			spec, err := variant.load()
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
					if hasGetsockopt != variant.mark {
						t.Fatalf("connect/sendmsg program %s (%s) getsockopt=%v, want %v", symbol, program.SectionName, hasGetsockopt, variant.mark)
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
