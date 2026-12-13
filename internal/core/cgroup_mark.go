//go:build with_ebpf && (linux || android)

package core

import (
	"slices"

	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	E "github.com/sagernet/sing/common/exceptions"
)

var probeCgroupGetsockopt = func() error {
	return features.HaveProgramHelper(CiliumEBPF.CGroupSockAddr, asm.FnGetsockopt)
}

func normalizeBypassMarks(rules []MarkMatch) ([]MarkMatch, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	normalized := make([]MarkMatch, 0, len(rules))
	seen := make(map[MarkMatch]struct{}, len(rules))
	for _, rule := range rules {
		if rule.Mask == 0 {
			return nil, E.New("invalid eBPF bypass mark: mask must be non-zero")
		}
		if rule.Mark&^rule.Mask != 0 {
			return nil, E.New("invalid eBPF bypass mark: mark has bits outside mask")
		}
		if _, exists := seen[rule]; exists {
			continue
		}
		seen[rule] = struct{}{}
		normalized = append(normalized, rule)
	}
	if len(normalized) > MaxCgroupBypassMarks {
		return nil, E.New("eBPF bypass mark policy exceeds maximum entries: ", len(normalized), " > ", MaxBypassMarks)
	}
	return normalized, nil
}

func prepareCgroupBypassMarks(rules []MarkMatch) ([]MarkMatch, error) {
	normalized, err := normalizeBypassMarks(rules)
	if err != nil || len(normalized) == 0 {
		return normalized, err
	}
	if err = probeCgroupGetsockopt(); err != nil {
		return nil, E.Cause(err, "cgroup bypass mark requires bpf_getsockopt for socket-address programs (Linux 5.8+ or a backport)")
	}
	return normalized, nil
}

// BypassMarks returns the configured cgroup fwmark bypass rules.
func (b *CgroupBackend) BypassMarks() []MarkMatch {
	if b == nil {
		return nil
	}
	b.access.RLock()
	defer b.access.RUnlock()
	return slices.Clone(b.bypassMarks)
}
