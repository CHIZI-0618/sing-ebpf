//go:build with_ebpf && (linux || android)

package core

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
	"sort"

	E "github.com/sagernet/sing/common/exceptions"

	"go4.org/netipx"
)

const (
	maxUIDPolicyEntries             = 4096
	maxDestinationCIDRPolicyEntries = 65536
	maxHostAddressPolicyEntries     = 4096
)

var ErrPolicyCapacity = E.New("eBPF policy exceeds map capacity")

type uidLPMKey struct {
	PrefixLength uint32
	UID          [4]byte
}

type ipv4CIDRLPMKey struct {
	PrefixLength uint32
	Address      [4]byte
}

type ipv6CIDRLPMKey struct {
	PrefixLength uint32
	Address      [16]byte
}

func compileUIDActionPolicy(decisions []UIDDecision, defaultAction Decision) ([]uidLPMKey, bool, error) {
	if !defaultAction.Valid() {
		return nil, false, E.New("invalid eBPF UID default action")
	}
	var pass, intercept []UIDRange
	for _, decision := range decisions {
		if decision.Start > decision.End || !decision.Action.Valid() {
			return nil, false, E.New("invalid eBPF UID decision")
		}
		if decision.Action == DecisionPass {
			pass = append(pass, UIDRange{Start: decision.Start, End: decision.End})
		} else {
			intercept = append(intercept, UIDRange{Start: decision.Start, End: decision.End})
		}
	}
	uidRanges := normalizeUIDRanges(pass)
	if defaultAction == DecisionPass {
		// A pass decision is not redundant when it overlaps an intercept
		// decision. Subtract it before encoding exceptions to the default.
		uidRanges = subtractUIDRanges(intercept, pass)
	}
	entries := compileUIDRanges(normalizeUIDRanges(uidRanges))
	if len(entries) > maxUIDPolicyEntries {
		return nil, false, E.New("UID policy compiles to too many eBPF map entries: ", len(entries), " > ", maxUIDPolicyEntries)
	}
	return entries, defaultAction == DecisionPass, nil
}

func compileUIDRanges(uidRanges []UIDRange) []uidLPMKey {
	entries := make(map[uidLPMKey]struct{})
	for _, uidRange := range uidRanges {
		start := uint64(uidRange.Start)
		end := uint64(uidRange.End)
		for start <= end {
			var blockSize uint64
			if start == 0 {
				blockSize = uint64(1) << 32
			} else {
				blockSize = uint64(1) << bits.TrailingZeros64(start)
			}
			remaining := end - start + 1
			for blockSize > remaining {
				blockSize >>= 1
			}
			entry := uidLPMKey{PrefixLength: uint32(32 - bits.TrailingZeros64(blockSize))}
			binary.BigEndian.PutUint32(entry.UID[:], uint32(start))
			entries[entry] = struct{}{}
			start += blockSize
		}
	}
	compiled := make([]uidLPMKey, 0, len(entries))
	for entry := range entries {
		compiled = append(compiled, entry)
	}
	sort.Slice(compiled, func(i, j int) bool {
		if compiled[i].PrefixLength != compiled[j].PrefixLength {
			return compiled[i].PrefixLength < compiled[j].PrefixLength
		}
		return binary.BigEndian.Uint32(compiled[i].UID[:]) < binary.BigEndian.Uint32(compiled[j].UID[:])
	})
	return compiled
}

func normalizeUIDRanges(uidRanges []UIDRange) []UIDRange {
	if len(uidRanges) == 0 {
		return nil
	}
	normalized := append([]UIDRange(nil), uidRanges...)
	sort.Slice(normalized, func(i, j int) bool {
		if normalized[i].Start != normalized[j].Start {
			return normalized[i].Start < normalized[j].Start
		}
		return normalized[i].End < normalized[j].End
	})
	merged := normalized[:0]
	for _, current := range normalized {
		if len(merged) == 0 {
			merged = append(merged, current)
			continue
		}
		last := &merged[len(merged)-1]
		if current.Start <= last.End || (last.End != ^uint32(0) && current.Start == last.End+1) {
			if current.End > last.End {
				last.End = current.End
			}
			continue
		}
		merged = append(merged, current)
	}
	return merged
}

func subtractUIDRanges(includeRanges []UIDRange, excludeRanges []UIDRange) []UIDRange {
	includeRanges = normalizeUIDRanges(includeRanges)
	excludeRanges = normalizeUIDRanges(excludeRanges)
	result := make([]UIDRange, 0, len(includeRanges))
	excludeIndex := 0
	for _, includeRange := range includeRanges {
		start := uint64(includeRange.Start)
		end := uint64(includeRange.End)
		for excludeIndex < len(excludeRanges) && uint64(excludeRanges[excludeIndex].End) < start {
			excludeIndex++
		}
		for index := excludeIndex; index < len(excludeRanges); index++ {
			excludeRange := excludeRanges[index]
			if uint64(excludeRange.Start) > end {
				break
			}
			if uint64(excludeRange.Start) > start {
				result = append(result, UIDRange{Start: uint32(start), End: excludeRange.Start - 1})
			}
			if uint64(excludeRange.End) >= end {
				start = end + 1
				break
			}
			start = uint64(excludeRange.End) + 1
		}
		if start <= end {
			result = append(result, UIDRange{Start: uint32(start), End: uint32(end)})
		}
	}
	return result
}

func compileCIDRPrefixes(prefixes []netip.Prefix) ([]netip.Prefix, []netip.Prefix, error) {
	var ipv4Builder netipx.IPSetBuilder
	var ipv6Builder netipx.IPSetBuilder
	for _, prefix := range prefixes {
		if !prefix.IsValid() {
			continue
		}
		prefix = prefix.Masked()
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96).Masked()
		}
		if prefix.Addr().Is4() {
			ipv4Builder.AddPrefix(prefix)
		} else {
			ipv6Builder.AddPrefix(prefix)
		}
	}
	ipv4Set, err := ipv4Builder.IPSet()
	if err != nil {
		return nil, nil, err
	}
	ipv6Set, err := ipv6Builder.IPSet()
	if err != nil {
		return nil, nil, err
	}
	return ipv4Set.Prefixes(), ipv6Set.Prefixes(), nil
}

// Both inputs are canonical, disjoint within each family and ordered by
// address (IPSet.Prefixes or compileHostPrefixes). Keep the delta ordered.
func destinationCIDRPolicyDelta(current, next []netip.Prefix) (additions, removals []netip.Prefix) {
	for len(current) > 0 && len(next) > 0 {
		switch current[0].Addr().Compare(next[0].Addr()) {
		case -1:
			removals = append(removals, current[0])
			current = current[1:]
		case 1:
			additions = append(additions, next[0])
			next = next[1:]
		default:
			if current[0] != next[0] {
				removals = append(removals, current[0])
				additions = append(additions, next[0])
			}
			current, next = current[1:], next[1:]
		}
	}
	return append(additions, next...), append(removals, current...)
}

// Move only obsolete, disjoint prefixes to the front. Removing a covering
// prefix before its replacements are present could expose a selected drop.
func reserveCIDRSlots(removals, next []netip.Prefix, needed int) bool {
	n := 0
	for index, old := range removals {
		for len(next) > 0 && next[0].Addr().Less(old.Addr()) && !next[0].Contains(old.Addr()) {
			next = next[1:]
		}
		if len(next) != 0 && next[0].Overlaps(old) {
			continue
		}
		removals[n], removals[index] = old, removals[n]
		n++
		if n == needed {
			return true
		}
	}
	return false
}
