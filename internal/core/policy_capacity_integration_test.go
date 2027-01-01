//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"errors"
	"net/netip"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
)

func TestCIDRTransitionIntegration(t *testing.T) {
	requireEBPFIntegration(t, "test bounded policy replacement")
	newTrie := func(size, capacity uint32) *CiliumEBPF.Map {
		m, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.LPMTrie, KeySize: size, ValueSize: 1, MaxEntries: capacity, Flags: bpfFlagNoPrealloc})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.Close() })
		return m
	}
	build := func(x byte) []netip.Prefix {
		var out []netip.Prefix
		for j := byte(0); j < 4; j++ {
			out = append(out, netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, x, 2 * j}), 32))
		}
		return out
	}
	a, b := build(113), build(114)
	check := func(m *CiliumEBPF.Map, prefixes []netip.Prefix, present bool) {
		t.Helper()
		for _, p := range prefixes {
			var v uint8
			err := m.Lookup(ipv4CIDRLPMKey{PrefixLength: 32, Address: p.Addr().As4()}, &v)
			if present && (err != nil || v != 1) || !present && !errors.Is(err, CiliumEBPF.ErrKeyNotExist) {
				t.Fatalf("capacity=%d %v present=%v: %d %v", m.MaxEntries(), p, present, v, err)
			}
		}
	}
	for _, capacity := range []uint32{4, 5, 8} {
		m := newTrie(8, capacity)
		var old []netip.Prefix
		for _, next := range [][]netip.Prefix{a, b, a, nil} {
			if err := replaceCIDRPolicyMap(m, old, next); err != nil {
				t.Fatal(err)
			}
			check(m, old, false)
			check(m, next, true)
			old = next
		}
	}
	m, v6 := newTrie(8, 4), newTrie(20, 1)
	if err := replaceCIDRPolicyMap(m, nil, a); err != nil {
		t.Fatal(err)
	}
	old6 := []netip.Prefix{netip.MustParsePrefix("2001:db8::1/128")}
	if err := replaceCIDRPolicyMap(v6, nil, old6); err != nil {
		t.Fatal(err)
	}
	for _, next := range [][]netip.Prefix{append(a, b[0]), {netip.MustParsePrefix("203.0.113.0/24")}} {
		_, err := replaceDualStackCIDRPolicy(m, v6, dualStackCIDRPrefixes{a, old6}, dualStackCIDRPrefixes{next, nil}, "test ", "bypass")
		if !errors.Is(err, ErrPolicyCapacity) || policyRollbackFailed(err) {
			t.Fatalf("unexpected transition result: %v", err)
		}
		check(m, a, true)
		var value uint8
		if err := v6.Lookup(ipv6CIDRLPMKey{PrefixLength: 128, Address: old6[0].Addr().As16()}, &value); err != nil || value != 1 {
			t.Fatalf("IPv6 rollback: %v %d", err, value)
		}
	}
	// Leave an unrelated key in a five-slot trie to force partial insertion
	// after the first three deletions. Both parts must roll back.
	m = newTrie(8, 5)
	extra := build(115)[:1]
	if err := replaceCIDRPolicyMap(m, nil, append(a, extra...)); err != nil {
		t.Fatal(err)
	}
	if err := replaceCIDRPolicyMap(m, a, b); err == nil || policyRollbackFailed(err) {
		t.Fatalf("partial update: %v", err)
	}
	check(m, a, true)
	check(m, b, false)
	check(m, extra, true)
}
