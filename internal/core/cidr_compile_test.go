//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestCIDRDecisionsMatchIPSet(t *testing.T) {
	// Every subset includes different gaps, containment, mergeable pairs,
	// and family transitions. Reverse it to exercise unordered input too.
	candidates := []string{
		"0.0.0.0/0", "10.0.0.0/9", "10.128.0.0/9", "10.128.0.0/10",
		"192.0.2.1/32", "192.0.2.2/32", "255.255.255.255/32",
		"::/0", "::/128", "::1/128", "2001:db8::/33", "2001:db8:8000::/33",
	}
	for mask := 0; mask < 1<<len(candidates); mask++ {
		var rules []CIDRDecision
		for i, raw := range candidates {
			if mask>>i&1 != 0 {
				rules = append(rules, CIDRDecision{Prefix: netip.MustParsePrefix(raw), Action: DecisionPass})
			}
		}
		want, err := normalizeCIDRDecisions(rules, func(CIDRDecision) bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			got, err := compileDestinationPassDecisions(rules)
			if err != nil || !slices.Equal(got.ipv4, want.ipv4) || !slices.Equal(got.ipv6, want.ipv6) {
				t.Fatalf("rules %v: got %v %v (%v), want %v %v", rules, got.ipv4, got.ipv6, err, want.ipv4, want.ipv6)
			}
			slices.Reverse(rules)
		}
	}
}

func TestCIDRDecisionSnapshotIsolation(t *testing.T) {
	rules := []CIDRDecision{
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Action: DecisionPass},
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), Action: DecisionPass},
	}
	a, err := compileDestinationPassDecisions(rules)
	if err != nil {
		t.Fatal(err)
	}
	b, err := compileDestinationPassDecisions(rules)
	if err != nil {
		t.Fatal(err)
	}
	original := rules[0].Prefix
	rules[0].Prefix = netip.Prefix{}
	a.ipv4[0] = netip.Prefix{}
	a.ipv4 = append(a.ipv4, original)
	if b.ipv4[0] != original || a.ipv6[0] != rules[1].Prefix {
		t.Fatal("prefix storage shared across snapshots or families")
	}
}

func TestCIDRDecisionCapacityAfterNormalization(t *testing.T) {
	rules := sparsePassDecisions(maxDestinationCIDRPolicyEntries + 1)
	if _, err := compileDestinationPassDecisions(rules); !errors.Is(err, ErrPolicyCapacity) {
		t.Fatal(err)
	}
	// The last prefix resolves the overflow. A raw count check is unsafe.
	rules = append(rules, CIDRDecision{Prefix: netip.MustParsePrefix("20.0.0.0/8"), Action: DecisionPass})
	p, err := compileDestinationPassDecisions(rules)
	if err != nil || len(p.ipv4) != 1 || p.ipv4[0] != rules[len(rules)-1].Prefix {
		t.Fatal(err, len(p.ipv4))
	}
	rules = rules[:maxDestinationCIDRPolicyEntries+1]
	rules[len(rules)-1].Prefix = netip.MustParsePrefix("::/0")
	p, err = compileDestinationPassDecisions(rules)
	if err != nil || len(p.ipv4) != maxDestinationCIDRPolicyEntries || len(p.ipv6) != 1 {
		t.Fatal(err)
	}
	for _, bad := range []CIDRDecision{{}, {Prefix: rules[0].Prefix, Action: DecisionIntercept}, {Prefix: rules[0].Prefix, Action: Decision(99)}} {
		if _, err := compileDestinationPassDecisions(append(rules, bad)); err == nil || errors.Is(err, ErrPolicyCapacity) {
			t.Fatal(bad, err)
		}
	}
}

func TestDestinationCIDRDeltaOwnership(t *testing.T) {
	a, b, c, d := netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/9"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("203.0.113.0/24")
	old, next := []netip.Prefix{a, c}, []netip.Prefix{b, c, d}
	added, removed := destinationCIDRPolicyDelta(old, next)
	if !slices.Equal(added, []netip.Prefix{b, d}) || !slices.Equal(removed, []netip.Prefix{a}) {
		t.Fatal(added, removed)
	}
	added[0], removed[0] = d, d
	if old[0] != a || next[0] != b {
		t.Fatal("rollback scratch aliases policy")
	}
}

func TestCIDRDecisionActionIsolation(t *testing.T) {
	low := netip.MustParsePrefix("192.0.2.0/25")
	high := netip.MustParsePrefix("192.0.2.128/25")
	rules := []CIDRDecision{
		{Prefix: low, Action: DecisionIntercept, EchoReply: true},
		{Prefix: low, Action: DecisionPass},
		{Prefix: high, Action: DecisionIntercept},
		{Prefix: netip.MustParsePrefix("::ffff:192.0.2.0/121"), Action: DecisionPass},
	}
	cfg := ActionPolicy{Shared: ActionScope{DestinationCIDR: rules}}
	compiled, err := CompileActionPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(compiled.sharedForce.ipv4, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) ||
		!slices.Equal(compiled.sharedEchoReply.ipv4, []netip.Prefix{low}) ||
		!slices.Equal(compiled.sharedInitialBypass.ipv4, []netip.Prefix{low}) ||
		len(compiled.sharedInitialBypass.ipv6) != 0 {
		t.Fatal("actions were normalized together")
	}
	rules[1].EchoReply = true
	if _, err = CompileActionPolicy(cfg); err == nil {
		t.Fatal("accepted echo reply on pass")
	}
}
