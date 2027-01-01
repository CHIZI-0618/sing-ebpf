//go:build with_ebpf && (linux || android)

package core

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"unsafe"
)

func TestCompileHostAddresses(t *testing.T) {
	ipv4, ipv6 := compileHostAddresses([]netip.Addr{
		netip.MustParseAddr("2001:db8::2"),
		netip.MustParseAddr("192.0.2.2"),
		netip.MustParseAddr("::ffff:192.0.2.1"),
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("192.0.2.2"),
		{},
	})
	if expected := [][4]byte{{192, 0, 2, 1}, {192, 0, 2, 2}}; !slices.Equal(ipv4, expected) {
		t.Fatalf("unexpected IPv4 addresses: %v", ipv4)
	}
	if expected := [][16]byte{
		netip.MustParseAddr("2001:db8::1").As16(),
		netip.MustParseAddr("2001:db8::2").As16(),
	}; !slices.Equal(ipv6, expected) {
		t.Fatalf("unexpected IPv6 addresses: %v", ipv6)
	}
}

func TestCompileUIDRanges(t *testing.T) {
	if size := unsafe.Sizeof(uidLPMKey{}); size != 8 {
		t.Fatalf("unexpected UID LPM key size: %d", size)
	}
	entries := compileUIDRanges([]UIDRange{
		{Start: 0, End: 0},
		{Start: 1000, End: 99999},
	})
	for _, uid := range []uint32{0, 1000, 50000, 99999} {
		if !uidMatchesPrefixes(uid, entries) {
			t.Fatalf("UID %d is not covered", uid)
		}
	}
	for _, uid := range []uint32{1, 999, 100000} {
		if uidMatchesPrefixes(uid, entries) {
			t.Fatalf("UID %d is unexpectedly covered", uid)
		}
	}
}

func TestCompileFullUIDRange(t *testing.T) {
	entries := compileUIDRanges([]UIDRange{{Start: 0, End: ^uint32(0)}})
	if len(entries) != 1 || entries[0].PrefixLength != 0 {
		t.Fatalf("unexpected full UID range: %+v", entries)
	}
}

func TestCompileUIDPolicyPrecedence(t *testing.T) {
	entries, defaultBypass, err := compileUIDActionPolicy([]UIDDecision{
		{Start: 1000, End: 1199, Action: DecisionIntercept},
		{Start: 1300, End: 1999, Action: DecisionIntercept},
	}, DecisionPass)
	if err != nil {
		t.Fatal(err)
	}
	if !defaultBypass {
		t.Fatal("include policy did not enable default bypass")
	}
	for _, uid := range []uint32{1000, 1199, 1300, 1999} {
		if !uidMatchesPrefixes(uid, entries) {
			t.Fatalf("UID %d is not included", uid)
		}
	}
	for _, uid := range []uint32{999, 1200, 1299, 2000} {
		if uidMatchesPrefixes(uid, entries) {
			t.Fatalf("UID %d is unexpectedly included", uid)
		}
	}
}

func TestCompileEmptyConfiguredUIDPolicy(t *testing.T) {
	entries, defaultBypass, err := compileUIDActionPolicy(nil, DecisionPass)
	if err != nil {
		t.Fatal(err)
	}
	if !defaultBypass || len(entries) != 0 {
		t.Fatalf("unexpected empty include policy: default_bypass=%v entries=%v", defaultBypass, entries)
	}
}

func TestCompileExcludeOnlyUIDPolicy(t *testing.T) {
	entries, defaultBypass, err := compileUIDActionPolicy([]UIDDecision{{Start: 1000, End: 1999, Action: DecisionPass}}, DecisionIntercept)
	if err != nil {
		t.Fatal(err)
	}
	if defaultBypass || !uidMatchesPrefixes(1500, entries) || uidMatchesPrefixes(2000, entries) {
		t.Fatalf("unexpected exclude policy: default_bypass=%v entries=%v", defaultBypass, entries)
	}
}

func TestCompileUID1052UsesConfiguredPolicy(t *testing.T) {
	entries, defaultBypass, err := compileUIDActionPolicy([]UIDDecision{{Start: 1052, End: 1052, Action: DecisionPass}}, DecisionIntercept)
	if err != nil {
		t.Fatal(err)
	}
	if defaultBypass || !uidMatchesPrefixes(1052, entries) {
		t.Fatalf("UID 1052 was not handled as a configured exclusion: default_bypass=%v entries=%v", defaultBypass, entries)
	}

	entries, defaultBypass, err = compileUIDActionPolicy([]UIDDecision{{Start: 1052, End: 1052, Action: DecisionIntercept}}, DecisionPass)
	if err != nil {
		t.Fatal(err)
	}
	if !defaultBypass || !uidMatchesPrefixes(1052, entries) {
		t.Fatalf("UID 1052 was not handled as a configured inclusion: default_bypass=%v entries=%v", defaultBypass, entries)
	}
}

func TestCompileCIDRPrefixes(t *testing.T) {
	var decisions []CIDRDecision
	for _, p := range []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/9"),
		netip.MustParsePrefix("10.128.0.0/9"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("::ffff:192.0.2.0/120"),
		netip.MustParsePrefix("2001:db8::/33"),
		netip.MustParsePrefix("2001:db8:8000::/33"),
	} {
		decisions = append(decisions, CIDRDecision{Prefix: p, Action: DecisionPass})
	}
	policy, err := compileDestinationPassDecisions(decisions)
	ipv4, ipv6 := policy.ipv4, policy.ipv6
	if err != nil {
		t.Fatal(err)
	}
	expectedIPv4 := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.0.2.0/24"),
	}
	expectedIPv6 := []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}
	if !equalPrefixes(ipv4, expectedIPv4) || !equalPrefixes(ipv6, expectedIPv6) {
		t.Fatalf("unexpected compiled CIDRs: IPv4=%v IPv6=%v", ipv4, ipv6)
	}
}

func TestCompileActionPolicySnapshot(t *testing.T) {
	includeUID := []UIDDecision{{Start: 1000, End: 1002, Action: DecisionIntercept}}
	includeSource := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	includeMAC := []MACAddress{{0x02, 0, 0, 0, 0, 1}}
	policy, err := CompileActionPolicy(ActionPolicy{
		Local: ActionScope{
			Default:         DecisionPass,
			UID:             includeUID,
			DestinationCIDR: []CIDRDecision{{Prefix: netip.MustParsePrefix("198.18.1.1/15"), Action: DecisionIntercept}},
			DestinationPort: []PortDecision{{Protocol: ProtocolTCP, Port: 443, Action: DecisionPass}, {Protocol: ProtocolUDP, Port: 443, Action: DecisionPass}},
		},
		Shared: ActionScope{
			Default:    DecisionIntercept,
			SourceCIDR: []CIDRDecision{{Prefix: includeSource[0], Action: DecisionIntercept}},
			SourceMAC:  []MACDecision{{Address: includeMAC[0], Action: DecisionIntercept}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.uidEntries) == 0 || !policy.uidDefaultBypass ||
		len(policy.includeSource.ipv4) != 1 || len(policy.includeSourceMAC) != 1 ||
		len(policy.localBypassPortEntries) != 2 {
		t.Fatalf("compiled policy omitted configured rules: %+v", policy)
	}
	if policy.localForce.ipv4[0] != netip.MustParsePrefix("198.18.0.0/15") {
		t.Fatalf("ForceIntercept prefix was not normalized: %s", policy.localForce.ipv4[0])
	}
	includeUID[0].Start = 2000
	includeSource[0] = netip.MustParsePrefix("203.0.113.0/24")
	includeMAC[0][0] = 0x06
	if policy.uidDefaultBypass == false ||
		policy.includeSource.ipv4[0] != netip.MustParsePrefix("192.0.2.0/24") ||
		policy.includeSourceMAC[0][0] != 0x02 {
		t.Fatal("compiled policy retained mutable input slices")
	}
}

func TestCompileActionPolicyAllowsGlobalDNSHijackWithUIDPassDefault(t *testing.T) {
	policy, err := CompileActionPolicy(ActionPolicy{
		Local: ActionScope{
			Default: DecisionPass,
			UID:     []UIDDecision{{Start: 1000, End: 1000, Action: DecisionIntercept}},
			DestinationPort: []PortDecision{
				{Protocol: ProtocolTCP, Port: 53, Action: DecisionIntercept},
				{Protocol: ProtocolUDP, Port: 53, Action: DecisionIntercept},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.localBypassPortEntries) != 2 || policy.localBypassPortEntries[0].action != portActionIntercept || !policy.uidDefaultBypass {
		t.Fatalf("DNS hijack or UID pass-default was lost: mode=%v default_bypass=%v", policy.localBypassPortEntries, policy.uidDefaultBypass)
	}
}

func TestCompileActionPolicyAllowsGenericPortInterceptWithUIDPassDefault(t *testing.T) {
	_, err := CompileActionPolicy(ActionPolicy{
		Local: ActionScope{
			Default:         DecisionPass,
			DestinationPort: []PortDecision{{Protocol: ProtocolTCP, Port: 443, Action: DecisionIntercept}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDestinationCIDRPolicyDelta(t *testing.T) {
	current := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.0.2.0/24"),
	}
	next := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("198.51.100.0/24"),
	}
	additions, removals := destinationCIDRPolicyDelta(current, next)
	if !equalPrefixes(additions, next[1:]) || !equalPrefixes(removals, current[1:]) {
		t.Fatalf("unexpected CIDR delta: additions=%v removals=%v", additions, removals)
	}
}

func TestCompileActionPolicyCanonicalizesSourceMAC(t *testing.T) {
	macA := MACAddress{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	macB := MACAddress{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	macC := MACAddress{0x02, 0x00, 0x00, 0x00, 0x00, 0x03}

	decisions := []MACDecision{
		{Address: macC, Action: DecisionIntercept},
		{Address: macA, Action: DecisionIntercept},
		{Address: macC, Action: DecisionIntercept},
		{Address: macB, Action: DecisionPass},
		{Address: macA, Action: DecisionPass},
		{Address: macB, Action: DecisionPass},
	}
	for range maxSharedSourceMACPolicyEntries {
		decisions = append(decisions, MACDecision{Address: macB, Action: DecisionPass})
	}

	compiled, err := CompileActionPolicy(ActionPolicy{
		Local: ActionScope{Default: DecisionIntercept},
		Shared: ActionScope{
			Default:   DecisionIntercept,
			SourceMAC: decisions,
		},
	})
	if err != nil {
		t.Fatalf("CompileActionPolicy failed: %v", err)
	}

	wantInclude := []MACAddress{macA, macC}
	if !slices.Equal(compiled.includeSourceMAC, wantInclude) {
		t.Fatalf("includeSourceMAC = %v, want %v", compiled.includeSourceMAC, wantInclude)
	}
	wantExclude := []MACAddress{macA, macB}
	if !slices.Equal(compiled.excludeSourceMAC, wantExclude) {
		t.Fatalf("excludeSourceMAC = %v, want %v", compiled.excludeSourceMAC, wantExclude)
	}
}

func equalPrefixes(left []netip.Prefix, right []netip.Prefix) bool {
	return slices.Equal(left, right)
}

func uidMatchesPrefixes(uid uint32, entries []uidLPMKey) bool {
	for _, entry := range entries {
		prefix := binary.BigEndian.Uint32(entry.UID[:])
		if entry.PrefixLength == 0 || uid>>(32-entry.PrefixLength) == prefix>>(32-entry.PrefixLength) {
			return true
		}
	}
	return false
}

func TestReserveCIDRSlots(t *testing.T) {
	old := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/16"), netip.MustParsePrefix("192.0.2.0/24")}
	next := []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("192.0.0.0/16")}
	if reserveCIDRSlots(slices.Clone(old), next, 2) || !reserveCIDRSlots(old, next, 1) || old[0].String() != "172.16.0.0/16" {
		t.Fatal(old)
	}
}
