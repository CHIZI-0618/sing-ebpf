//go:build with_ebpf && (linux || android)

package core

import (
	"fmt"
	"net/netip"
	"testing"
)

func sparsePassDecisions(n int) []CIDRDecision {
	rules := make([]CIDRDecision, n)
	for i := range rules {
		addr := netip.AddrFrom4([4]byte{20, byte(i >> 15), byte(i >> 7), byte(i << 1)})
		rules[i] = CIDRDecision{Prefix: netip.PrefixFrom(addr, 32), Action: DecisionPass}
	}
	return rules
}

func BenchmarkDestinationCIDRCompile(b *testing.B) {
	for _, n := range []int{16384, 34000, maxDestinationCIDRPolicyEntries} {
		rules := sparsePassDecisions(n)
		b.Run(fmt.Sprintf("update/%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				p, err := compileDestinationPassDecisions(rules)
				if err != nil || len(p.ipv4) != n {
					b.Fatal(err, len(p.ipv4))
				}
			}
		})
		b.Run(fmt.Sprintf("initial/%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				p, err := CompileActionPolicy(ActionPolicy{Local: ActionScope{DestinationCIDR: rules}})
				if err != nil || len(p.localInitialBypass.ipv4) != n {
					b.Fatal(err, len(p.localInitialBypass.ipv4))
				}
			}
		})
	}
}

func BenchmarkDestinationCIDRDelta(b *testing.B) {
	rules := sparsePassDecisions(34000)
	current := make([]netip.Prefix, len(rules))
	for i, r := range rules {
		current[i] = r.Prefix
	}
	for _, step := range []int{1, 1000} {
		next := append([]netip.Prefix(nil), current...)
		for i := 0; i < len(next); i += step {
			next[i] = netip.PrefixFrom(next[i].Addr().Next(), 32)
		}
		b.Run(fmt.Sprintf("changed/%d", len(next)/step), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				add, remove := destinationCIDRPolicyDelta(current, next)
				if len(add) != len(next)/step || len(remove) != len(add) {
					b.Fatal(len(add), len(remove))
				}
			}
		})
	}
}
