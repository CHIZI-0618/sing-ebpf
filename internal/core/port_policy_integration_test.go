//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"fmt"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
)

func newPortPolicyTestMap(t testing.TB, n int) (*CiliumEBPF.Map, []compiledPortDecision) {
	t.Helper()
	m, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.Hash, KeySize: 4, ValueSize: 1, MaxEntries: uint32(n), Flags: bpfFlagNoPrealloc})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	entries := make([]compiledPortDecision, n)
	for i := range entries {
		entries[i] = compiledPortDecision{tcPortKey{Protocol: ProtocolTCP, Port: uint16(i + 1)}, uint8(1 + i%2)}
	}
	return m, entries
}
func TestPortPolicyIntegration(t *testing.T) {
	requireEBPFIntegration(t, "check port policy contents")
	for _, n := range []int{2, 64, 512, 4096} {
		m, entries := newPortPolicyTestMap(t, n)
		if err := populatePortPolicyMap(m, entries); err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			var v uint8
			if err := m.Lookup(e.key, &v); err != nil || v != e.action {
				t.Fatal(e, v, err)
			}
		}
	}
}

func BenchmarkPortPolicy(b *testing.B) {
	requireEBPFIntegration(b, "measure port map updates")
	for _, n := range []int{2, 64, 512, 4096} {
		for _, mode := range []string{"single", "policy"} {
			b.Run(fmt.Sprintf("%s/%d", mode, n), func(b *testing.B) {
				m, entries := newPortPolicyTestMap(b, n)
				for b.Loop() {
					if mode == "single" {
						for _, e := range entries {
							if err := m.Update(&e.key, &e.action, CiliumEBPF.UpdateAny); err != nil {
								b.Fatal(err)
							}
						}
					} else if err := populatePortPolicyMap(m, entries); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
