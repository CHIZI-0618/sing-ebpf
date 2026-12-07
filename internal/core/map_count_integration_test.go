//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"context"
	"os"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
)

func TestKernelMapCountIntegration(t *testing.T) {
	requireEBPFIntegration(t, "kernel map element count")
	m, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 64})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for key := uint32(0); key < 37; key++ {
		if err = m.Put(key, key); err != nil {
			t.Fatal(err)
		}
	}
	info, err := m.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := info.ID()
	counts, err := readKernelMapCounts(context.Background(), []CiliumEBPF.MapID{id})
	if err != nil {
		if os.Getenv("SING_EBPF_TEST_KERNEL_COUNT") == "required" {
			t.Fatal(err)
		}
		t.Skipf("optional counter unavailable: %v", err)
	}
	if counts[id] != 37 {
		t.Fatalf("counts=%v", counts)
	}
}
