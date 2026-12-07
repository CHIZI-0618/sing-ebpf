//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"encoding/binary"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
)

func TestPrivateLookupEntryGateIntegration(t *testing.T) {
	requireEBPFIntegration(t, "private SK_LOOKUP entry gate")
	requireTCSocketAssignment(t)
	backend, err := PrepareTC(TCConfig{ListenerPort: 65530, EnableLocal: true,
		EnableIPv4: true, EnableTCP: true, EnableUDP: true, AssignmentCapacity: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	objects, err := backend.LoadPrivateLookup(42, backend.NetworkGeneration())
	if err != nil {
		t.Skipf("private lookup unavailable: %v", err)
	}
	defer objects.Close()
	if err = backend.Enable(); err != nil {
		t.Fatal(err)
	}
	if err = objects.Maps["private_entry_map"].Put(uint32(0), [2]uint32{43, 2}); err == nil {
		t.Fatal("frozen entry gate was mutable")
	}
	ctx := make([]byte, 72)
	binary.NativeEndian.PutUint32(ctx[8:], 2)
	binary.NativeEndian.PutUint32(ctx[12:], 17)
	binary.NativeEndian.PutUint32(ctx[64:], 42)
	program := objects.Programs["sing_ebpf_private_lookup"]
	run := func(want uint32) {
		t.Helper()
		result, err := program.Run(&CiliumEBPF.RunOptions{Context: ctx})
		if err != nil {
			t.Skipf("SK_LOOKUP test-run unavailable: %v", err)
		}
		if result != want {
			t.Fatalf("result=%d want=%d", result, want)
		}
	}
	// Matching entry with no listener fails closed. Foreign interfaces and a
	// retired generation must not assign any socket.
	run(0)
	binary.NativeEndian.PutUint32(ctx[64:], 41)
	run(1)
	binary.NativeEndian.PutUint32(ctx[64:], 42)
	if err = backend.SetNetworkGeneration(2); err != nil {
		t.Fatal(err)
	}
	run(1)
}
