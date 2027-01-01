//go:build with_ebpf && (linux || android)

package singebpf

import (
	"net/netip"
	"testing"
)

func TestTCUninitializedFlowOperations(t *testing.T) {
	src := netip.MustParseAddrPort("192.0.2.1:49000")
	dst := netip.MustParseAddrPort("198.51.100.2:53")
	for _, backend := range []*TCBackend{nil, {}} {
		if _, h, err := backend.AcceptTCP(src, dst); err == nil || h.IsValid() {
			t.Fatal("accepted on an uninitialized backend")
		}
		if _, err := backend.LookupUDPAssignment(src, dst, 0); err == nil {
			t.Fatal("read an assignment without a backend")
		}
		if h, err := backend.AcquireUDPReturnRoute(src, dst, 1); err == nil || h.IsValid() {
			t.Fatal("retained a route without a backend")
		}
		if ok, err := backend.ReleaseUDPAssignmentIfMatch(src, dst, 0, TCAssignment{}); err == nil || ok {
			t.Fatal("released an assignment without a backend")
		}
	}
}
