//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func TestConnectedUDPRecoveryRejectsUnavailablePeerMap(t *testing.T) {
	for _, state := range []cgroupRuntime{
		{sk_storage: true},
		{udp_peer_map_fd: -1},
		{socket_release_supported: true},
	} {
		// No valid token or peer FD: the backend must reject this combination
		// before attempting any map syscall, independently of caller guards.
		backend := &CgroupBackend{runtime: &state}
		_, err := backend.RecoverConnectedUDPOriginal(netip.MustParseAddrPort("127.128.0.9:12345"))
		if !errors.Is(err, unix.ENOENT) {
			t.Fatalf("unsupported recovery returned %v, want ENOENT", err)
		}
	}
}
