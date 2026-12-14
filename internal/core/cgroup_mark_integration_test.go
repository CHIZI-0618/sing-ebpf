//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestCgroupBypassMarkCapabilityIntegration(t *testing.T) {
	requireEBPFIntegration(t, "verify cgroup SO_MARK operation and hook availability")
	for _, udp := range []bool{false, true} {
		name := "tcp"
		if udp {
			name = "tcp_udp"
		}
		t.Run(name, func(t *testing.T) {
			err := probeCgroupMarkSupport(udp, true)
			switch os.Getenv("SING_EBPF_TEST_CGROUP_MARK") {
			case "required":
				if err != nil {
					t.Fatal(err)
				}
			case "unsupported":
				if !errors.Is(err, CiliumEBPF.ErrNotSupported) {
					t.Fatalf("unsupported guest: probe returned %v", err)
				}
			default:
				if err != nil && !errors.Is(err, CiliumEBPF.ErrNotSupported) {
					t.Fatal(err)
				}
			}
			if err == nil {
				return
			}
			// Mark bypass must fail before accessing the configured cgroup.
			// Without marks the ordinary backend still reaches that validation.
			config := CgroupConfig{
				Path: "/nonexistent-cgroup-for-mark-test", EnableTCP: true, EnableUDP: udp, EnableIPv6: true,
				BypassMarks: []MarkMatch{{Mark: 1, Mask: 1}}, MapCapacity: DefaultCgroupMapCapacity(),
				RedirectIPv4: netip.MustParsePrefix("127.128.0.0/9"), RedirectIPv6: netip.MustParsePrefix("fd00::/64"),
				UDPTimeout: time.Minute,
			}
			backend, err := PrepareCgroup(config)
			if backend != nil || !errors.Is(err, CiliumEBPF.ErrNotSupported) {
				t.Fatalf("mark backend=%v err=%v", backend, err)
			}
			config.BypassMarks = nil
			backend, err = PrepareCgroup(config)
			if backend != nil || !errors.Is(err, unix.ENOENT) {
				t.Fatalf("unmarked backend must not require SO_MARK: backend=%v err=%v", backend, err)
			}
		})
	}
}
