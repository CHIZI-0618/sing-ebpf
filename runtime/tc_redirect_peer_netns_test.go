//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"os"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

// Exercise both veth choices even on hosts where native netkit wins.
func forceTestSharedRedirect(t *testing.T, mode string) {
	t.Helper()
	if mode == "" {
		return
	}
	create, probe := createTCNetkitPair, probeSharedPeer
	t.Cleanup(func() { createTCNetkitPair, probeSharedPeer = create, probe })
	createTCNetkitPair = func(string, string, int) error { return unix.EOPNOTSUPP }
	t.Setenv("SING_EBPF_TEST_DELIVERY_LINK", "veth")
	t.Setenv("SING_EBPF_TEST_DELIVERY_HOOK", "")
	switch mode {
	case "peer", "gate", "udp_peer":
	case "ordinary":
		probeSharedPeer = func(*tcDeliveryLink, uint16) error { return unix.EPERM }
	default:
		t.Fatalf("unknown redirect mode %q", mode)
	}
}

func TestTCSharedRedirectIntegration(t *testing.T) {
	if os.Getenv("SING_EBPF_TEST_SHARED_REDIRECT") == "" {
		t.Skip("set SING_EBPF_TEST_SHARED_REDIRECT to peer, gate, udp_peer or ordinary")
	}
	for _, ipv6 := range []bool{false, true} {
		t.Run(map[bool]string{false: "ipv4", true: "ipv6"}[ipv6], func(t *testing.T) {
			forceTestSharedRedirect(t, os.Getenv("SING_EBPF_TEST_SHARED_REDIRECT"))
			testTCIsolatedRoundTrip(t, false, true, ipv6, false, false, false)
		})
	}
}

// A successful peer round trip must not use host veth transmit. Block that
// path on the fixture's private device, leaving ingress and replies intact.
func blockTestVethTransmit(t *testing.T, d *tcDeliveryLink) {
	t.Helper()
	if err := ensureTCClsact(d.redirect); err != nil {
		t.Fatal(err)
	}
	drop, err := CiliumEBPF.NewProgram(&CiliumEBPF.ProgramSpec{
		Type: CiliumEBPF.SchedCLS, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 2), asm.Return()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer drop.Close()
	if _, err = attachTCFilter(d.redirect, netlink.HANDLE_MIN_EGRESS, drop.FD(), "sb_test_drop", 1, 1); err != nil {
		t.Fatal(err)
	}
}
