//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"encoding/binary"
	"fmt"
	"os"
	"testing"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/sagernet/netlink"
	"github.com/sagernet/netlink/nl"
	"golang.org/x/sys/unix"
)

func netkitTestMode(t *testing.T) string {
	t.Helper()
	mode := os.Getenv("SING_EBPF_TEST_NETKIT")
	if mode == "" {
		return ""
	}
	t.Setenv("SING_EBPF_TEST_DELIVERY_LINK", "netkit")
	t.Setenv("SING_EBPF_TEST_DELIVERY_HOOK", "netkit")
	create, experiment, probe := createTCNetkitPair, netkitExperiment, probeSharedPeer
	t.Cleanup(func() { createTCNetkitPair, netkitExperiment, probeSharedPeer = create, experiment, probe })
	switch mode {
	case "native":
	case "peer", "gate", "udp_peer", "denied", "failed_attach":
		netkitExperiment = func(*tcDeliveryLink) (bool, bool) { return true, false }
		if mode == "denied" {
			probeSharedPeer = func(*tcDeliveryLink, uint16) error { return unix.EPERM }
		}
		if mode == "failed_attach" {
			attach := attachDeliveryNetkit
			t.Cleanup(func() { attachDeliveryNetkit = attach })
			// Only fail the peer hook following private TCX ingress.
			// A retry with a native primary must succeed, also on repair.
			primary := false
			attachDeliveryNetkit = func(opts link.NetkitOptions) (link.Link, error) {
				if opts.Attach == CiliumEBPF.AttachNetkitPeer && !primary {
					return nil, unix.EPERM
				}
				primary = opts.Attach == CiliumEBPF.AttachNetkitPrimary
				return attach(opts)
			}
		}
	case "headroom":
		createTCNetkitPair = func(host, peer string, ns int) error {
			return addTCNetkitPairWithHeadroom(host, peer, ns, 128)
		}
		netkitExperiment = func(d *tcDeliveryLink) (bool, bool) {
			if err := checkNetkitHeadroom(d.redirect.Attrs().Index); err != nil {
				t.Errorf("primary: %v", err)
				return false, false
			}
			if err := d.namespace.with(func() error { return checkNetkitHeadroom(d.delivery.Attrs().Index) }); err != nil {
				t.Errorf("peer: %v", err)
				return false, false
			}
			return false, true
		}
	default:
		t.Fatalf("unknown netkit test mode %q", mode)
	}
	return mode
}

// An older kernel can ignore the new attribute on creation. Check the nested
// RTM_GETLINK response on both ends, independently of the request.
func checkNetkitHeadroom(index int) error {
	req := nl.NewNetlinkRequest(unix.RTM_GETLINK, unix.NLM_F_REQUEST)
	msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
	msg.Index = int32(index)
	req.AddData(msg)
	resp, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWLINK)
	if err != nil {
		return err
	}
	if len(resp) != 1 || len(resp[0]) < unix.SizeofIfInfomsg {
		return fmt.Errorf("invalid link response for index %d", index)
	}
	data := resp[0][unix.SizeofIfInfomsg:]
	for _, kind := range []uint16{unix.IFLA_LINKINFO, nl.IFLA_INFO_DATA, netkitHeadroomAttr} {
		attrs, err := nl.ParseRouteAttr(data)
		if err != nil {
			return err
		}
		data = nil
		for _, attr := range attrs {
			if attr.Attr.Type&0x3fff == kind {
				data = attr.Value
				break
			}
		}
		if data == nil {
			return fmt.Errorf("link %d missing attribute %d", index, kind)
		}
	}
	if len(data) != 2 || binary.NativeEndian.Uint16(data) < 128 {
		return fmt.Errorf("unexpected link headroom: %x", data)
	}
	return nil
}

func requireNetkitMode(t *testing.T, d *tcDeliveryLink, mode string) {
	t.Helper()
	if mode == "" {
		return
	}
	redirect := d.sharedRedirect
	wantFallback := map[string]string{"denied": "redirect_peer_delivery_failed", "failed_attach": "netkit_peer_attach_failed"}[mode]
	if d.hookSelection.Selected != "netkit" || d.privateLookupLink == nil || d.udpLookupMode != "private_sk_lookup" ||
		(mode == "peer" || mode == "gate" || mode == "udp_peer") != (redirect.Selected == "bpf_redirect_peer") || (mode == "headroom") != d.reservedHeadroom ||
		redirect.FallbackReason != wantFallback {
		t.Fatalf("mode=%s hook=%+v redirect=%+v lookup=%s reserved=%v", mode, d.hookSelection, redirect, d.udpLookupMode, d.reservedHeadroom)
	}
}

func TestTCNetkitDeliveryIntegration(t *testing.T) {
	mode := netkitTestMode(t)
	if mode == "" {
		t.Skip("set SING_EBPF_TEST_NETKIT")
	}
	// IPv6 UDP listeners may not enter SOCKMAP on all kernels. The full
	// round-trip suite also covers that direct-listener fallback.
	testTCIsolatedRoundTrip(t, false, true, false, false, false, false)
}

func transportTestMode() string {
	if mode := os.Getenv("SING_EBPF_TEST_NETKIT"); mode != "" {
		return mode
	}
	return os.Getenv("SING_EBPF_TEST_SHARED_REDIRECT")
}

// All three TCX trials require the same real peer probe and private gate.
// The selected pair alone does not say which protocols take the shortcut.
func selectTransportClassifier(t *testing.T, backend *commonEBPF.TCBackend) {
	t.Helper()
	mode := transportTestMode()
	if mode != "gate" && mode != "udp_peer" {
		return
	}
	if err := rawTCBackend(backend).SetTransportTestClassifier(mode == "udp_peer"); err != nil {
		t.Fatal(err)
	}
	t.Logf("shared classifier: TCP ordinary, UDP peer=%t", mode == "udp_peer")
}

// Observe IPv4 transmissions on the primary during each round-trip phase.
// Peer redirects skip this hook. Do not instrument the timed workloads.
func countTestTransmits(t *testing.T, d *tcDeliveryLink) func(bool) {
	t.Helper()
	if err := ensureTCClsact(d.redirect); err != nil {
		t.Fatal(err)
	}
	m, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	program, err := CiliumEBPF.NewProgram(&CiliumEBPF.ProgramSpec{
		Type: CiliumEBPF.SchedCLS, License: "GPL",
		Instructions: asm.Instructions{
			asm.LoadMem(asm.R2, asm.R1, 16, asm.Word),
			asm.JNE.Imm(asm.R2, int32(binary.NativeEndian.Uint16([]byte{8, 0})), "pass"),
			asm.StoreImm(asm.RFP, -4, 0, asm.Word),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -4),
			asm.LoadMapPtr(asm.R1, m.FD()),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "pass"),
			asm.Mov.Imm(asm.R1, 1),
			asm.StoreXAdd(asm.R0, asm.R1, asm.DWord),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("pass"),
			asm.Return(),
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer program.Close()
	if _, err = attachTCFilter(d.redirect, netlink.HANDLE_MIN_EGRESS, program.FD(), "sb_test_xmit", 1, 1); err != nil {
		t.Fatal(err)
	}
	var previous uint64
	return func(want bool) {
		t.Helper()
		var n uint64
		if err := m.Lookup(uint32(0), &n); err != nil {
			t.Fatal(err)
		}
		if (n > previous) != want {
			t.Fatalf("primary IPv4 transmits=%d want ordinary=%t", n-previous, want)
		}
		previous = n
	}
}
