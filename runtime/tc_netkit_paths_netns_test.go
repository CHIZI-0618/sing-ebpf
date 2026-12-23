//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"encoding/binary"
	"fmt"
	"os"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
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
	case "peer", "denied", "failed_attach":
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
		(mode == "peer") != (redirect.Selected == "bpf_redirect_peer") || (mode == "headroom") != d.reservedHeadroom ||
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
