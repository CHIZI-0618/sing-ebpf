//go:build with_ebpf && (linux || android)

package runtime

import (
	"errors"
	"os"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

var (
	// Integration comparisons opt in per owned pair. Neither experiment
	// changes the default on unmeasured hosts.
	netkitExperiment     = func(*tcDeliveryLink) (peer, headroom bool) { return false, false }
	attachDeliveryNetkit = link.AttachNetkit
	attachPrivateLookup  = link.AttachNetNs
)

// Only caller-owned delivery devices use this unordered chain. Public TC
// interfaces continue to use the priority-aware attachment implementation.
func (d *tcDeliveryLink) attachIsolatedHooks(backend *commonEBPF.TCBackend, priority uint16) error {
	d.hookSelection = commonEBPF.BackendSelection{Requested: "tcx", Probed: "unknown"}
	if d.redirect.Type() == "netkit" {
		d.hookSelection.Requested = "netkit"
		peer, reserved := netkitExperiment(d)
		if peer {
			if err := d.probeSharedRedirect(backend, priority); err != nil {
				return err
			}
			peer = d.sharedRedirect.Selected == "bpf_redirect_peer"
		}
		err := d.attachNativeDelivery(backend, peer, reserved)
		if err != nil && (peer || reserved) {
			if closeErr := d.closeDeliveryHooks(); closeErr != nil {
				return E.Errors(err, closeErr)
			}
			if peer {
				d.sharedRedirect.Reject("bpf_redirect_peer", "attach", "netkit_peer_attach_failed", err)
				d.sharedRedirect.Verify("bpf_redirect", "fallback")
			}
			err = d.attachNativeDelivery(backend, false, false)
		}
		if err == nil {
			d.hookSelection.Verify("netkit", "attach")
			return nil
		}
		d.hookSelection.Reject("netkit", "setup", "netkit_hook_unavailable", err)
		if closeErr := d.closeDeliveryHooks(); closeErr != nil {
			return E.Errors(err, closeErr)
		}
	}
	var err error
	returnProgram := rawTCBackend(backend).IsolatedReturnProgram()
	if returnProgram == nil {
		return E.New("TC eBPF program is unavailable")
	}
	d.returnHook, err = link.AttachTCX(link.TCXOptions{Interface: d.redirect.Attrs().Index,
		Program: returnProgram, Attach: CiliumEBPF.AttachTCXIngress})
	if err == nil {
		err = d.namespace.with(func() error {
			var attachErr error
			d.deliveryHook, attachErr = link.AttachTCX(link.TCXOptions{Interface: d.delivery.Attrs().Index,
				Program: rawTCBackend(backend).DeliveryIngressProgram(d.udpLookupLink != nil), Attach: CiliumEBPF.AttachTCXIngress})
			return attachErr
		})
	}
	if err == nil {
		d.hookSelection.Verify("tcx", "attach")
		return nil
	}
	d.hookSelection.Reject("tcx", "attach", "tcx_hook_unavailable", err)
	if closeErr := d.closeDeliveryHooks(); closeErr != nil {
		return E.Errors(err, closeErr)
	}
	if err = ensureTCClsact(d.redirect); err != nil {
		return err
	}
	d.returnFilter, err = attachTCFilter(d.redirect, netlink.HANDLE_MIN_INGRESS,
		rawTCBackend(backend).IsolatedReturnProgramFD(), "sb_tc_return", tcReturnFilterHandle, priority)
	if err != nil {
		return err
	}
	err = d.namespace.with(func() error {
		if err := ensureTCClsact(d.delivery); err != nil {
			return err
		}
		fd := rawTCBackend(backend).DeliveryIngressProgramFD()
		if d.udpLookupLink != nil {
			fd = rawTCBackend(backend).DeliveryIngressSKLookupProgramFD()
		}
		var err error
		d.filter, err = attachTCFilter(d.delivery, netlink.HANDLE_MIN_INGRESS, fd,
			"sb_tc_deliver", tcDeliveryFilterHandle, priority)
		return err
	})
	if err == nil {
		d.hookSelection.Verify("clsact", "attach")
	}
	return err
}

func (d *tcDeliveryLink) attachNativeDelivery(backend *commonEBPF.TCBackend, peer, reserved bool) error {
	if !rawTCBackend(backend).PrivateLookupReady() {
		return E.New("native netkit requires registered SOCKMAP listeners")
	}
	d.privateGeneration = rawTCBackend(backend).NetworkGeneration()
	var err error
	d.privateLookup, err = rawTCBackend(backend).LoadPrivateLookup(uint32(d.delivery.Attrs().Index), d.privateGeneration)
	if err != nil {
		return err
	}
	err = d.namespace.with(func() error {
		attached, attachErr := attachPrivateLookup(int(d.namespace.handle), d.privateLookup.Programs["sing_ebpf_private_lookup"])
		if attachErr != nil {
			return attachErr
		}
		if attached == nil {
			return E.New("missing private lookup link")
		}
		d.privateLookupLink = attached
		return nil
	})
	if err != nil {
		return err
	}
	programs, err := rawTCBackend(backend).LoadNetkitDeliveryPrograms(peer, reserved)
	if err == nil {
		d.netkitPrograms = programs
		if peer {
			// Every frame, including ordinary redirects, must pass the same
			// magic/mark gate exactly once. Move it to private ingress.
			err = d.namespace.with(func() error {
				var attachErr error
				d.deliveryHook, attachErr = link.AttachTCX(link.TCXOptions{Interface: d.delivery.Attrs().Index,
					Program: programs[0], Attach: CiliumEBPF.AttachTCXIngress})
				return attachErr
			})
		} else {
			d.deliveryHook, err = attachDeliveryNetkit(link.NetkitOptions{Interface: d.redirect.Attrs().Index,
				Program: programs[0], Attach: CiliumEBPF.AttachNetkitPrimary})
		}
		if err == nil {
			d.returnHook, err = attachDeliveryNetkit(link.NetkitOptions{Interface: d.redirect.Attrs().Index,
				Program: programs[1], Attach: CiliumEBPF.AttachNetkitPeer})
		}
	}
	if err != nil {
		return err
	}
	d.reservedHeadroom = reserved
	if d.udpLookupLink != nil {
		if err = d.udpLookupLink.Close(); err != nil {
			return err
		}
		d.udpLookupLink = nil
	}
	if rawTCBackend(backend).UDPEnabled() {
		d.udpLookupSelection = nil
		d.udpLookupMode = "private_sk_lookup"
		d.udpLookupFallback = ""
	}
	return nil
}

func (d *tcDeliveryLink) closeDeliveryHooks() error {
	for _, owner := range []*link.Link{&d.deliveryHook, &d.returnHook} {
		if *owner != nil {
			if err := (*owner).Close(); err != nil {
				return err
			}
			*owner = nil
		}
	}
	if d.privateLookupLink != nil {
		if err := d.privateLookupLink.Close(); err != nil {
			return err
		}
		d.privateLookupLink = nil
	}
	if d.privateLookup != nil {
		d.privateLookup.Close()
		d.privateLookup = nil
	}
	for len(d.netkitPrograms) > 0 {
		program := d.netkitPrograms[0]
		if err := program.Close(); err != nil {
			return err
		}
		d.netkitPrograms = d.netkitPrograms[1:]
	}
	return nil
}

func deliveryHookAttached(hook link.Link, index int, attach CiliumEBPF.AttachType, native bool) (bool, error) {
	if hook == nil {
		return false, nil
	}
	// Some link.Info implementations format their syscall error with %s,
	// losing errors.Is. Inspect the owned descriptor before issuing the call.
	if descriptor, ok := hook.(interface{ FD() int }); ok && descriptor.FD() < 0 {
		return false, nil
	}
	info, err := hook.Info()
	if err != nil {
		if errors.Is(err, os.ErrClosed) || errors.Is(err, unix.EBADF) || errors.Is(err, unix.EBADFD) || tcLinkNotFound(err) {
			return false, nil
		}
		return false, err
	}
	if native {
		netkit := info.Netkit()
		return netkit != nil && netkit.Ifindex == uint32(index) && uint32(netkit.AttachType) == uint32(attach), nil
	}
	tcx := info.TCX()
	return tcx != nil && tcx.Ifindex == uint32(index) && uint32(tcx.AttachType) == uint32(attach), nil
}

func (d *tcDeliveryLink) isolatedHooksHealthy() (bool, error) {
	if d.hookSelection.Selected == "netkit" {
		if d.privateLookupLink == nil || d.privateLookup == nil {
			return false, nil
		}
		if _, err := d.privateLookupLink.Info(); err != nil {
			return false, err
		}
		var ok bool
		var err error
		if d.sharedRedirect.Selected == "bpf_redirect_peer" {
			ok, err = deliveryHookAttached(d.deliveryHook, d.delivery.Attrs().Index, CiliumEBPF.AttachTCXIngress, false)
		} else {
			ok, err = deliveryHookAttached(d.deliveryHook, d.redirect.Attrs().Index, CiliumEBPF.AttachNetkitPrimary, true)
		}
		if err != nil || !ok {
			return false, err
		}
		// BPF_LINK_CREATE targets the primary, but link info identifies the
		// resolved peer device for a peer hook.
		return deliveryHookAttached(d.returnHook, d.delivery.Attrs().Index, CiliumEBPF.AttachNetkitPeer, true)
	}
	ok, err := deliveryHookAttached(d.returnHook, d.redirect.Attrs().Index, CiliumEBPF.AttachTCXIngress, false)
	if err != nil || !ok {
		return false, err
	}
	var live bool
	err = d.namespace.with(func() error {
		var err error
		live, err = deliveryHookAttached(d.deliveryHook, d.delivery.Attrs().Index, CiliumEBPF.AttachTCXIngress, false)
		return err
	})
	return live, err
}
