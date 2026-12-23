//go:build with_ebpf && (linux || android)

package runtime

import (
	"bytes"
	"errors"
	"net"
	"os"
	"strings"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

const tcReturnFilterHandle = 0x5349

// The delivery pair can carry a full original packet; the route metric constrains only
// replies. The private IP stack performs TCP segmentation/UDP fragmentation
// before the TC return hook, which otherwise bypasses host IP output.
func (d *tcDataPlane) isolatedReplyMTU(local string, shared []string) (int, error) {
	mtu := 65535
	for _, name := range append([]string{local}, shared...) {
		if name == "" {
			continue
		}
		link, err := d.linkByName()(name)
		if tcLinkNotFound(err) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if link.Attrs().MTU > 0 {
			mtu = min(mtu, link.Attrs().MTU)
		}
	}
	if mtu == 65535 {
		mtu = 1500
	}
	return mtu, nil
}

func (d *tcDataPlane) inNamespace(block func() error) error {
	if d.namespace == nil {
		return block()
	}
	return d.namespace.with(block)
}

func (d *tcDataPlane) createIsolatedTCDeliveryLink() (*tcDeliveryLink, error) {
	return selectTCDeliveryLink(d.createIsolatedTCDeliveryCandidate)
}

func selectTCDeliveryLink(candidate func(string) (*tcDeliveryLink, error)) (*tcDeliveryLink, error) {
	preferred, preferredErr := candidate("netkit")
	if preferredErr == nil {
		preferred.deliverySelection = commonEBPF.BackendSelection{Requested: "netkit", Probed: "pass"}
		preferred.deliverySelection.Verify("netkit", "setup")
		return preferred, nil
	}
	if preferred != nil {
		if closeErr := preferred.Close(); closeErr != nil {
			return preferred, E.Errors(preferredErr, closeErr)
		}
	}
	fallback, fallbackErr := candidate("veth")
	if fallbackErr != nil {
		if fallback != nil {
			fallbackErr = E.Errors(fallbackErr, fallback.Close())
			if !fallback.IsClosed() {
				return fallback, E.Errors(preferredErr, fallbackErr)
			}
		}
		return nil, E.Errors(preferredErr, fallbackErr)
	}
	fallback.deliverySelection = commonEBPF.BackendSelection{Requested: "netkit", Probed: "fail"}
	fallback.deliverySelection.Reject("netkit", "setup", "netkit_unavailable", preferredErr)
	fallback.deliverySelection.Verify("veth", "fallback")
	return fallback, nil
}

// A candidate owns its pair from successful creation onward, including when a
// later lookup or attachment fails. Only selectTCDeliveryLink releases it.
func (d *tcDataPlane) createIsolatedTCDeliveryCandidate(kind string) (*tcDeliveryLink, error) {
	hostName, peerName, err := nextTCDeliveryNames()
	if err != nil {
		return nil, err
	}
	n := d.namespace
	var device netlink.Link = &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Name: hostName}, LinkType: kind}
	if kind == "veth" {
		hostAddress, addressErr := newTCDeliveryHardwareAddress()
		if addressErr != nil {
			return nil, E.Cause(addressErr, "generate TC eBPF redirect link address")
		}
		peerAddress, addressErr := newTCDeliveryHardwareAddress()
		if addressErr != nil {
			return nil, E.Cause(addressErr, "generate TC eBPF delivery link address")
		}
		device = &netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: hostName, MTU: 65535, HardwareAddr: hostAddress},
			PeerName:  peerName, PeerHardwareAddr: peerAddress, PeerNamespace: netlink.NsFd(n.handle),
		}
	}
	udevSettle := beginTCUdevSettle(hostName)
	n.access.RLock()
	if !n.open {
		n.access.RUnlock()
		udevSettle.close()
		return nil, os.ErrClosed
	}
	if kind == "netkit" {
		err = addTCNetkitPair(hostName, peerName, int(n.handle))
	} else {
		err = netlink.LinkAdd(device)
	}
	n.access.RUnlock()
	if err != nil {
		udevSettle.close()
		return nil, E.Cause(err, "create isolated TC ", kind, " pair")
	}
	owner := &tcDeliveryLink{namespace: n, redirectName: hostName, deliveryName: peerName,
		redirect: device, enableIPv6: d.enableIPv6, replyMTU: d.replyMTU}
	// udev may change addresses and sysctls on either type of host link.
	udevSettle.wait(tcUdevSettleTimeout)
	host, err := d.linkByName()(hostName)
	if err != nil {
		return owner, E.Cause(err, "find TC eBPF redirect link")
	}
	if kind == "netkit" && host.Type() != "netkit" {
		return owner, E.New("netkit candidate created link type ", host.Type())
	}
	owner.redirect = host
	// Fail before consulting listener state on an incomplete backend.
	if rawTCBackend(d.backend).IsolatedReturnProgramFD() < 0 {
		return owner, E.New("TC eBPF program is unavailable")
	}
	// Before the link is up, so that neither the kernel nor a network manager
	// ever sees it ready. A kernel or policy that refuses leaves the link usable;
	// cleanHostLink still removes what gets configured on it.
	_ = setTCDeliveryHostLinkDormant(owner.redirect)
	if err = netlink.LinkSetUp(owner.redirect); err != nil {
		return owner, err
	}
	err = n.with(func() error {
		var err error
		owner.delivery, err = netlink.LinkByName(peerName)
		if err != nil {
			return err
		}
		if kind == "netkit" && owner.delivery.Type() != "netkit" {
			return E.New("netkit candidate peer has link type ", owner.delivery.Type())
		}
		if _, err = owner.configureIsolatedPeer(true); err != nil {
			return err
		}
		lookupProgram := rawTCBackend(d.backend).UDPSKLookupProgram()
		udpEnabled := rawTCBackend(d.backend).UDPEnabled()
		switch {
		case !udpEnabled:
			// TCP-only runtimes do not have a UDP listener path to optimize.
		case lookupProgram == nil:
			owner.udpLookupFallback = "sk_lookup_program_unavailable"
		case !rawTCBackend(d.backend).UDPSKLookupReady():
			owner.udpLookupFallback = "sk_lookup_listener_unavailable"
		default:
			owner.udpLookupLink, err = link.AttachNetNs(int(n.handle), lookupProgram)
			if err != nil {
				selection := commonEBPF.BackendSelection{Requested: "sk_lookup", Probed: "unknown", Stage: "attach"}
				selection.Reject("sk_lookup", "attach", "sk_lookup_attach_failed", err)
				owner.udpLookupSelection = &selection
				owner.udpLookupFallback = "sk_lookup_attach_failed"
				owner.udpLookupLink = nil
				err = nil
			} else {
				owner.udpLookupMode = "sk_lookup"
			}
		}
		if udpEnabled && owner.udpLookupMode == "" {
			owner.udpLookupMode = d.backend.UDPListenerLookupMode()
		}
		if owner.udpLookupSelection != nil {
			owner.udpLookupSelection.Verify(owner.udpLookupMode, "attach")
		}
		return nil
	})
	if err != nil {
		return owner, E.Cause(err, "configure TC namespace")
	}
	var peerReady bool
	owner.sharedRedirect, peerReady = rawTCBackend(d.backend).SharedRedirectCandidate()
	usePeer := false
	if peerReady {
		if probeErr := probeSharedPeer(owner, d.backend); probeErr == nil {
			owner.sharedRedirect.Verify("bpf_redirect_peer", "runtime_probe")
			usePeer = true
		} else {
			owner.sharedRedirect.Reject("bpf_redirect_peer", "runtime_probe", "redirect_peer_delivery_failed", probeErr)
			owner.sharedRedirect.Verify("bpf_redirect", "fallback")
		}
	} else {
		owner.sharedRedirect.Verify("bpf_redirect", "fallback")
	}
	if err = owner.attachIsolatedHooks(d.backend, d.priority); err != nil {
		return owner, err
	}
	mac, valid := tcDeliveryMACAddress(owner.delivery)
	if !valid {
		return owner, E.New("invalid TC namespace peer MAC")
	}
	if err = rawTCBackend(d.backend).SetDeliveryTarget(uint32(owner.redirect.Attrs().Index), mac, usePeer); err != nil {
		return owner, err
	}
	owner.deliveryMAC = mac
	return owner, nil
}

// Called inside the private namespace only. No host routes, addresses, rules
// or global sysctls are altered. Missing state is repaired without a full reset.
func (d *tcDeliveryLink) configureIsolatedPeer(repair bool) (bool, error) {
	healthy := true
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		return false, err
	}
	for _, link := range []netlink.Link{loopback, d.delivery} {
		if link.Attrs().Flags&net.FlagUp != 0 {
			continue
		}
		healthy = false
		if repair {
			if err = netlink.LinkSetUp(link); err != nil {
				return false, err
			}
		}
	}
	for _, setting := range []struct {
		path, value string
		optional    bool
	}{
		{path: tcInterfaceSysctlPath("all", "rp_filter"), value: "0"}, {path: tcInterfaceSysctlPath("default", "rp_filter"), value: "0"},
		{path: tcInterfaceSysctlPath(d.deliveryName, "rp_filter"), value: "0"}, {path: tcInterfaceSysctlPath(d.deliveryName, "accept_local"), value: "1"},
		{path: tcInterfaceSysctlPath(d.deliveryName, "route_localnet"), value: "1"},
		// The transparent listeners close first whenever the remote server
		// does, so their sockets would enter TIME_WAIT. A client reusing that
		// tuple then sends a SYN the delivery lookup assigns to the TIME_WAIT
		// socket; the kernel only recycles one for a listener on the original
		// destination port, which the transparent listener is not, so it drops
		// the SYN and the client retries a second later. The namespace holds
		// nothing but these sockets, so it keeps no TIME_WAIT state.
		// Vendor kernels and minimal containers may omit or protect this
		// namespace sysctl. The optimization is optional; the other delivery
		// invariants remain mandatory.
		{path: tcNamespaceTimeWaitPath, value: "0", optional: true},
	} {
		path := setting.path
		value, err := os.ReadFile(path)
		if err != nil {
			if setting.optional && tcOptionalSysctlUnavailable(err) {
				continue
			}
			return false, err
		}
		if strings.TrimSpace(string(value)) == setting.value {
			continue
		}
		healthy = false
		if repair {
			if _, err = setTCSysctl(path, setting.value); err != nil {
				if setting.optional && tcOptionalSysctlUnavailable(err) {
					continue
				}
				return false, err
			}
		}
	}
	families := []int{unix.AF_INET}
	if d.enableIPv6 {
		families = append(families, unix.AF_INET6)
	}
	for _, family := range families {
		address, gateway := "169.254.0.2/32", net.ParseIP("169.254.0.1").To4()
		if family == unix.AF_INET6 {
			address, gateway = "fe80::2/128", net.ParseIP("fe80::1")
		}
		wantAddress, err := netlink.ParseAddr(address)
		if err != nil {
			return false, err
		}
		wantAddress.Flags = unix.IFA_F_NODAD
		addresses, err := netlink.AddrList(d.delivery, family)
		if err != nil {
			return false, err
		}
		found := false
		for _, current := range addresses {
			if current.Equal(*wantAddress) {
				found = true
				break
			}
		}
		if !found {
			healthy = false
			if repair {
				if err = netlink.AddrAdd(d.delivery, wantAddress); err != nil {
					return false, err
				}
			}
		}
		wantNeighbor := netlink.Neigh{LinkIndex: d.delivery.Attrs().Index, Family: family,
			State: netlink.NUD_PERMANENT, IP: gateway, HardwareAddr: d.redirect.Attrs().HardwareAddr}
		neighbors, err := netlink.NeighList(wantNeighbor.LinkIndex, family)
		if err != nil {
			return false, err
		}
		found = false
		for _, current := range neighbors {
			if current.IP.Equal(gateway) && current.State == netlink.NUD_PERMANENT && bytes.Equal(current.HardwareAddr, wantNeighbor.HardwareAddr) {
				found = true
				break
			}
		}
		if !found {
			healthy = false
			if repair {
				if err = netlink.NeighSet(&wantNeighbor); err != nil {
					return false, err
				}
			}
		}
		wantRoute := netlink.Route{LinkIndex: d.delivery.Attrs().Index, Family: family, Gw: gateway,
			Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_UNIVERSE,
			Protocol: unix.RTPROT_STATIC, Flags: int(unix.RTNH_F_ONLINK), MTU: d.replyMTU}
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return false, err
		}
		found = false
		for _, current := range routes {
			if current.LinkIndex == wantRoute.LinkIndex && current.Gw.Equal(gateway) &&
				(current.Dst == nil || routeDestination(current.Dst).Bits() == 0) && current.Type == unix.RTN_UNICAST && current.MTU == wantRoute.MTU {
				found = true
				break
			}
		}
		if !found {
			healthy = false
			if repair {
				if err = netlink.RouteReplace(&wantRoute); err != nil {
					return false, err
				}
			}
		}
	}
	return healthy, nil
}

func (d *tcDeliveryLink) inspectIsolatedLinks() (bool, error) {
	if d.redirect == nil || d.delivery == nil {
		return false, nil
	}
	host, err := netlink.LinkByName(d.redirectName)
	if tcLinkNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if host.Attrs().Index != d.redirect.Attrs().Index {
		return false, nil
	}
	var peer netlink.Link
	err = d.namespace.with(func() error { var err error; peer, err = netlink.LinkByName(d.deliveryName); return err })
	if tcLinkNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if peer.Attrs().Index != d.delivery.Attrs().Index {
		return false, nil
	}
	d.redirect, d.delivery = host, peer
	return true, nil
}

func (d *tcDeliveryLink) healthyIsolated(priority uint16) (bool, error) {
	live, err := d.inspectIsolatedLinks()
	if err != nil || !live {
		return false, err
	}
	if d.redirect.Attrs().Flags&net.FlagUp == 0 {
		return false, nil
	}
	if clean, cleanErr := d.hostLinkClean(); cleanErr != nil || !clean {
		return false, cleanErr
	}
	if mac, valid := tcDeliveryMACAddress(d.delivery); !valid || mac != d.deliveryMAC {
		return false, nil
	}
	if d.hookSelection.Selected == "clsact" {
		live, err = tcFilterAttached(d.redirect, netlink.HANDLE_MIN_INGRESS, "sb_tc_return", tcReturnFilterHandle, priority)
	} else {
		live, err = d.isolatedHooksHealthy()
	}
	if err != nil || !live {
		return false, err
	}
	err = d.namespace.with(func() error {
		var err error
		live, err = d.configureIsolatedPeer(false)
		if err != nil || !live {
			return err
		}
		if d.hookSelection.Selected == "clsact" {
			live, err = tcFilterAttached(d.delivery, netlink.HANDLE_MIN_INGRESS, "sb_tc_deliver", tcDeliveryFilterHandle, priority)
		}
		return err
	})
	if err == nil && d.udpLookupLink != nil {
		_, err = d.udpLookupLink.Info()
		if err != nil {
			return false, err
		}
	}
	return live, err
}

func (d *tcDeliveryLink) repairIsolated(backend *commonEBPF.TCBackend, priority uint16) (bool, bool, error) {
	live, err := d.inspectIsolatedLinks()
	if err != nil || !live {
		return false, !live, err
	}
	if d.udpLookupLink != nil {
		if _, err = d.udpLookupLink.Info(); err != nil {
			return false, true, nil
		}
	}
	if d.hookSelection.Selected != "clsact" {
		if d.privateLookup != nil && d.privateGeneration != rawTCBackend(backend).NetworkGeneration() {
			return false, true, nil
		}
		if healthy, hookErr := d.isolatedHooksHealthy(); hookErr != nil || !healthy {
			return false, true, hookErr
		}
	}
	cleaned, cleanErr := d.cleanHostLink()
	changed, replace, err := d.repairIsolatedPair(backend, priority)
	return cleaned || changed, replace, E.Errors(cleanErr, err)
}

// repairIsolatedPair restores the state the pair needs to deliver on.
func (d *tcDeliveryLink) repairIsolatedPair(backend *commonEBPF.TCBackend, priority uint16) (bool, bool, error) {
	changed := false
	var err error
	// Anything that changes the private end's address after creation leaves
	// the backend addressing frames to a MAC the interface no longer accepts.
	mac, valid := tcDeliveryMACAddress(d.delivery)
	if !valid {
		return false, true, nil
	}
	if mac != d.deliveryMAC {
		if err = rawTCBackend(backend).SetDeliveryTarget(uint32(d.redirect.Attrs().Index), mac, d.sharedRedirect.Selected == "bpf_redirect_peer"); err != nil {
			return false, false, E.Cause(err, "update TC eBPF delivery address")
		}
		d.deliveryMAC = mac
		changed = true
	}
	if d.redirect.Attrs().Flags&net.FlagUp == 0 {
		if err = netlink.LinkSetUp(d.redirect); err != nil {
			return false, false, err
		}
		changed = true
	}
	if d.hookSelection.Selected != "clsact" {
		err = d.namespace.with(func() error {
			healthy, err := d.configureIsolatedPeer(true)
			changed = changed || !healthy
			return err
		})
		return changed, false, err
	}
	repairFilter := func(link netlink.Link, name string, handle uint16, fd int, target **netlink.BpfFilter) error {
		attached, err := tcFilterAttached(link, netlink.HANDLE_MIN_INGRESS, name, handle, priority)
		if err != nil || attached {
			return err
		}
		if err = ensureTCClsact(link); err != nil {
			return err
		}
		*target, err = attachTCFilter(link, netlink.HANDLE_MIN_INGRESS, fd, name, handle, priority)
		if err == nil {
			changed = true
		}
		return err
	}
	if err = repairFilter(d.redirect, "sb_tc_return", tcReturnFilterHandle, rawTCBackend(backend).IsolatedReturnProgramFD(), &d.returnFilter); err != nil {
		return changed, false, err
	}
	err = d.namespace.with(func() error {
		healthy, err := d.configureIsolatedPeer(true)
		changed = changed || !healthy
		if err != nil {
			return err
		}
		deliveryProgramFD := rawTCBackend(backend).DeliveryIngressProgramFD()
		if d.udpLookupLink != nil {
			deliveryProgramFD = rawTCBackend(backend).DeliveryIngressSKLookupProgramFD()
		}
		return repairFilter(d.delivery, "sb_tc_deliver", tcDeliveryFilterHandle, deliveryProgramFD, &d.filter)
	})
	return changed, false, err
}

func (d *tcDeliveryLink) closeIsolated() error {
	if err := d.closeDeliveryHooks(); err != nil {
		return err
	}
	if err := detachTCFilterOwned(&d.returnFilter); err != nil {
		return err
	}
	if d.filter != nil {
		if err := d.namespace.with(func() error { return detachTCFilterOwned(&d.filter) }); err != nil {
			return err
		}
	}
	if d.udpLookupLink != nil {
		if err := d.udpLookupLink.Close(); err != nil {
			return err
		}
		d.udpLookupLink = nil
	}
	if d.redirect != nil {
		// A replaced interface with the same name/index is never ours to delete.
		current, err := netlink.LinkByName(d.redirectName)
		if err != nil && !tcLinkNotFound(err) {
			return err
		}
		if err == nil && (d.redirect.Attrs().Index == 0 || current.Attrs().Index == d.redirect.Attrs().Index) {
			if err = netlink.LinkDel(current); err != nil && !errors.Is(err, unix.ENODEV) {
				return err
			}
		}
	}
	d.redirect, d.delivery = nil, nil
	return nil
}
