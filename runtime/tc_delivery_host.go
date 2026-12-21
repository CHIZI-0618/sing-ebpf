//go:build with_ebpf && (linux || android)

package runtime

import (
	"errors"
	"net"
	"strings"

	core "github.com/CHIZI-0618/sing-ebpf/internal/core"
	"github.com/sagernet/netlink"
	"github.com/sagernet/netlink/nl"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// The host end of the delivery pair exists only so that programs can redirect
// frames into the private namespace and receive the replies. It carries no
// addresses and takes no part in routing.
//
// Nothing tells the rest of the system so. To the kernel and to whatever
// configures networking on the host it looks like an Ethernet port that was
// just plugged in: the kernel gives it an IPv6 link-local address with the
// fe80::/64 and ff00::/8 routes that come with one, and a DHCP client told to
// manage every interface (dhcpcd by default, ConnMan, systemd-networkd with a
// wide match) finds no server on it, falls back to a 169.254.0.0/16 address and
// adds a default route through it. From then on the host sends its traffic into
// a namespace that answers nothing, and a proxy that follows the default
// interface moves its own interception there too.
//
// The link is therefore kept dormant (RFC 2863): up, but declared not ready to
// pass traffic. The kernel then never sets IFF_RUNNING, IPv6 address
// configuration does not start, and network managers wait for a carrier that
// never comes. Neither the redirect helpers nor veth and netkit look at the
// state, so delivery is unaffected.
//
// Dormancy is a convention, so a runtime also removes any address or route it
// finds on the link. The link belongs to the runtime; nothing on it is anyone
// else's to keep.

const (
	tcLinkModeDormant         = 1
	tcOperationalStateDormant = 5
)

// setTCDeliveryHostLinkDormant declares link not ready to pass traffic.
func setTCDeliveryHostLinkDormant(link netlink.Link) error {
	request := nl.NewNetlinkRequest(unix.RTM_SETLINK, unix.NLM_F_ACK)
	message := nl.NewIfInfomsg(unix.AF_UNSPEC)
	message.Index = int32(link.Attrs().Index)
	request.AddData(message)
	// The link mode decides which state the link takes from now on. A link that
	// is up already also needs its present state changed.
	request.AddData(nl.NewRtAttr(unix.IFLA_LINKMODE, []byte{tcLinkModeDormant}))
	request.AddData(nl.NewRtAttr(unix.IFLA_OPERSTATE, []byte{tcOperationalStateDormant}))
	_, err := request.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

func tcDeliveryHostLinkRunning(link netlink.Link) bool {
	return link.Attrs().RawFlags&unix.IFF_RUNNING != 0
}

// hostLinkClean reports whether nothing has configured the host end.
func (d *tcDeliveryLink) hostLinkClean() (bool, error) {
	if tcDeliveryHostLinkRunning(d.redirect) {
		return false, nil
	}
	clean := true
	err := eachTCDeliveryHostLinkState(d.redirect.Attrs().Index, func(*netlink.Addr, *netlink.Route) error {
		clean = false
		return nil
	})
	return clean, err
}

// cleanHostLink takes the host end out of the system's network configuration
// again and reports whether something had put it there.
func (d *tcDeliveryLink) cleanHostLink() (bool, error) {
	changed := false
	var errs []error
	if tcDeliveryHostLinkRunning(d.redirect) {
		if err := setTCDeliveryHostLinkDormant(d.redirect); err != nil {
			errs = append(errs, E.Cause(err, "keep TC eBPF redirect link dormant"))
		} else {
			changed = true
		}
	}
	err := eachTCDeliveryHostLinkState(d.redirect.Attrs().Index, func(address *netlink.Addr, route *netlink.Route) error {
		var err error
		if address != nil {
			err = netlink.AddrDel(d.redirect, address)
		} else {
			err = deleteTCDeliveryHostRoute(*route)
		}
		switch {
		case err == nil:
			changed = true
		case errors.Is(err, unix.EADDRNOTAVAIL), errors.Is(err, unix.ENOENT), errors.Is(err, unix.ESRCH):
			// It went away together with something removed before it.
		default:
			return E.Cause(err, "remove foreign network configuration from TC eBPF redirect link")
		}
		return nil
	})
	return changed, E.Errors(append(errs, err)...)
}

func deleteTCDeliveryHostRoute(route netlink.Route) error {
	if route.Dst == nil {
		// The netlink package reads a default route back without a destination
		// but does not delete a route that has none.
		length := net.IPv4len
		if route.Family == unix.AF_INET6 {
			length = net.IPv6len
		}
		route.Dst = &net.IPNet{IP: make(net.IP, length), Mask: make(net.IPMask, length)}
	}
	return netlink.RouteDel(&route)
}

// eachTCDeliveryHostLinkState calls visit for each address and each route on
// the link, addresses first since their routes go away with them.
func eachTCDeliveryHostLinkState(linkIndex int, visit func(*netlink.Addr, *netlink.Route) error) error {
	var errs []error
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		addresses, err := core.InterfaceAddresses(family, linkIndex)
		if err != nil {
			errs = append(errs, E.Cause(err, "list addresses of TC eBPF redirect link"))
			continue
		}
		for _, prefix := range addresses {
			address := &netlink.Addr{IPNet: &net.IPNet{
				IP:   prefix.Addr().AsSlice(),
				Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen()),
			}}
			if err = visit(address, nil); err != nil {
				errs = append(errs, err)
			}
		}
		routes, err := core.ListInterfaceRoutes(family, linkIndex)
		if err != nil {
			errs = append(errs, E.Cause(err, "list routes of TC eBPF redirect link"))
			continue
		}
		for index := range routes {
			routes[index].Family = family
			if err = visit(nil, &routes[index]); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return E.Errors(errs...)
}

// IsTCDeliveryInterface reports whether interfaceName is the host end of a
// delivery pair of any runtime on the host, going by its name. It is never a
// way out of the host: whoever follows the default route has to skip it.
func IsTCDeliveryInterface(interfaceName string) bool {
	suffix, found := strings.CutPrefix(interfaceName, tcRedirectNamePrefix)
	if !found || len(suffix) != tcDeliveryNameSuffixLength {
		return false
	}
	return strings.IndexFunc(suffix, func(character rune) bool {
		return !strings.ContainsRune("0123456789abcdef", character)
	}) < 0
}
