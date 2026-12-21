//go:build with_ebpf && (linux || android)

package core

import (
	"cmp"
	"errors"
	"net"
	"net/netip"
	"slices"

	"github.com/sagernet/netlink"
	"github.com/sagernet/netlink/nl"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// localRouteInterfacePriorityBase orders a prefix's interface routes after its
// loopback route, so a lookup without a required output interface keeps using
// the loopback route. Each interface route takes the base plus its interface
// index: a unique priority keeps every interface's route a separate entry
// rather than one replacing another.
const localRouteInterfacePriorityBase = 0x53000000

// localInterfaceRoutePriority is the priority of a prefix's route on an
// interface. The one on loopback comes first.
func localInterfaceRoutePriority(linkIndex, loopbackIndex int) uint32 {
	if linkIndex == loopbackIndex {
		return 0
	}
	return localRouteInterfacePriorityBase + uint32(linkIndex)
}

// maxRedirectInterfaceRoutes bounds how many interfaces get a route for each
// prefix. A phone or a home router has a handful of interfaces with addresses;
// a PPPoE concentrator or a container host has hundreds or thousands, nearly
// all of which no socket on the host is ever bound to. Without a bound the
// local table grows by a route per prefix for each of them, and every one that
// comes and goes rewrites it.
const maxRedirectInterfaceRoutes = 64

type localInterfaceRouteKey struct {
	prefix    netip.Prefix
	linkIndex int
}

// localInterfaceRoute is a local-table route of a redirect prefix through one
// interface, with that interface's address as the preferred source.
type localInterfaceRoute struct {
	prefix    netip.Prefix
	linkIndex int
	source    netip.Addr
	priority  uint32
}

// ReconcileInterfaceRoutes installs each prefix as a local route on the
// interfaces that are up and carry an address of the prefix's family, at most
// maxRedirectInterfaceRoutes of them, and removes the routes it installed for
// interfaces that no longer qualify. It reports whether any route changed.
//
// A socket bound to an interface (SO_BINDTODEVICE, IP_UNICAST_IF or
// IPV6_UNICAST_IF, as systemd-resolved binds the sockets for its DNS servers)
// routes with that interface as the required output device, and the kernel
// skips every route whose next hop is another device, the prefix's loopback
// route included. A connection a cgroup program redirected into the prefix
// would follow the default route out of the interface instead of reaching the
// listener. The interface route keeps the lookup local, and its source address,
// one of the interface's own, brings the listener's replies back on the
// interface the socket is bound to, so the socket accepts them.
//
// An IPv4 prefix is otherwise covered only by the kernel's 127.0.0.0/8 loopback
// route, which the more specific interface routes would take over; the set
// therefore also installs the prefix on the loopback interface, ahead of them,
// so sockets without a bound interface keep 127.0.0.1 as their source.
//
// The kernel deletes a route together with its source address, so this must
// run again whenever interfaces or addresses change. A pass over an unchanged
// network only reads. Nothing is removed on the word of an inventory the kernel
// reports as interrupted; the pass fails instead and is to be repeated.
func (s *LocalRouteSet) ReconcileInterfaceRoutes() (bool, error) {
	if s == nil {
		return false, nil
	}
	s.access.Lock()
	defer s.access.Unlock()
	if s.closing || len(s.prefixes) == 0 {
		return false, nil
	}
	current, err := listLocalInterfaceRoutes(s.prefixes)
	if err != nil {
		return false, err
	}
	desired, err := desiredLocalInterfaceRoutes(s.prefixes, current, maxRedirectInterfaceRoutes)
	if err != nil {
		return false, err
	}
	if s.interfaceRoutes == nil {
		s.interfaceRoutes = make(map[localInterfaceRouteKey]localInterfaceRoute)
	}
	changed := false
	var routeErr error
	for key, route := range s.interfaceRoutes {
		if _, wanted := desired[key]; wanted {
			continue
		}
		if _, present := current[key]; present {
			if err = deleteLocalInterfaceRoute(route); err != nil {
				routeErr = E.Errors(routeErr, E.Cause(err, "remove local route for ", key.prefix, " from interface ", key.linkIndex))
				continue
			}
			changed = true
		}
		delete(s.interfaceRoutes, key)
	}
	for key, route := range desired {
		installed, present := current[key]
		if present && installed == route {
			// A matching route left by an instance that did not shut down is
			// adopted, so Close removes it.
			s.interfaceRoutes[key] = route
			continue
		}
		if err = installLocalInterfaceRoute(route, present); err != nil {
			if errors.Is(err, unix.EEXIST) {
				// Someone else's route of the same prefix and priority serves
				// the same lookups. It is neither replaced nor ever removed.
				continue
			}
			routeErr = E.Errors(routeErr, E.Cause(err, "add local route for ", key.prefix, " on interface ", key.linkIndex))
			continue
		}
		s.interfaceRoutes[key] = route
		changed = true
	}
	return changed, routeErr
}

// desiredLocalInterfaceRoutes returns the interface routes prefixes need on
// the interfaces present now, with each interface's preferred address of the
// prefix's family as the source. An interface without one has no use for the
// route: a socket bound to it cannot send that family anyway. With more than
// limit interfaces, those a socket is most likely bound to are chosen.
func desiredLocalInterfaceRoutes(
	prefixes []netip.Prefix,
	current map[localInterfaceRouteKey]localInterfaceRoute,
	limit int,
) (map[localInterfaceRouteKey]localInterfaceRoute, error) {
	loopbackIndex := 0
	upLinks := make(map[int]linkEntry)
	err := dumpLinks(func() {
		loopbackIndex = 0
		clear(upLinks)
	}, func(link linkEntry) {
		if link.flags&unix.IFF_LOOPBACK != 0 {
			loopbackIndex = link.index
		} else if link.flags&unix.IFF_UP != 0 {
			upLinks[link.index] = link
		}
	})
	if err != nil {
		return nil, E.Cause(err, "list interfaces for eBPF redirect routes")
	}
	if loopbackIndex == 0 {
		return nil, E.New("find loopback interface for eBPF redirect routes")
	}
	sources := make(map[int]map[int]netip.Addr, 2)
	for _, prefix := range prefixes {
		family := candidateFamily(prefix)
		if _, loaded := sources[family]; loaded || family == unix.AF_UNSPEC {
			continue
		}
		familySources, sourceErr := localInterfaceRouteSources(family, upLinks)
		if sourceErr != nil {
			return nil, sourceErr
		}
		limitLocalInterfaceRouteSources(family, familySources, upLinks, current, limit)
		sources[family] = familySources
	}
	desired := make(map[localInterfaceRouteKey]localInterfaceRoute)
	for _, prefix := range prefixes {
		family := candidateFamily(prefix)
		if family == unix.AF_INET {
			desired[localInterfaceRouteKey{prefix: prefix, linkIndex: loopbackIndex}] = localInterfaceRoute{
				prefix:    prefix,
				linkIndex: loopbackIndex,
				source:    netip.AddrFrom4([4]byte{127, 0, 0, 1}),
			}
		}
		for linkIndex, source := range sources[family] {
			desired[localInterfaceRouteKey{prefix: prefix, linkIndex: linkIndex}] = localInterfaceRoute{
				prefix:    prefix,
				linkIndex: linkIndex,
				source:    source,
				priority:  localInterfaceRoutePriority(linkIndex, loopbackIndex),
			}
		}
	}
	return desired, nil
}

// localInterfaceRouteSources returns the preferred source address of family on
// every interface in links that has one.
func localInterfaceRouteSources(family int, links map[int]linkEntry) (map[int]netip.Addr, error) {
	preferred := make(map[int]addressEntry)
	err := dumpAddresses(family, 0, func() { clear(preferred) }, func(address addressEntry) {
		if _, up := links[address.linkIndex]; !up || !localInterfaceRouteSource(address) {
			return
		}
		if existing, loaded := preferred[address.linkIndex]; loaded &&
			!localInterfaceRouteSourcePreferred(address, existing) {
			return
		}
		preferred[address.linkIndex] = address
	})
	if err != nil {
		return nil, E.Cause(err, "list interface addresses for eBPF redirect routes")
	}
	sources := make(map[int]netip.Addr, len(preferred))
	for linkIndex, address := range preferred {
		sources[linkIndex] = address.local.Unmap()
	}
	return sources, nil
}

// limitLocalInterfaceRouteSources drops all but limit interfaces from sources.
// The interface public destinations leave through stays first, then physical
// interfaces, then virtual ones that carry a link of their own, such as PPP and
// tunnels, and last those that connect the host to containers and guests. An
// interface that has a route already precedes its equals, so that others coming
// and going does not move routes around.
func limitLocalInterfaceRouteSources(
	family int,
	sources map[int]netip.Addr,
	links map[int]linkEntry,
	current map[localInterfaceRouteKey]localInterfaceRoute,
	limit int,
) {
	if len(sources) <= limit {
		return
	}
	installed := make(map[int]bool, len(current))
	for key := range current {
		if candidateFamily(key.prefix) == family {
			installed[key.linkIndex] = true
		}
	}
	uplink := publicRouteInterface(family)
	rank := func(linkIndex int) int {
		switch links[linkIndex].kind {
		case "":
			return 1
		case "veth", "netkit", "bridge", "dummy", "macvlan", "macvtap", "ipvlan", "ipvtap", "ifb":
			return 3
		default:
			return 2
		}
	}
	indexes := make([]int, 0, len(sources))
	for linkIndex := range sources {
		indexes = append(indexes, linkIndex)
	}
	slices.SortFunc(indexes, func(left, right int) int {
		if left == uplink || right == uplink {
			return cmp.Compare(boolRank(left == uplink), boolRank(right == uplink))
		}
		return cmp.Or(
			cmp.Compare(rank(left), rank(right)),
			cmp.Compare(boolRank(installed[left]), boolRank(installed[right])),
			cmp.Compare(left, right),
		)
	})
	for _, linkIndex := range indexes[limit:] {
		delete(sources, linkIndex)
	}
}

func boolRank(first bool) int {
	if first {
		return 0
	}
	return 1
}

// publicRouteInterface asks the kernel which interface a public destination
// leaves through, or returns zero. Only the lookup is done; nothing is sent.
func publicRouteInterface(family int) int {
	destination := net.IPv4(1, 1, 1, 1).To4()
	if family == unix.AF_INET6 {
		destination = net.ParseIP("2606:4700:4700::1111")
	}
	routes, err := netlink.RouteGet(destination)
	if err != nil || len(routes) == 0 {
		return 0
	}
	return routes[0].LinkIndex
}

// localInterfaceRouteSource reports whether address can be an interface route's
// source: an IPv4 interface's primary address, or an IPv6 address of global
// scope (which includes unique local addresses) that finished duplicate address
// detection. A link-local IPv6 address cannot address a reply without a zone.
func localInterfaceRouteSource(address addressEntry) bool {
	ip := address.local.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if ip.Is4() {
		return address.flags&unix.IFA_F_SECONDARY == 0
	}
	return address.scope == unix.RT_SCOPE_UNIVERSE && !ip.IsLinkLocalUnicast() &&
		address.flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) == 0
}

// localInterfaceRouteSourcePreferred reports whether candidate is a better
// source than current: an address still preferred for new connections beats a
// deprecated one, and otherwise the address the kernel lists first is kept.
func localInterfaceRouteSourcePreferred(candidate addressEntry, current addressEntry) bool {
	return current.flags&unix.IFA_F_DEPRECATED != 0 && candidate.flags&unix.IFA_F_DEPRECATED == 0
}

// listLocalInterfaceRoutes returns the local-table routes for prefixes that
// carry localRouteProtocol, whoever installed them.
func listLocalInterfaceRoutes(prefixes []netip.Prefix) (map[localInterfaceRouteKey]localInterfaceRoute, error) {
	current := make(map[localInterfaceRouteKey]localInterfaceRoute)
	var families []int
	for _, prefix := range prefixes {
		if family := candidateFamily(prefix); family != unix.AF_UNSPEC && !slices.Contains(families, family) {
			families = append(families, family)
		}
	}
	for _, family := range families {
		err := dumpRoutes(
			family,
			routeSelector{table: unix.RT_TABLE_LOCAL, protocol: localRouteProtocol},
			func() {
				for key := range current {
					if candidateFamily(key.prefix) == family {
						delete(current, key)
					}
				}
			},
			func(route routeEntry) bool {
				// The priority names the interface, so a route of another
				// program with the same protocol is not taken for one of ours.
				if route.routeType == unix.RTN_LOCAL && slices.Contains(prefixes, route.destination) &&
					(route.priority == 0 || route.priority == localRouteInterfacePriorityBase+uint32(route.linkIndex)) {
					current[localInterfaceRouteKey{prefix: route.destination, linkIndex: route.linkIndex}] = localInterfaceRoute{
						prefix:    route.destination,
						linkIndex: route.linkIndex,
						source:    route.preferredSource,
						priority:  route.priority,
					}
				}
				return true
			},
		)
		if err != nil {
			return nil, E.Cause(err, "list eBPF redirect interface routes")
		}
	}
	return current, nil
}

// installLocalInterfaceRoute adds route, or puts it in place of the one with
// the same prefix and priority if replace is set. Without replace it fails with
// EEXIST rather than take over a route this package did not install. The
// request is built here because the netlink package also sets the source prefix
// length from a route's source address, which would make an IPv6 route
// source-specific; only RTA_PREFSRC is wanted.
func installLocalInterfaceRoute(route localInterfaceRoute, replace bool) error {
	family := candidateFamily(route.prefix)
	if family == unix.AF_UNSPEC || route.source.Is4() != route.prefix.Addr().Is4() {
		return E.New("invalid eBPF redirect interface route for ", route.prefix, " from ", route.source)
	}
	flags := unix.NLM_F_CREATE | unix.NLM_F_ACK | unix.NLM_F_EXCL
	if replace {
		flags = unix.NLM_F_CREATE | unix.NLM_F_ACK | unix.NLM_F_REPLACE
	}
	request := nl.NewNetlinkRequest(unix.RTM_NEWROUTE, flags)
	message := nl.NewRtMsg()
	message.Family = uint8(family)
	message.Dst_len = uint8(route.prefix.Bits())
	message.Table = unix.RT_TABLE_LOCAL
	message.Protocol = uint8(localRouteProtocol)
	message.Scope = unix.RT_SCOPE_HOST
	message.Type = unix.RTN_LOCAL
	request.AddData(message)
	request.AddData(nl.NewRtAttr(unix.RTA_DST, route.prefix.Masked().Addr().AsSlice()))
	request.AddData(nl.NewRtAttr(unix.RTA_PREFSRC, route.source.AsSlice()))
	request.AddData(nl.NewRtAttr(unix.RTA_OIF, nl.Uint32Attr(uint32(route.linkIndex))))
	request.AddData(nl.NewRtAttr(unix.RTA_PRIORITY, nl.Uint32Attr(route.priority)))
	_, err := request.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

func deleteLocalInterfaceRoute(route localInterfaceRoute) error {
	return deleteLocalRoute(netlink.Route{
		LinkIndex: route.linkIndex,
		Family:    candidateFamily(route.prefix),
		Dst:       prefixIPNet(route.prefix),
		Scope:     netlink.Scope(unix.RT_SCOPE_HOST),
		Table:     unix.RT_TABLE_LOCAL,
		Type:      unix.RTN_LOCAL,
		Protocol:  localRouteProtocol,
		Priority:  int(route.priority),
	})
}
