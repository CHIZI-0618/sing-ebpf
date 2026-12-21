//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"

	"github.com/CHIZI-0618/sing-ebpf/internal/ownership"
	"github.com/sagernet/netlink"
	"github.com/sagernet/netlink/nl"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// LocalRouteSet owns the local-table routes created for redirect token
// prefixes. Routes which already existed are validated but are not owned or
// removed by the set.
type LocalRouteSet struct {
	access   sync.Mutex
	prefixes []netip.Prefix
	// users holds one redirect route user slot per prefix while the set
	// exists, which keeps ReclaimRedirectRoutes off the prefix.
	users  []*ownership.InstanceSlot
	routes []netlink.Route
	// interfaceRoutes are the per-interface routes ReconcileInterfaceRoutes
	// installed, keyed by prefix and interface.
	interfaceRoutes map[localInterfaceRouteKey]localInterfaceRoute
	closing         bool
}

type localInterfaceRouteKey struct {
	prefix    netip.Prefix
	linkIndex int
}

// localRouteProtocol marks the routes ReconcileInterfaceRoutes installs
// (rtm_protocol 83, unassigned in iproute2's rt_protos), so prefix selection
// and later reconciliation can tell them apart from anyone else's routes.
const localRouteProtocol netlink.RouteProtocol = 83

// loopbackRouteProtocol marks the loopback route NewLocalRouteSet installs for
// a prefix (rtm_protocol 84, also unassigned), so ReclaimRedirectRoutes can
// tell it from a local route someone else configured.
const loopbackRouteProtocol netlink.RouteProtocol = 84

// localRouteInterfacePriorityBase orders a prefix's interface routes after its
// loopback route, so a lookup without a required output interface keeps using
// the loopback route. Each interface route takes the base plus its interface
// index: a unique priority keeps every interface's route a separate entry
// rather than one replacing another.
const localRouteInterfacePriorityBase = 0x53000000

// SelectRedirectPrefix returns the first candidate which does not overlap an
// excluded prefix, interface address, or existing route. All candidates must
// belong to the address family selected by family.
func SelectRedirectPrefix(family int, candidates []netip.Prefix, excluded []netip.Prefix) (netip.Prefix, error) {
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		return netip.Prefix{}, E.Cause(err, "find loopback interface")
	}
	var conflictErr error
	for _, candidate := range candidates {
		if candidateFamily(candidate) != family {
			return netip.Prefix{}, E.New("redirect prefix address family mismatch: ", candidate)
		}
		var excludedConflict netip.Prefix
		for _, prefix := range excluded {
			if prefixesOverlap(candidate, prefix) {
				excludedConflict = prefix
				break
			}
		}
		if excludedConflict.IsValid() {
			conflictErr = E.Errors(conflictErr, E.New(
				"eBPF redirect address ", candidate,
				" conflicts with excluded range ", excludedConflict,
			))
			continue
		}
		if err = checkRedirectRouteConflict(loopback.Attrs().Index, family, candidate); err != nil {
			conflictErr = E.Errors(conflictErr, err)
			continue
		}
		return candidate, nil
	}
	if conflictErr == nil {
		return netip.Prefix{}, E.New("no redirect prefix candidates")
	}
	return netip.Prefix{}, conflictErr
}

// NewLocalRouteSet installs local-table routes for prefixes and returns their
// owner. On failure it removes every route installed by this call.
//
// The set holds a user slot of each prefix until it is closed. Routes of a
// prefix may be shared with, or adopted from, another instance, so they are
// stale only once no user of the prefix is alive.
func NewLocalRouteSet(prefixes []netip.Prefix) (*LocalRouteSet, error) {
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		return nil, E.Cause(err, "find loopback interface")
	}
	mutex, err := ownership.AcquireInstanceMutex(redirectRouteMutex, ownership.DefaultInstanceMutexTimeout)
	if err != nil {
		return nil, err
	}
	defer mutex.Close()
	set := &LocalRouteSet{routes: make([]netlink.Route, 0, len(prefixes))}
	for _, prefix := range prefixes {
		user, userErr := ownership.AcquireInstanceSlot(redirectRouteUserName(prefix))
		if userErr != nil {
			return nil, E.Errors(E.Cause(userErr, "lock eBPF redirect prefix ", prefix), set.closeAfterFailedStart())
		}
		set.users = append(set.users, user)
		set.prefixes = append(set.prefixes, prefix.Masked())
		route, owned, routeErr := addLocalRoute(loopback.Attrs().Index, prefix)
		if routeErr != nil {
			return nil, E.Errors(routeErr, set.closeAfterFailedStart())
		}
		if owned {
			set.routes = append(set.routes, route)
		}
	}
	return set, nil
}

// ReconcileInterfaceRoutes installs each prefix as a local route on every
// interface that is up and carries an address of the prefix's family, and
// removes the routes it installed for interfaces that no longer qualify. It
// reports whether any route changed.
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
// run again whenever interfaces or addresses change.
func (s *LocalRouteSet) ReconcileInterfaceRoutes() (bool, error) {
	if s == nil {
		return false, nil
	}
	s.access.Lock()
	defer s.access.Unlock()
	if s.closing || len(s.prefixes) == 0 {
		return false, nil
	}
	desired, err := desiredLocalInterfaceRoutes(s.prefixes)
	if err != nil {
		return false, err
	}
	current, err := listLocalInterfaceRoutes(s.prefixes)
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
		if err = deleteLocalInterfaceRoute(route); err != nil {
			routeErr = E.Errors(routeErr, E.Cause(err, "remove local route for ", key.prefix, " from interface ", key.linkIndex))
			continue
		}
		delete(s.interfaceRoutes, key)
		changed = true
	}
	for key, route := range desired {
		if installed, present := current[key]; present && installed == route {
			// A matching route left by an instance that did not shut down is
			// adopted, so Close removes it.
			s.interfaceRoutes[key] = route
			continue
		}
		if err = replaceLocalInterfaceRoute(route); err != nil {
			routeErr = E.Errors(routeErr, E.Cause(err, "add local route for ", key.prefix, " on interface ", key.linkIndex))
			continue
		}
		s.interfaceRoutes[key] = route
		changed = true
	}
	return changed, routeErr
}

// localInterfaceRoute is a local-table route of a redirect prefix through one
// interface, with that interface's address as the preferred source.
type localInterfaceRoute struct {
	prefix    netip.Prefix
	linkIndex int
	source    netip.Addr
	priority  uint32
}

// desiredLocalInterfaceRoutes returns the interface routes prefixes need on
// the interfaces present now, with each interface's preferred address of the
// prefix's family as the source. An interface without one has no use for the
// route: a socket bound to it cannot send that family anyway.
func desiredLocalInterfaceRoutes(prefixes []netip.Prefix) (map[localInterfaceRouteKey]localInterfaceRoute, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, E.Cause(err, "list interfaces for eBPF redirect routes")
	}
	loopbackIndex := 0
	upLinks := make(map[int]bool, len(links))
	for _, link := range links {
		attributes := link.Attrs()
		if attributes.Flags&net.FlagLoopback != 0 {
			loopbackIndex = attributes.Index
			continue
		}
		if attributes.Flags&net.FlagUp != 0 {
			upLinks[attributes.Index] = true
		}
	}
	if loopbackIndex == 0 {
		return nil, E.New("find loopback interface for eBPF redirect routes")
	}
	sources := make(map[int]map[int]netip.Addr, 2)
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		addresses, listErr := netlink.AddrList(nil, family)
		if listErr != nil {
			return nil, E.Cause(listErr, "list interface addresses for eBPF redirect routes")
		}
		preferred := make(map[int]netlink.Addr)
		for _, address := range addresses {
			if !upLinks[address.LinkIndex] {
				continue
			}
			if _, usable := localInterfaceRouteSource(address); !usable {
				continue
			}
			if existing, loaded := preferred[address.LinkIndex]; loaded &&
				!localInterfaceRouteSourcePreferred(address, existing) {
				continue
			}
			preferred[address.LinkIndex] = address
		}
		familySources := make(map[int]netip.Addr, len(preferred))
		for linkIndex, address := range preferred {
			familySources[linkIndex], _ = localInterfaceRouteSource(address)
		}
		sources[family] = familySources
	}
	desired := make(map[localInterfaceRouteKey]localInterfaceRoute)
	for _, prefix := range prefixes {
		family := candidateFamily(prefix)
		if family == unix.AF_UNSPEC {
			continue
		}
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
				priority:  localRouteInterfacePriorityBase + uint32(linkIndex),
			}
		}
	}
	return desired, nil
}

// localInterfaceRouteSource returns address as an interface route's source if
// it can be one: an IPv4 interface's primary address, or an IPv6 address of
// global scope (which includes unique local addresses) that finished duplicate
// address detection. A link-local IPv6 address cannot address a reply without
// a zone.
func localInterfaceRouteSource(address netlink.Addr) (netip.Addr, bool) {
	if address.IPNet == nil {
		return netip.Addr{}, false
	}
	ip, loaded := netip.AddrFromSlice(address.IP)
	if !loaded {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
		return netip.Addr{}, false
	}
	if ip.Is4() {
		return ip, address.Flags&unix.IFA_F_SECONDARY == 0
	}
	if address.Scope != unix.RT_SCOPE_UNIVERSE || ip.IsLinkLocalUnicast() ||
		address.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) != 0 {
		return netip.Addr{}, false
	}
	return ip, true
}

// localInterfaceRouteSourcePreferred reports whether candidate is a better
// source than current: an address still preferred for new connections beats a
// deprecated one, and otherwise the address the kernel lists first is kept.
func localInterfaceRouteSourcePreferred(candidate netlink.Addr, current netlink.Addr) bool {
	return current.Flags&unix.IFA_F_DEPRECATED != 0 && candidate.Flags&unix.IFA_F_DEPRECATED == 0
}

// listLocalInterfaceRoutes returns the local-table routes for prefixes that
// carry localRouteProtocol, whoever installed them.
func listLocalInterfaceRoutes(prefixes []netip.Prefix) (map[localInterfaceRouteKey]localInterfaceRoute, error) {
	current := make(map[localInterfaceRouteKey]localInterfaceRoute)
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		routes, err := netlink.RouteListFiltered(
			family,
			&netlink.Route{Table: unix.RT_TABLE_LOCAL, Protocol: localRouteProtocol},
			netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL,
		)
		if err != nil {
			return nil, E.Cause(err, "list eBPF redirect interface routes")
		}
		for _, route := range routes {
			if route.Type != unix.RTN_LOCAL {
				continue
			}
			prefix, loaded := prefixFromIPNet(route.Dst)
			if !loaded || !slices.Contains(prefixes, prefix) {
				continue
			}
			var source netip.Addr
			if route.Src != nil {
				source, _ = netip.AddrFromSlice(route.Src.IP)
				source = source.Unmap()
			}
			current[localInterfaceRouteKey{prefix: prefix, linkIndex: route.LinkIndex}] = localInterfaceRoute{
				prefix:    prefix,
				linkIndex: route.LinkIndex,
				source:    source,
				priority:  uint32(route.Priority),
			}
		}
	}
	return current, nil
}

// replaceLocalInterfaceRoute installs route in place of any route of the same
// prefix and priority. The request is built here because the netlink package
// also sets the source prefix length from a route's source address, which
// would make an IPv6 route source-specific; only RTA_PREFSRC is wanted.
func replaceLocalInterfaceRoute(route localInterfaceRoute) error {
	family := candidateFamily(route.prefix)
	if family == unix.AF_UNSPEC || route.source.Is4() != route.prefix.Addr().Is4() {
		return E.New("invalid eBPF redirect interface route for ", route.prefix, " from ", route.source)
	}
	request := nl.NewNetlinkRequest(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_REPLACE|unix.NLM_F_ACK)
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

func deleteLocalRoute(route netlink.Route) error {
	err := netlink.RouteDel(&route)
	if err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}

// Close removes the routes of every prefix the set is the last live user of.
// The routes of a prefix are shared by all sets using it, so a prefix another
// live instance still uses keeps its routes: removing them would cut that
// instance's redirected connections off until its next reconcile, and its
// loopback route would never come back. The last user removes every redirect
// route of the prefix, including those other sets installed or left behind.
// Failed removals remain owned so a later Close call can retry them; the user
// slots are released with the last of them.
func (s *LocalRouteSet) Close() error {
	if s == nil {
		return nil
	}
	s.access.Lock()
	defer s.access.Unlock()
	s.closing = true
	if len(s.users) == 0 {
		return s.closeOwnedLocked()
	}
	mutex, err := ownership.AcquireInstanceMutex(redirectRouteMutex, ownership.DefaultInstanceMutexTimeout)
	if err != nil {
		return E.Cause(err, "lock eBPF redirect routes")
	}
	defer mutex.Close()
	return s.closeSharedLocked()
}

// closeSharedLocked is Close for a caller that holds s.access and
// redirectRouteMutex, as NewLocalRouteSet does when it fails part way.
func (s *LocalRouteSet) closeSharedLocked() error {
	s.closing = true
	if len(s.users) == 0 {
		return s.closeOwnedLocked()
	}
	var families []int
	for _, prefix := range s.prefixes {
		if family := candidateFamily(prefix); !slices.Contains(families, family) {
			families = append(families, family)
		}
	}
	installed, err := listRedirectRoutes(families...)
	if err != nil {
		return err
	}
	var routeErr error
	for _, prefix := range s.prefixes {
		shared, sharedErr := redirectPrefixHasOtherUsers(prefix)
		if sharedErr != nil {
			routeErr = E.Errors(routeErr, E.Cause(sharedErr, "check users of eBPF redirect prefix ", prefix))
			continue
		}
		removed := true
		if !shared {
			for index := range installed[prefix] {
				if err = deleteLocalRoute(installed[prefix][index]); err != nil {
					routeErr = E.Errors(routeErr, E.Cause(err, "remove local route for ", prefix))
					removed = false
				}
			}
		}
		if removed {
			// Either removed or handed over to the instances still using them.
			s.forgetPrefixLocked(prefix)
		}
	}
	if routeErr != nil {
		return routeErr
	}
	return s.closeOwnedLocked()
}

// closeAfterFailedStart undoes a NewLocalRouteSet that failed part way. The
// caller already holds redirectRouteMutex, which Close would wait on.
func (s *LocalRouteSet) closeAfterFailedStart() error {
	s.access.Lock()
	defer s.access.Unlock()
	return s.closeSharedLocked()
}

// forgetPrefixLocked drops the set's ownership of prefix's routes.
func (s *LocalRouteSet) forgetPrefixLocked(prefix netip.Prefix) {
	for key := range s.interfaceRoutes {
		if key.prefix == prefix {
			delete(s.interfaceRoutes, key)
		}
	}
	s.routes = slices.DeleteFunc(s.routes, func(route netlink.Route) bool {
		routePrefix, loaded := prefixFromIPNet(route.Dst)
		return loaded && routePrefix == prefix
	})
}

// closeOwnedLocked removes the routes the set still owns and releases its user
// slots once none is left.
func (s *LocalRouteSet) closeOwnedLocked() error {
	var routeErr error
	for key, route := range s.interfaceRoutes {
		if err := deleteLocalInterfaceRoute(route); err != nil {
			routeErr = E.Errors(routeErr, err)
			continue
		}
		delete(s.interfaceRoutes, key)
	}
	if len(s.routes) == 0 {
		return s.releaseUsersLocked(routeErr)
	}
	remaining := make([]netlink.Route, 0, len(s.routes))
	for index := len(s.routes) - 1; index >= 0; index-- {
		route := s.routes[index]
		err := netlink.RouteDel(&route)
		if err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
			routeErr = E.Errors(routeErr, err)
			remaining = append(remaining, route)
		}
	}
	slices.Reverse(remaining)
	s.routes = remaining
	return s.releaseUsersLocked(routeErr)
}

func (s *LocalRouteSet) releaseUsersLocked(routeErr error) error {
	if routeErr != nil || len(s.interfaceRoutes) != 0 || len(s.routes) != 0 {
		return routeErr
	}
	err := ownership.CloseInstanceSlots(s.users)
	s.users = nil
	return err
}

// IsClosed reports whether the set has released all routes it owns.
func (s *LocalRouteSet) IsClosed() bool {
	if s == nil {
		return true
	}
	s.access.Lock()
	defer s.access.Unlock()
	return len(s.routes) == 0 && len(s.interfaceRoutes) == 0 && len(s.users) == 0
}

func addLocalRoute(loopbackIndex int, prefix netip.Prefix) (netlink.Route, bool, error) {
	family := candidateFamily(prefix)
	if family == unix.AF_UNSPEC {
		return netlink.Route{}, false, E.New("invalid eBPF redirect prefix: ", prefix)
	}
	route := netlink.Route{
		LinkIndex: loopbackIndex,
		Family:    family,
		Dst:       prefixIPNet(prefix),
		Scope:     netlink.Scope(unix.RT_SCOPE_HOST),
		Table:     unix.RT_TABLE_LOCAL,
		Type:      unix.RTN_LOCAL,
		Protocol:  loopbackRouteProtocol,
	}
	if err := checkRedirectRouteConflict(loopbackIndex, family, prefix); err != nil {
		return netlink.Route{}, false, err
	}
	exists, err := localRouteExists(family, prefix)
	if err != nil {
		return netlink.Route{}, false, err
	}
	if exists {
		return route, false, nil
	}
	if err = netlink.RouteAdd(&route); err != nil {
		if errors.Is(err, unix.EEXIST) {
			exists, listErr := localRouteExists(family, prefix)
			if listErr == nil && exists {
				return route, false, nil
			}
		}
		return netlink.Route{}, false, E.Cause(err, "add local route for ", prefix)
	}
	return route, true, nil
}

func checkRedirectRouteConflict(loopbackIndex int, family int, prefix netip.Prefix) error {
	addresses, err := netlink.AddrList(nil, family)
	if err != nil {
		return E.Cause(err, "list interface addresses for eBPF redirect route")
	}
	for _, address := range addresses {
		if address.LinkIndex == loopbackIndex && prefix.Addr().Is4() {
			continue
		}
		addressPrefix, loaded := prefixFromIPNet(address.IPNet)
		if loaded && prefixesOverlap(prefix, addressPrefix) {
			return E.New("eBPF redirect address ", prefix,
				" conflicts with interface address ", addressPrefix)
		}
	}
	// This has to see every table, not just the main one. RT_FILTER_TABLE with
	// RT_TABLE_UNSPEC requests all tables and avoids RouteList's implicit output
	// interface filter.
	routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return E.Cause(err, "list routes for eBPF redirect address")
	}
	minimumRouteBits := 8
	if prefix.Addr().Is6() {
		minimumRouteBits = 7
	}
	for _, route := range routes {
		if route.LinkIndex == loopbackIndex && prefix.Addr().Is4() {
			continue
		}
		routePrefix, loaded := prefixFromIPNet(route.Dst)
		if !loaded || routePrefix.Bits() < minimumRouteBits {
			continue
		}
		if route.LinkIndex == loopbackIndex && route.Type == unix.RTN_LOCAL && routePrefix == prefix {
			continue
		}
		// Interface routes of this prefix, left by an instance sharing it or
		// one that did not shut down, are adopted by the next reconciliation.
		if route.Protocol == localRouteProtocol && route.Type == unix.RTN_LOCAL && routePrefix == prefix {
			continue
		}
		if prefixesOverlap(prefix, routePrefix) {
			return E.New("eBPF redirect address ", prefix,
				" conflicts with route ", routePrefix)
		}
	}
	return nil
}

func localRouteExists(family int, prefix netip.Prefix) (bool, error) {
	routes, err := netlink.RouteListFiltered(
		family,
		&netlink.Route{Table: unix.RT_TABLE_LOCAL},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		return false, E.Cause(err, "list local routes")
	}
	for _, route := range routes {
		// Interface routes only serve sockets bound to their interface.
		if route.Protocol == localRouteProtocol {
			continue
		}
		if route.Type == unix.RTN_LOCAL && routePrefixContains(route.Dst, prefix) {
			return true, nil
		}
	}
	return false, nil
}

func candidateFamily(prefix netip.Prefix) int {
	if !prefix.IsValid() {
		return unix.AF_UNSPEC
	}
	if prefix.Addr().Is4() {
		return unix.AF_INET
	}
	if prefix.Addr().Is6() && !prefix.Addr().Is4In6() {
		return unix.AF_INET6
	}
	return unix.AF_UNSPEC
}

func prefixIPNet(prefix netip.Prefix) *net.IPNet {
	prefix = prefix.Masked()
	return &net.IPNet{
		IP:   net.IP(prefix.Addr().AsSlice()),
		Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen()),
	}
}

func routePrefixContains(destination *net.IPNet, prefix netip.Prefix) bool {
	destinationPrefix, loaded := prefixFromIPNet(destination)
	if !loaded {
		return false
	}
	prefix = prefix.Masked()
	if destinationPrefix.Addr().BitLen() != prefix.Addr().BitLen() || destinationPrefix.Bits() > prefix.Bits() {
		return false
	}
	return destinationPrefix.Contains(prefix.Addr())
}

func prefixFromIPNet(network *net.IPNet) (netip.Prefix, bool) {
	if network == nil {
		return netip.Prefix{}, false
	}
	bits, addressBits := network.Mask.Size()
	address, loaded := netip.AddrFromSlice(network.IP)
	if !loaded || bits < 0 {
		return netip.Prefix{}, false
	}
	address = address.Unmap()
	if address.BitLen() != addressBits {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(address, bits).Masked(), true
}

func prefixesOverlap(left netip.Prefix, right netip.Prefix) bool {
	if !left.IsValid() || !right.IsValid() {
		return false
	}
	left = left.Masked()
	right = right.Masked()
	return left.Contains(right.Addr()) || right.Contains(left.Addr())
}
