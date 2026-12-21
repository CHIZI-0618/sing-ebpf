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

// localRouteProtocol marks the routes ReconcileInterfaceRoutes installs
// (rtm_protocol 83, unassigned in iproute2's rt_protos), so prefix selection
// and later reconciliation can tell them apart from anyone else's routes.
const localRouteProtocol netlink.RouteProtocol = 83

// loopbackRouteProtocol marks the loopback route NewLocalRouteSet installs for
// a prefix (rtm_protocol 84, also unassigned), so ReclaimRedirectRoutes can
// tell it from a local route someone else configured.
const loopbackRouteProtocol netlink.RouteProtocol = 84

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
