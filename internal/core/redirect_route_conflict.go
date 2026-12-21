//go:build with_ebpf && (linux || android)

package core

import (
	"net/netip"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// checkRedirectRouteConflict reports an interface address or a route, in any
// table, that overlaps prefix. It scans every route of the family, so it keeps
// none of them.
func checkRedirectRouteConflict(loopbackIndex int, family int, prefix netip.Prefix) error {
	var conflict netip.Prefix
	reset := func() { conflict = netip.Prefix{} }
	err := dumpAddresses(family, 0, reset, func(address addressEntry) {
		if address.linkIndex == loopbackIndex && prefix.Addr().Is4() {
			return
		}
		if prefixesOverlap(prefix, address.prefix) {
			conflict = address.prefix.Masked()
		}
	})
	if err != nil {
		return E.Cause(err, "list interface addresses for eBPF redirect route")
	}
	if conflict.IsValid() {
		return E.New("eBPF redirect address ", prefix,
			" conflicts with interface address ", conflict)
	}
	minimumRouteBits := 8
	if prefix.Addr().Is6() {
		minimumRouteBits = 7
	}
	// This has to see every table, not just the main one.
	err = dumpRoutes(family, routeSelector{}, reset, func(route routeEntry) bool {
		if route.linkIndex == loopbackIndex && prefix.Addr().Is4() {
			return true
		}
		if !route.destination.IsValid() || route.destination.Bits() < minimumRouteBits {
			return true
		}
		if route.routeType == unix.RTN_LOCAL && route.destination == prefix &&
			// Interface routes of this prefix, left by an instance sharing it or
			// one that did not shut down, are adopted by the next reconciliation.
			(route.linkIndex == loopbackIndex || route.protocol == localRouteProtocol) {
			return true
		}
		if prefixesOverlap(prefix, route.destination) {
			conflict = route.destination
			return false
		}
		return true
	})
	if err != nil {
		return E.Cause(err, "list routes for eBPF redirect address")
	}
	if conflict.IsValid() {
		return E.New("eBPF redirect address ", prefix,
			" conflicts with route ", conflict)
	}
	return nil
}

// localRouteExists reports whether prefix is already local without the
// interface routes, which only serve sockets bound to their interface.
func localRouteExists(family int, prefix netip.Prefix) (bool, error) {
	exists := false
	prefix = prefix.Masked()
	err := dumpRoutes(family, routeSelector{table: unix.RT_TABLE_LOCAL}, func() { exists = false }, func(route routeEntry) bool {
		exists = route.protocol != localRouteProtocol && route.routeType == unix.RTN_LOCAL &&
			route.destination.IsValid() && route.destination.Bits() <= prefix.Bits() &&
			route.destination.Contains(prefix.Addr())
		return !exists
	})
	if err != nil {
		return false, E.Cause(err, "list local routes")
	}
	return exists, nil
}
