//go:build with_ebpf && (linux || android)

package core

import (
	"net/netip"

	"github.com/CHIZI-0618/sing-ebpf/internal/ownership"
	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// redirectRouteMutex serializes installing and adopting a prefix's routes with
// reclaiming them, so a starting set never adopts a route that is being removed.
const redirectRouteMutex = "redirect-routes"

func redirectRouteUserName(prefix netip.Prefix) func(slot int) string {
	base := "@sing-ebpf-redirect-route/" + prefix.Masked().String()
	return func(slot int) string { return ownership.InstanceSlotName(base, slot) }
}

// ReclaimRedirectRoutes removes the redirect prefix routes whose users are no
// longer alive.
//
// A LocalRouteSet that exits without closing, after a panic, SIGKILL or the OOM
// killer, leaves its loopback and interface routes in the local table. Nothing
// redirects into the prefix once its cgroup programs are reclaimed, but the
// routes stay until the next set adopts them. This lets a supervisor remove
// them as soon as their owner is gone.
//
// Routes of a prefix are shared by every set using it, and a set that starts
// adopts the routes it finds, so a prefix is reclaimed only while none of its
// user slots is held. Local routes that do not look exactly like the ones this
// package installs belong to someone else and are left alone.
func ReclaimRedirectRoutes() error {
	mutex, err := ownership.AcquireInstanceMutex(redirectRouteMutex, ownership.DefaultInstanceMutexTimeout)
	if err != nil {
		return err
	}
	defer mutex.Close()
	routes, err := listRedirectRoutes(unix.AF_INET, unix.AF_INET6)
	if err != nil {
		return err
	}
	var errs []error
	for prefix, prefixRoutes := range routes {
		if err = reclaimRedirectPrefix(prefix, prefixRoutes); err != nil {
			errs = append(errs, E.Cause(err, "reclaim eBPF redirect routes of ", prefix))
		}
	}
	return E.Errors(errs...)
}

func reclaimRedirectPrefix(prefix netip.Prefix, routes []netlink.Route) error {
	users, err := ownership.AcquireDeadInstanceSlots(redirectRouteUserName(prefix))
	if err != nil {
		return err
	}
	if len(users) == ownership.MaxInstanceSlots {
		for index := range routes {
			if err = deleteLocalRoute(routes[index]); err != nil {
				break
			}
		}
	}
	return E.Errors(err, ownership.CloseInstanceSlots(users))
}

// isRedirectRoute reports whether route has every property of a route this
// package installs. The route protocols alone do not prove that: the kernel
// hands them out to nobody, so another program may use the same numbers.
func isRedirectRoute(route netlink.Route, loopbackIndex int) bool {
	if route.Table != unix.RT_TABLE_LOCAL || route.Type != unix.RTN_LOCAL ||
		route.Gw != nil || route.Via != nil || len(route.MultiPath) != 0 || route.Encap != nil {
		return false
	}
	if _, valid := prefixFromIPNet(route.Dst); !valid {
		return false
	}
	// The kernel reports no scope for IPv6 routes, and gives those without a
	// metric its default one.
	ipv4 := route.Dst.IP.To4() != nil
	if ipv4 && route.Scope != netlink.Scope(unix.RT_SCOPE_HOST) {
		return false
	}
	switch route.Protocol {
	case loopbackRouteProtocol:
		return route.LinkIndex == loopbackIndex && route.Src == nil && (!ipv4 || route.Priority == 0)
	case localRouteProtocol:
		return route.Src != nil && uint32(route.Priority) == localInterfaceRoutePriority(route.LinkIndex, loopbackIndex)
	}
	return false
}

// listRedirectRoutes returns the local-table routes this package installs, by
// prefix, whichever set installed them.
func listRedirectRoutes(families ...int) (map[netip.Prefix][]netlink.Route, error) {
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		return nil, E.Cause(err, "find loopback interface")
	}
	routes := make(map[netip.Prefix][]netlink.Route)
	for _, family := range families {
		for _, protocol := range []netlink.RouteProtocol{loopbackRouteProtocol, localRouteProtocol} {
			familyRoutes, err := ListRoutes(family, unix.RT_TABLE_LOCAL, protocol)
			if err != nil {
				return nil, E.Cause(err, "list eBPF redirect routes")
			}
			for _, route := range familyRoutes {
				if isRedirectRoute(route, loopback.Attrs().Index) {
					prefix, _ := prefixFromIPNet(route.Dst)
					routes[prefix] = append(routes[prefix], route)
				}
			}
		}
	}
	return routes, nil
}

// redirectPrefixHasOtherUsers reports whether an instance other than the
// caller, which holds one user slot of prefix, is alive and uses the prefix.
// The caller holds redirectRouteMutex, so no set can start using it meanwhile.
func redirectPrefixHasOtherUsers(prefix netip.Prefix) (bool, error) {
	free, err := ownership.AcquireDeadInstanceSlots(redirectRouteUserName(prefix))
	if err != nil {
		return false, err
	}
	others := ownership.MaxInstanceSlots - len(free) - 1
	return others > 0, ownership.CloseInstanceSlots(free)
}
