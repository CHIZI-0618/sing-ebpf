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
// user slots is held. Local routes without the redirect route protocols belong
// to someone else and are left alone.
func ReclaimRedirectRoutes() error {
	mutex, err := ownership.AcquireInstanceMutex(redirectRouteMutex, ownership.DefaultInstanceMutexTimeout)
	if err != nil {
		return err
	}
	defer mutex.Close()
	routes := make(map[netip.Prefix][]netlink.Route)
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		for _, protocol := range []netlink.RouteProtocol{loopbackRouteProtocol, localRouteProtocol} {
			familyRoutes, listErr := netlink.RouteListFiltered(
				family,
				&netlink.Route{Table: unix.RT_TABLE_LOCAL, Protocol: protocol},
				netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL,
			)
			if listErr != nil {
				return E.Cause(listErr, "list eBPF redirect routes")
			}
			for _, route := range familyRoutes {
				prefix, loaded := prefixFromIPNet(route.Dst)
				if route.Type == unix.RTN_LOCAL && loaded {
					routes[prefix] = append(routes[prefix], route)
				}
			}
		}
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
