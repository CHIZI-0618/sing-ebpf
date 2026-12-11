//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"net/netip"
	"testing"

	"github.com/CHIZI-0618/sing-ebpf/internal/ownership"
	"github.com/sagernet/netlink"

	"golang.org/x/sys/unix"
)

// startReclaimTestRoutes installs the IPv6 test prefix's loopback route and an
// interface route on a fresh uplink, as an instance using the prefix would.
func startReclaimTestRoutes(t *testing.T) *LocalRouteSet {
	t.Helper()
	routes, err := NewLocalRouteSet([]netip.Prefix{routeTestIPv6Prefix})
	if err != nil {
		t.Fatalf("install the redirect routes: %v", err)
	}
	t.Cleanup(func() { _ = routes.Close() })
	if _, err = routes.ReconcileInterfaceRoutes(); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(listReclaimTestRoutes(t)) < 2 {
		t.Fatalf("redirect routes = %+v, want the loopback and the interface route", listReclaimTestRoutes(t))
	}
	return routes
}

// crash drops the set's user slots without removing its routes, which is what
// the kernel does when the owner is killed.
func crash(t *testing.T, routes *LocalRouteSet) {
	t.Helper()
	if err := ownership.CloseInstanceSlots(routes.users); err != nil {
		t.Fatal(err)
	}
	routes.users = nil
	routes.routes = nil
	routes.interfaceRoutes = nil
}

func listReclaimTestRoutes(t *testing.T) []netlink.Route {
	t.Helper()
	routes, err := netlink.RouteListFiltered(unix.AF_INET6, &netlink.Route{Table: unix.RT_TABLE_LOCAL}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatal(err)
	}
	var prefixRoutes []netlink.Route
	for _, route := range routes {
		if prefix, loaded := prefixFromIPNet(route.Dst); loaded && prefix == routeTestIPv6Prefix {
			prefixRoutes = append(prefixRoutes, route)
		}
	}
	return prefixRoutes
}

func TestReclaimRedirectRoutesOfDeadOwner(t *testing.T) {
	requireEBPFIntegration(t, "exercise redirect routes in a network namespace")
	enterRouteTestNetworkNamespace(t)
	createRouteTestUplink(t)
	crash(t, startReclaimTestRoutes(t))

	if err := ReclaimRedirectRoutes(); err != nil {
		t.Fatalf("reclaim: %v", err)
	}
	if routes := listReclaimTestRoutes(t); len(routes) != 0 {
		t.Fatalf("routes of a dead owner outlived reclaim: %+v", routes)
	}
}

// A live set that shares the prefix keeps every route of it, including the ones
// the dead owner installed.
func TestReclaimRedirectRoutesKeepsLiveUsers(t *testing.T) {
	requireEBPFIntegration(t, "exercise redirect routes in a network namespace")
	enterRouteTestNetworkNamespace(t)
	createRouteTestUplink(t)
	dead := startReclaimTestRoutes(t)
	live, err := NewLocalRouteSet([]netip.Prefix{routeTestIPv6Prefix})
	if err != nil {
		t.Fatalf("install the redirect routes of a second set: %v", err)
	}
	t.Cleanup(func() { _ = live.Close() })
	before := listReclaimTestRoutes(t)
	crash(t, dead)

	if err = ReclaimRedirectRoutes(); err != nil {
		t.Fatalf("reclaim: %v", err)
	}
	if after := listReclaimTestRoutes(t); len(after) != len(before) {
		t.Fatalf("routes after reclaim = %+v, want the %d a live user shares", after, len(before))
	}
}

// A local route of the prefix that sing-ebpf did not install is not its to
// remove.
func TestReclaimRedirectRoutesLeavesForeignRoutes(t *testing.T) {
	requireEBPFIntegration(t, "exercise redirect routes in a network namespace")
	enterRouteTestNetworkNamespace(t)
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	foreign := netlink.Route{
		LinkIndex: loopback.Attrs().Index,
		Dst:       prefixIPNet(routeTestIPv6Prefix),
		Scope:     netlink.Scope(unix.RT_SCOPE_HOST),
		Table:     unix.RT_TABLE_LOCAL,
		Type:      unix.RTN_LOCAL,
	}
	if err = netlink.RouteAdd(&foreign); err != nil {
		t.Fatal(err)
	}

	if err = ReclaimRedirectRoutes(); err != nil {
		t.Fatalf("reclaim: %v", err)
	}
	if routes := listReclaimTestRoutes(t); len(routes) != 1 {
		t.Fatalf("routes after reclaim = %+v, want the foreign route kept", routes)
	}
}
