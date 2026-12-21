//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"net"
	"net/netip"
	"testing"
	"time"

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

// Another program may use the redirect route protocols for local routes of its
// own. Neither reclaiming nor closing a set of the same prefix removes them.
func TestRedirectRouteCleanupLeavesForeignRoutesWithOurProtocol(t *testing.T) {
	requireEBPFIntegration(t, "exercise redirect routes in a network namespace")
	enterRouteTestNetworkNamespace(t)
	uplink := createRouteTestVethUplink(t)
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	prefix := netip.MustParsePrefix("198.18.0.0/16")
	source := net.IPv4(192, 0, 2, 9)
	if err = netlink.AddrAdd(uplink, &netlink.Addr{IPNet: &net.IPNet{IP: source, Mask: net.CIDRMask(32, 32)}}); err != nil {
		t.Fatal(err)
	}
	foreign := []netlink.Route{
		{LinkIndex: uplink.Attrs().Index, Protocol: localRouteProtocol, Priority: 77},
		{LinkIndex: loopback.Attrs().Index, Protocol: loopbackRouteProtocol, Priority: 79},
	}
	for index := range foreign {
		route := &foreign[index]
		route.Family, route.Dst = unix.AF_INET, prefixIPNet(prefix)
		route.Table, route.Type, route.Scope = unix.RT_TABLE_LOCAL, unix.RTN_LOCAL, netlink.Scope(unix.RT_SCOPE_HOST)
		if err = netlink.RouteAdd(route); err != nil {
			t.Fatalf("add foreign route %d: %v", index, err)
		}
	}
	// Even with a preferred source, only our priority names the interface.
	address, _ := netip.AddrFromSlice(source.To4())
	if err = installLocalInterfaceRoute(localInterfaceRoute{prefix: prefix, linkIndex: uplink.Attrs().Index, source: address, priority: 78}, false); err != nil {
		t.Fatal(err)
	}
	expected := len(foreign) + 1
	count := func() (count int) {
		routes, err := ListRoutes(unix.AF_INET, unix.RT_TABLE_LOCAL, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, route := range routes {
			if current, loaded := prefixFromIPNet(route.Dst); loaded && current == prefix {
				count++
			}
		}
		return count
	}
	if err = ReclaimRedirectRoutes(); err != nil {
		t.Fatalf("reclaim: %v", err)
	}
	if remaining := count(); remaining != expected {
		t.Fatalf("reclaim left %d of %d foreign routes", remaining, expected)
	}
}

// createRouteTestVethUplink is createRouteTestUplink for kernels without the
// dummy driver: one end of a veth pair carries the default route.
func createRouteTestVethUplink(t *testing.T) netlink.Link {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "sbroute0"}, PeerName: "sbroute1"}); err != nil {
		t.Skipf("create a veth uplink: %v", err)
	}
	uplink, err := netlink.LinkByName("sbroute0")
	if err != nil {
		t.Fatal(err)
	}
	peer, err := netlink.LinkByName("sbroute1")
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range []netlink.Link{uplink, peer} {
		if err = netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
	}
	addRouteTestAddress(t, uplink, "10.252.0.1/24")
	if err = netlink.RouteAdd(&netlink.Route{LinkIndex: uplink.Attrs().Index, Dst: prefixIPNet(netip.MustParsePrefix("0.0.0.0/0"))}); err != nil {
		t.Fatal(err)
	}
	return uplink
}

func listIPv4RouteTestRoutes(t *testing.T) []netlink.Route {
	t.Helper()
	routes, err := listRedirectRoutes(unix.AF_INET)
	if err != nil {
		t.Fatal(err)
	}
	return routes[routeTestIPv4Prefix]
}

// Two live sets share a prefix. The first to close leaves every route to the
// other; the last removes them all, including the loopback route it never
// installed itself.
func TestLocalRouteSetCloseKeepsRoutesOfALiveUser(t *testing.T) {
	requireEBPFIntegration(t, "exercise redirect routes in a network namespace")
	enterRouteTestNetworkNamespace(t)
	createRouteTestVethUplink(t)
	first, err := NewLocalRouteSet([]netip.Prefix{routeTestIPv4Prefix})
	if err != nil {
		t.Fatalf("install the redirect routes: %v", err)
	}
	t.Cleanup(func() { _ = first.Close() })
	if _, err = first.ReconcileInterfaceRoutes(); err != nil {
		t.Fatalf("reconcile the first set: %v", err)
	}
	second, err := NewLocalRouteSet([]netip.Prefix{routeTestIPv4Prefix})
	if err != nil {
		t.Fatalf("install the redirect routes of a second set: %v", err)
	}
	t.Cleanup(func() { _ = second.Close() })
	if _, err = second.ReconcileInterfaceRoutes(); err != nil {
		t.Fatalf("reconcile the second set: %v", err)
	}
	before := listIPv4RouteTestRoutes(t)
	if len(before) < 2 {
		t.Fatalf("routes = %+v, want the loopback and the interface route", before)
	}
	if err = first.Close(); err != nil {
		t.Fatalf("close the first set: %v", err)
	}
	if !first.IsClosed() {
		t.Fatal("the first set still owns routes after handing them over")
	}
	if after := listIPv4RouteTestRoutes(t); len(after) != len(before) {
		t.Fatalf("routes after the first close = %+v, want the %d the second set still uses", after, len(before))
	}
	if err = second.Close(); err != nil {
		t.Fatalf("close the second set: %v", err)
	}
	if after := listIPv4RouteTestRoutes(t); len(after) != 0 {
		t.Fatalf("routes after the last close = %+v, want none", after)
	}
}

// A set that fails part way releases what it took without waiting on the
// route lock it still holds.
func TestNewLocalRouteSetFailureDoesNotWaitOnItsOwnLock(t *testing.T) {
	requireEBPFIntegration(t, "exercise redirect routes in a network namespace")
	enterRouteTestNetworkNamespace(t)
	uplink := createRouteTestVethUplink(t)
	// A route of the second prefix through another interface makes its
	// installation fail after the first prefix's route is in place.
	conflicting := netip.MustParsePrefix("127.96.0.0/11")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: uplink.Attrs().Index, Dst: prefixIPNet(conflicting)}); err != nil {
		t.Skipf("add a conflicting route: %v", err)
	}
	started := time.Now()
	set, err := NewLocalRouteSet([]netip.Prefix{routeTestIPv4Prefix, conflicting})
	if err == nil {
		_ = set.Close()
		t.Skip("the kernel accepted an overlapping redirect prefix")
	}
	if elapsed := time.Since(started); elapsed >= ownership.DefaultInstanceMutexTimeout {
		t.Fatalf("failed start took %v, waiting on its own route lock", elapsed)
	}
	if routes := listIPv4RouteTestRoutes(t); len(routes) != 0 {
		t.Fatalf("failed start left routes %+v", routes)
	}
}
