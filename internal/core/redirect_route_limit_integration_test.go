//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/sagernet/netlink"

	"golang.org/x/sys/unix"
)

// TestLocalRouteSetBoundsInterfaceRoutes covers a host with more interfaces
// than anything on it is ever bound to. The set used to add a route for each.
func TestLocalRouteSetBoundsInterfaceRoutes(t *testing.T) {
	requireEBPFIntegration(t, "exercise redirect routes in a network namespace")
	enterRouteTestNetworkNamespace(t)
	const extra = 40
	guests := make([]netlink.Link, 0, maxRedirectInterfaceRoutes+extra)
	for index := range maxRedirectInterfaceRoutes + extra {
		guests = append(guests, createRouteTestGuest(t, index))
	}
	// Created last, so that its index alone would put it past the bound. It has
	// the default route.
	uplink := createRouteTestUplink(t)
	routes, err := NewLocalRouteSet([]netip.Prefix{routeTestIPv4Prefix})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = routes.Close() })
	if changed, reconcileErr := routes.ReconcileInterfaceRoutes(); reconcileErr != nil || !changed {
		t.Fatalf("ReconcileInterfaceRoutes = %v, %v", changed, reconcileErr)
	}
	installed := routeTestInterfaceIndexes(t)
	// The loopback route is not an interface's.
	if len(installed) != maxRedirectInterfaceRoutes+1 {
		t.Fatalf("%d redirect routes, want %d and the loopback route", len(installed), maxRedirectInterfaceRoutes)
	}
	if !installed[uplink.Attrs().Index] {
		t.Fatal("the interface of the default route has no redirect route")
	}
	if changed, reconcileErr := routes.ReconcileInterfaceRoutes(); reconcileErr != nil || changed {
		t.Fatalf("a second ReconcileInterfaceRoutes = %v, %v", changed, reconcileErr)
	}

	// An interface without a route that goes away is none of the set's business.
	if err = netlink.LinkDel(guests[len(guests)-1]); err != nil {
		t.Fatal(err)
	}
	if changed, reconcileErr := routes.ReconcileInterfaceRoutes(); reconcileErr != nil || changed {
		t.Fatalf("ReconcileInterfaceRoutes after an uncovered interface left = %v, %v", changed, reconcileErr)
	}
	// One that had a route makes room for another, and only that one moves.
	if err = netlink.LinkDel(guests[0]); err != nil {
		t.Fatal(err)
	}
	if changed, reconcileErr := routes.ReconcileInterfaceRoutes(); reconcileErr != nil || !changed {
		t.Fatalf("ReconcileInterfaceRoutes after a covered interface left = %v, %v", changed, reconcileErr)
	}
	added := 0
	current := routeTestInterfaceIndexes(t)
	for index := range current {
		if !installed[index] {
			added++
		}
	}
	if len(current) != maxRedirectInterfaceRoutes+1 || added != 1 {
		t.Fatalf("%d redirect routes of which %d are new, want one replaced", len(current), added)
	}
	if err = routes.Close(); err != nil {
		t.Fatal(err)
	}
	if left := routeTestInterfaceIndexes(t); len(left) != 0 {
		t.Fatalf("%d redirect routes left after Close", len(left))
	}
}

// TestLocalRouteSetKeepsForeignLoopbackRoute covers a local route for the
// prefix that the host's administrator added. It serves the same lookups as the
// one the set would install, which used to replace it, and Close then removed
// it.
func TestLocalRouteSetKeepsForeignLoopbackRoute(t *testing.T) {
	requireEBPFIntegration(t, "exercise redirect routes in a network namespace")
	enterRouteTestNetworkNamespace(t)
	uplink := createRouteTestUplink(t)
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	foreign := netlink.Route{
		LinkIndex: loopback.Attrs().Index,
		Dst:       prefixIPNet(routeTestIPv4Prefix),
		Scope:     netlink.Scope(unix.RT_SCOPE_HOST),
		Table:     unix.RT_TABLE_LOCAL,
		Type:      unix.RTN_LOCAL,
		Protocol:  unix.RTPROT_STATIC,
	}
	if err = netlink.RouteAdd(&foreign); err != nil {
		t.Fatal(err)
	}
	requireForeign := func(when string) {
		t.Helper()
		kept, listErr := ListRoutes(unix.AF_INET, unix.RT_TABLE_LOCAL, unix.RTPROT_STATIC)
		if listErr != nil || len(kept) != 1 {
			t.Fatalf("foreign routes %s = %+v, %v", when, kept, listErr)
		}
	}
	routes, err := NewLocalRouteSet([]netip.Prefix{routeTestIPv4Prefix})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = routes.Close() })
	if _, err = routes.ReconcileInterfaceRoutes(); err != nil {
		t.Fatal(err)
	}
	requireForeign("after ReconcileInterfaceRoutes")
	if installed := routeTestInterfaceIndexes(t); len(installed) != 1 || !installed[uplink.Attrs().Index] {
		t.Fatalf("redirect routes on interfaces %v, want the uplink's alone", installed)
	}
	if err = routes.Close(); err != nil {
		t.Fatal(err)
	}
	requireForeign("after Close")
}

// TestDumpRoutesSelection compares the kernel's selection with a full listing.
func TestDumpRoutesSelection(t *testing.T) {
	requireEBPFIntegration(t, "list routes in a network namespace")
	enterRouteTestNetworkNamespace(t)
	uplink := createRouteTestUplink(t)
	for index := range 300 {
		if err := netlink.RouteAdd(&netlink.Route{
			LinkIndex: uplink.Attrs().Index,
			Dst:       prefixIPNet(netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, byte(index >> 8), byte(index)}), 32)),
			Scope:     netlink.Scope(unix.RT_SCOPE_LINK),
			Table:     1000 + index%2,
			Protocol:  netlink.RouteProtocol(200 + index%3),
		}); err != nil {
			t.Fatal(err)
		}
	}
	count := func(selector routeSelector) int {
		t.Helper()
		found := 0
		if err := dumpRoutes(unix.AF_INET, selector, func() { found = 0 }, func(routeEntry) bool {
			found++
			return true
		}); err != nil {
			t.Fatal(err)
		}
		return found
	}
	for _, test := range []struct {
		selector routeSelector
		want     int
	}{
		{routeSelector{table: 1000}, 150},
		{routeSelector{table: 1001, protocol: 200}, 50},
		{routeSelector{protocol: 201}, 100},
		{routeSelector{table: 4242}, 0},
		{routeSelector{table: 1000, linkIndex: uplink.Attrs().Index}, 150},
		{routeSelector{linkIndex: 1 << 20}, 0},
	} {
		if got := count(test.selector); got != test.want {
			t.Errorf("%+v selects %d routes, want %d", test.selector, got, test.want)
		}
	}
	all, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatal(err)
	}
	if got := count(routeSelector{}); got != len(all) {
		t.Errorf("dumpRoutes found %d routes, netlink %d", got, len(all))
	}
}

func createRouteTestGuest(t *testing.T, index int) netlink.Link {
	t.Helper()
	guest := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: fmt.Sprintf("guest%d", index)},
		PeerName:  fmt.Sprintf("inner%d", index),
	}
	if err := netlink.LinkAdd(guest); err != nil {
		t.Fatal(err)
	}
	addRouteTestAddress(t, guest, fmt.Sprintf("10.200.%d.1/24", index))
	if err := netlink.LinkSetUp(guest); err != nil {
		t.Fatal(err)
	}
	return guest
}

func routeTestInterfaceIndexes(t *testing.T) map[int]bool {
	t.Helper()
	indexes := make(map[int]bool)
	for _, route := range listRouteTestInterfaceRoutes(t) {
		indexes[route.linkIndex] = true
	}
	return indexes
}
