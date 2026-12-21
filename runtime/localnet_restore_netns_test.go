//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"net"
	"os"
	"strings"
	"testing"

	core "github.com/CHIZI-0618/sing-ebpf/internal/core"
	"github.com/CHIZI-0618/sing-ebpf/internal/ownership"
	"github.com/sagernet/netlink"

	"golang.org/x/sys/unix"
)

func newLocalnetRestoreTestInterface(t *testing.T, name string) {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: name + "p"}); err != nil {
		t.Skipf("create veth pair: %v", err)
	}
	t.Cleanup(func() {
		if link, err := netlink.LinkByName(name); err == nil {
			_ = netlink.LinkDel(link)
		}
	})
	if err := os.WriteFile(sharedRewriteLocalnetPath(name), []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func localnetRestoreTestValue(t *testing.T, name string) string {
	t.Helper()
	value, err := os.ReadFile(sharedRewriteLocalnetPath(name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(value))
}

func TestLocalnetRestoreReclaimsAfterOwnerExit(t *testing.T) {
	enterTestNetworkNamespace(t)
	newLocalnetRestoreTestInterface(t, "sblnr0")
	var lease *ownership.InstanceLease
	if err := claimSharedRewriteLocalnet("sblnr0", &lease); err != nil {
		t.Fatal(err)
	}
	if value := localnetRestoreTestValue(t, "sblnr0"); value != "1" {
		t.Fatalf("route_localnet after claim = %s, want 1", value)
	}
	// Closing only the abstract lease simulates process death: no owner cleanup
	// restores the sysctl or removes the persistent kernel marker.
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ReclaimSharedRewriteLocalnet(); err != nil {
		t.Fatal(err)
	}
	if value := localnetRestoreTestValue(t, "sblnr0"); value != "0" {
		t.Fatalf("route_localnet after reclaim = %s, want 0", value)
	}
	routes, err := listLocalnetRestores()
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range routes {
		if _, loaded := localnetRestoreInterfaceIndex(route); loaded && route.Priority == localnetRestoreName("sblnr0") {
			t.Fatal("reclaimed route_localnet marker remains")
		}
	}
}

func TestLocalnetRestoreDoesNotTouchLiveOwner(t *testing.T) {
	enterTestNetworkNamespace(t)
	newLocalnetRestoreTestInterface(t, "sblnr1")
	var lease *ownership.InstanceLease
	if err := claimSharedRewriteLocalnet("sblnr1", &lease); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = releaseSharedRewriteLocalnet("sblnr1", &lease) }()
	if err := ReclaimSharedRewriteLocalnet(); err != nil {
		t.Fatal(err)
	}
	if value := localnetRestoreTestValue(t, "sblnr1"); value != "1" {
		t.Fatalf("route_localnet under live lease = %s, want 1", value)
	}
}

// The table and protocol of the records are not reserved for sing-ebpf.
func TestLocalnetRestoreLeavesForeignRoutes(t *testing.T) {
	enterTestNetworkNamespace(t)
	newLocalnetRestoreTestInterface(t, "sbln0")
	link, err := netlink.LinkByName("sbln0")
	if err != nil {
		t.Fatal(err)
	}
	foreign := localnetRestoreRoute(link.Attrs().Index, "sbln0")
	foreign.Dst = &net.IPNet{IP: net.IPv4(198, 51, 100, 0).To4(), Mask: net.CIDRMask(24, 32)}
	if err = netlink.RouteAdd(&foreign); err != nil {
		t.Fatal(err)
	}
	collision := localnetRestoreRoute(link.Attrs().Index, "sbln0")
	collision.Protocol = unix.RTPROT_STATIC
	if err = netlink.RouteAdd(&collision); err != nil {
		t.Fatal(err)
	}
	if err = recordLocalnetRestore("sbln0"); err == nil {
		t.Fatal("a foreign route was replaced by a restore record")
	}
	if err = ReclaimSharedRewriteLocalnet(); err != nil {
		t.Fatal(err)
	}
	routes, err := core.ListRoutes(unix.AF_INET, localnetRestoreTable, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 2 {
		t.Fatalf("foreign routes after reclaim: %+v", routes)
	}
}
