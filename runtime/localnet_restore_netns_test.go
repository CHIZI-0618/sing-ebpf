//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"os"
	"strings"
	"testing"

	"github.com/CHIZI-0618/sing-ebpf/internal/ownership"
	"github.com/sagernet/netlink"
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
