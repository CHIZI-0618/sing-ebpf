//go:build with_ebpf && (linux || android)

package runtime

import (
	"strconv"
	"testing"

	"github.com/CHIZI-0618/sing-ebpf/internal/ownership"
	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

func TestTCCleanupMatchesExactFilterIdentity(t *testing.T) {
	const (
		linkIndex  = 27
		slot       = 3
		generation = 2
	)
	identity := tcSlotFilter(slot, generation, tcFilterRoleRewriteIngress)
	filter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: linkIndex,
			Parent:    identity.parent,
			Handle:    netlink.MakeHandle(0, identity.handle),
			Protocol:  unix.ETH_P_ALL,
		},
		Name: identity.name,
	}
	if !tcCleanupMatches(slot, linkIndex, identity.parent, filter) {
		t.Fatal("exact sing-ebpf filter identity was not recognized")
	}

	cases := []struct {
		name   string
		mutate func(*netlink.BpfFilter)
	}{
		{"wrong handle", func(filter *netlink.BpfFilter) { filter.Handle++ }},
		{"wrong parent", func(filter *netlink.BpfFilter) { filter.Parent = netlink.HANDLE_MIN_EGRESS }},
		{"wrong interface", func(filter *netlink.BpfFilter) { filter.LinkIndex++ }},
		{"unknown name", func(filter *netlink.BpfFilter) { filter.Name = "other_filter" }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			copyFilter := *filter
			test.mutate(&copyFilter)
			if tcCleanupMatches(slot, linkIndex, identity.parent, &copyFilter) {
				t.Fatal("non-exact filter identity was recognized")
			}
		})
	}
}

func TestTCCleanupSkipsBusyInstanceSlot(t *testing.T) {
	device, err := netlink.LinkByName("lo")
	if err != nil {
		t.Skipf("loopback interface unavailable: %v", err)
	}
	const heldIndex = 5
	name := func(slot int) string {
		return ownership.InstanceSlotName("@sing-ebpf-tc-"+strconv.Itoa(device.Attrs().Index), slot)
	}
	lock, err := ownership.AcquireInstanceSlotAt(name, heldIndex)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()

	report, err := CleanupStaleTCFilters("lo", false)
	if err != nil {
		t.Fatal(err)
	}
	if report.Apply {
		t.Fatal("preview report is marked as apply")
	}
	if len(report.Slots) != ownership.MaxInstanceSlots {
		t.Fatalf("reported %d slots, want %d", len(report.Slots), ownership.MaxInstanceSlots)
	}
	if report.Slots[heldIndex].Status != "busy" {
		t.Fatalf("held slot status = %q, want busy", report.Slots[heldIndex].Status)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("loopback unexpectedly has cleanup findings: %+v", report.Findings)
	}
}

func TestTCCleanupIdentityCoversAllDefinedSlotGenerations(t *testing.T) {
	for slot := range 16 {
		for generation := range tcFilterGenerations {
			for role := range tcFilterRoleCount {
				identity := tcSlotFilter(slot, generation, role)
				if got, loaded := tcCleanupIdentity(slot, identity.name); !loaded || got != identity {
					t.Fatalf("slot %d generation %d role %d identity lookup = %+v, %t; want %+v", slot, generation, role, got, loaded, identity)
				}
			}
		}
	}
	if _, loaded := tcCleanupIdentity(0, "sbi7"); loaded {
		t.Fatal("legacy temporary or unknown filter name must not be considered an exact current identity")
	}
}
