//go:build with_ebpf && (linux || android)

package runtime

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/CHIZI-0618/sing-ebpf/internal/ownership"
	"github.com/sagernet/netlink"

	"golang.org/x/sys/unix"
)

// TCCleanupReport describes the classic clsact BPF filters inspected by
// CleanupStaleTCFilters. TCX links are not part of this cleanup operation.
type TCCleanupReport struct {
	Interface      string                  `json:"interface"`
	InterfaceIndex int                     `json:"interface_index"`
	Apply          bool                    `json:"apply"`
	Scope          string                  `json:"scope"`
	Slots          []TCCleanupSlotResult   `json:"slots"`
	Findings       []TCCleanupFilterResult `json:"findings"`
}

// TCCleanupSlotResult records whether this process could safely inspect a
// slot. A busy slot belongs to a live sing-ebpf runtime and is never touched.
type TCCleanupSlotResult struct {
	Index  int    `json:"index"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// TCCleanupFilterResult records one observed filter or one inspection/deletion
// error. Status is one of would_delete, deleted, skipped, or error.
type TCCleanupFilterResult struct {
	Slot      int    `json:"slot"`
	Direction string `json:"direction,omitempty"`
	Name      string `json:"name,omitempty"`
	Handle    string `json:"handle,omitempty"`
	Type      string `json:"type,omitempty"`
	Status    string `json:"status"`
	Reason    string `json:"reason,omitempty"`
	Error     string `json:"error,omitempty"`
}

// CleanupStaleTCFilters inspects the classic ingress and egress TC filters on
// interfaceName. It only considers filters with an exact sing-ebpf slot,
// generation, role, parent, and handle identity. With apply=false it reports
// candidates without changing kernel state. It never removes a qdisc or a
// TCX link. Active instance slots are reported as busy and skipped.
func CleanupStaleTCFilters(interfaceName string, apply bool) (TCCleanupReport, error) {
	if interfaceName == "" {
		return TCCleanupReport{}, fmt.Errorf("TC cleanup requires an interface name")
	}
	device, err := netlink.LinkByName(interfaceName)
	if err != nil {
		return TCCleanupReport{}, fmt.Errorf("find interface %q: %w", interfaceName, err)
	}

	report := TCCleanupReport{
		Interface:      interfaceName,
		InterfaceIndex: device.Attrs().Index,
		Apply:          apply,
		Scope:          "classic clsact BPF filters only; TCX links and clsact qdisc are not modified",
		Slots:          make([]TCCleanupSlotResult, 0, ownership.MaxInstanceSlots),
		Findings:       make([]TCCleanupFilterResult, 0),
	}
	name := func(slot int) string {
		return ownership.InstanceSlotName("@sing-ebpf-tc-"+strconv.Itoa(device.Attrs().Index), slot)
	}

	for slotIndex := range ownership.MaxInstanceSlots {
		slot, slotErr := ownership.AcquireInstanceSlotAt(name, slotIndex)
		if errors.Is(slotErr, ownership.ErrInstanceSlotBusy) {
			report.Slots = append(report.Slots, TCCleanupSlotResult{Index: slotIndex, Status: "busy"})
			continue
		}
		if slotErr != nil {
			report.Slots = append(report.Slots, TCCleanupSlotResult{Index: slotIndex, Status: "error", Error: slotErr.Error()})
			report.Findings = append(report.Findings, TCCleanupFilterResult{Slot: slotIndex, Status: "error", Reason: "acquire_slot", Error: slotErr.Error()})
			continue
		}
		report.Slots = append(report.Slots, TCCleanupSlotResult{Index: slotIndex, Status: "inspected"})
		inspectTCCleanupSlot(&report, device, slotIndex)
		if closeErr := slot.Close(); closeErr != nil {
			report.Findings = append(report.Findings, TCCleanupFilterResult{Slot: slotIndex, Status: "error", Reason: "release_slot", Error: closeErr.Error()})
		}
	}
	return report, nil
}

func inspectTCCleanupSlot(report *TCCleanupReport, device netlink.Link, slot int) {
	for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
		direction := tcCleanupDirection(parent)
		filters, err := netlink.FilterList(device, parent)
		if err != nil {
			if tcFilterListAbsent(err) {
				continue
			}
			report.Findings = append(report.Findings, TCCleanupFilterResult{
				Slot: slot, Direction: direction, Status: "error", Reason: "list_filters", Error: err.Error(),
			})
			continue
		}
		for _, filter := range filters {
			attrs := filter.Attrs()
			result := TCCleanupFilterResult{
				Slot: slot, Direction: direction, Handle: fmt.Sprintf("0x%08x", attrs.Handle), Type: filter.Type(),
			}
			bpfFilter, isBPF := filter.(*netlink.BpfFilter)
			if isBPF {
				result.Name = bpfFilter.Name
			}
			if !isBPF || !tcCleanupMatches(slot, device.Attrs().Index, parent, bpfFilter) {
				result.Status = "skipped"
				result.Reason = "not_an_exact_sing_ebpf_filter_identity"
				report.Findings = append(report.Findings, result)
				continue
			}
			if !report.Apply {
				result.Status = "would_delete"
				report.Findings = append(report.Findings, result)
				continue
			}
			if err = netlink.FilterDel(filter); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
				result.Status = "error"
				result.Reason = "delete_filter"
				result.Error = err.Error()
			} else {
				result.Status = "deleted"
			}
			report.Findings = append(report.Findings, result)
		}
	}
}

func tcCleanupIdentity(slot int, name string) (tcFilterIdentity, bool) {
	if name == "" {
		return tcFilterIdentity{}, false
	}
	for generation := range tcFilterGenerations {
		for role := range tcFilterRoleCount {
			identity := tcSlotFilter(slot, generation, role)
			if identity.name == name {
				return identity, true
			}
		}
	}
	return tcFilterIdentity{}, false
}

func tcCleanupMatches(slot int, linkIndex int, parent uint32, filter *netlink.BpfFilter) bool {
	if filter == nil {
		return false
	}
	identity, knownName := tcCleanupIdentity(slot, filter.Name)
	attrs := filter.Attrs()
	return knownName && identity.parent == parent && attrs.Parent == parent && attrs.LinkIndex == linkIndex &&
		attrs.Handle == netlink.MakeHandle(0, identity.handle)
}

func tcCleanupDirection(parent uint32) string {
	switch parent {
	case netlink.HANDLE_MIN_INGRESS:
		return "ingress"
	case netlink.HANDLE_MIN_EGRESS:
		return "egress"
	default:
		return fmt.Sprintf("0x%08x", parent)
	}
}
