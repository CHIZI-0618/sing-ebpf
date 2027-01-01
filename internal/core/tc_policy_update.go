//go:build with_ebpf && (linux || android)

package core

import (
	"net/netip"
	"slices"

	E "github.com/sagernet/sing/common/exceptions"
)

// UpdateLocalDestinationDecisions applies final local pass decisions. The
// backend does not interpret the reason for a pass action.
func (b *TCBackend) UpdateLocalDestinationDecisions(decisions []CIDRDecision) (bool, error) {
	policy, err := compileDestinationPassDecisions(decisions)
	if err != nil {
		return false, err
	}
	return b.updateDestinationCIDRPolicy(policy, false)
}

// UpdateSharedDestinationDecisions applies final shared pass decisions. The
// backend does not interpret the reason for a pass action.
func (b *TCBackend) UpdateSharedDestinationDecisions(decisions []CIDRDecision) (bool, error) {
	policy, err := compileDestinationPassDecisions(decisions)
	if err != nil {
		return false, err
	}
	return b.updateDestinationCIDRPolicy(policy, true)
}

func (b *TCBackend) updateDestinationCIDRPolicy(policy dualStackCIDRPrefixes, shared bool) (bool, error) {
	if len(policy.ipv4) > maxDestinationCIDRPolicyEntries || len(policy.ipv6) > maxDestinationCIDRPolicyEntries {
		return false, E.Cause(ErrPolicyCapacity, "TC eBPF bypass CIDR")
	}
	if err := checkLPMTriePolicyCompatibility("TC eBPF bypass CIDR", len(policy.ipv4)+len(policy.ipv6)); err != nil {
		return false, err
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.requireUsableLocked(); err != nil {
		return false, err
	}
	ipv4MapName, ipv6MapName := "tc_local_bypass_ipv4", "tc_local_bypass_ipv6"
	previousIPv4, previousIPv6 := b.bypassIPv4, b.bypassIPv6
	flagIPv4, flagIPv6 := uint32(1<<8), uint32(1<<9)
	if shared {
		ipv4MapName, ipv6MapName = "tc_shared_bypass_ipv4", "tc_shared_bypass_ipv6"
		previousIPv4, previousIPv6 = b.sharedBypassIPv4, b.sharedBypassIPv6
		flagIPv4, flagIPv6 = tcFlagSharedBypassIPv4, tcFlagSharedBypassIPv6
	}
	changed, err := replaceDualStackCIDRPolicy(
		b.runtime.maps[ipv4MapName],
		b.runtime.maps[ipv6MapName],
		dualStackCIDRPrefixes{previousIPv4, previousIPv6},
		policy,
		"TC ",
		"bypass CIDR",
	)
	if err != nil {
		// The replace helper rolls its own partial work back. When that rollback
		// fails too the maps hold neither policy and there is no state left to
		// compute the next incremental update from, so the backend has to be
		// marked unusable here rather than waiting for the control update below.
		if policyRollbackFailed(err) {
			return false, b.invalidateLocked("bypass CIDR policy", err)
		}
		return false, err
	}
	if !changed && (b.control.Flags&flagIPv4 != 0) == (len(policy.ipv4) > 0) &&
		(b.control.Flags&flagIPv6 != 0) == (len(policy.ipv6) > 0) {
		return false, nil
	}
	previousFlags := b.control.Flags
	if shared {
		b.sharedBypassIPv4 = policy.ipv4
		b.sharedBypassIPv6 = policy.ipv6
	} else {
		b.bypassIPv4 = policy.ipv4
		b.bypassIPv6 = policy.ipv6
	}
	if len(policy.ipv4) > 0 {
		b.control.Flags |= flagIPv4
	} else {
		b.control.Flags &^= flagIPv4
	}
	if len(policy.ipv6) > 0 {
		b.control.Flags |= flagIPv6
	} else {
		b.control.Flags &^= flagIPv6
	}
	if err = b.updateControlLocked(); err != nil {
		// The policy maps are already live while the control flags that gate them
		// are not, and the programs read the flag before the map, so leaving this
		// half-applied changes what the data plane matches. Put the maps back.
		_, restoreErr := replaceDualStackCIDRPolicy(
			b.runtime.maps[ipv4MapName],
			b.runtime.maps[ipv6MapName],
			dualStackCIDRPrefixes(policy),
			dualStackCIDRPrefixes{previousIPv4, previousIPv6},
			"TC ",
			"bypass CIDR",
		)
		if restoreErr != nil {
			// The maps hold neither the old nor the new policy now. Restoring the
			// in-memory fields would make the next incremental update diff against
			// a state the kernel is not in and skip the entries that need
			// repairing, so leave them and refuse further use instead.
			return false, b.invalidateLocked(
				"bypass CIDR policy",
				policyUpdateError(err, restoreErr),
			)
		}
		if shared {
			b.sharedBypassIPv4, b.sharedBypassIPv6 = previousIPv4, previousIPv6
		} else {
			b.bypassIPv4, b.bypassIPv6 = previousIPv4, previousIPv6
		}
		b.control.Flags = previousFlags
		return false, err
	}
	return changed, nil
}

func (b *TCBackend) UpdateHostAddresses(addresses []netip.Addr) error {
	if b == nil {
		return errBackendClosed
	}
	ipv4, ipv6 := compileHostAddresses(addresses)
	if len(ipv4) > maxHostAddressPolicyEntries || len(ipv6) > maxHostAddressPolicyEntries {
		return E.New("TC eBPF host address policy exceeds map capacity")
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.requireUsableLocked(); err != nil {
		return err
	}
	err := replaceHostAddressPolicy(
		b.runtime.maps["tc_host_ipv4"],
		b.runtime.maps["tc_host_ipv6"],
		b.hostIPv4,
		b.hostIPv6,
		ipv4,
		ipv6,
	)
	if err != nil {
		// The replace helper rolls its own partial work back. When that rollback
		// fails too the maps hold neither policy and there is no state left to
		// compute the next incremental update from, so the backend has to be
		// marked unusable here rather than waiting for the control update below.
		if policyRollbackFailed(err) {
			return b.invalidateLocked("host address policy", err)
		}
		return err
	}
	previousIPv4, previousIPv6 := b.hostIPv4, b.hostIPv6
	previousFlags := b.control.Flags
	b.hostIPv4 = slices.Clone(ipv4)
	b.hostIPv6 = slices.Clone(ipv6)
	if len(b.hostIPv4) > 0 {
		b.control.Flags |= 1 << 16
	} else {
		b.control.Flags &^= 1 << 16
	}
	if len(b.hostIPv6) > 0 {
		b.control.Flags |= 1 << 17
	} else {
		b.control.Flags &^= 1 << 17
	}
	if err = b.updateControlLocked(); err != nil {
		// host_selected() checks SB_TC_FLAG_HOST_IPV4/IPV6 before it looks the
		// address up, so a populated map behind a stale flag is not a bookkeeping
		// mismatch: the host-address check is skipped entirely. Roll the maps back
		// to the state the flags still describe.
		restoreErr := replaceHostAddressPolicy(
			b.runtime.maps["tc_host_ipv4"],
			b.runtime.maps["tc_host_ipv6"],
			ipv4,
			ipv6,
			previousIPv4,
			previousIPv6,
		)
		if restoreErr != nil {
			return b.invalidateLocked(
				"host address policy",
				policyUpdateError(err, restoreErr),
			)
		}
		b.hostIPv4, b.hostIPv6 = previousIPv4, previousIPv6
		b.control.Flags = previousFlags
		return err
	}
	return nil
}
