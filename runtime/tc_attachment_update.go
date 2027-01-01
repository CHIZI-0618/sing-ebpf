//go:build with_ebpf && (linux || android)

package runtime

import (
	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"
)

func updateTCInterfaceAttachment(
	linkByName func(string) (netlink.Link, error),
	backend *commonEBPF.TCBackend,
	attachment *tcInterfaceAttachment,
	role tcInterfaceRole,
	sharedSourceMACPolicy bool,
	priority uint16,
) error {
	return updateTCInterfaceAttachmentWithOps(
		linkByName,
		backend,
		attachment,
		role,
		sharedSourceMACPolicy,
		priority,
		tcInterfaceAttachmentOps{
			ensureClsact: ensureTCClsact,
			attachFilter: attachTCFilter,
			detachFilter: detachTCFilter,
		},
	)
}

type tcInterfaceAttachmentOps struct {
	ensureClsact func(netlink.Link) error
	attachFilter func(netlink.Link, uint32, int, string, uint16, uint16) (*netlink.BpfFilter, error)
	detachFilter func(*netlink.BpfFilter) error
}

func updateTCInterfaceAttachmentWithOps(
	linkByName func(string) (netlink.Link, error),
	backend *commonEBPF.TCBackend,
	attachment *tcInterfaceAttachment,
	role tcInterfaceRole,
	sharedSourceMACPolicy bool,
	priority uint16,
	ops tcInterfaceAttachmentOps,
) error {
	link, err := linkByName(attachment.interfaceName)
	if err != nil {
		return err
	}
	if link.Attrs().Index != attachment.interfaceIndex {
		return E.New("TC eBPF interface ", attachment.interfaceName, " changed while updating")
	}
	if role.shared && sharedSourceMACPolicy && attachment.framing != commonEBPF.TCLinkFramingEthernet {
		return E.New("shared source MAC policy requires Ethernet framing on interface ", link.Attrs().Name)
	}
	if attachment.attachmentType == "tcx" {
		return updateTCXInterfaceAttachment(link, backend, attachment, role, priority)
	}
	if attachment.localLink != nil || attachment.sharedLink != nil {
		return E.New("TC eBPF interface has an inconsistent attachment type")
	}
	if err = ops.ensureClsact(link); err != nil {
		return E.Cause(err, "ensure TC clsact on interface ", attachment.interfaceName)
	}
	attachment.attachmentType = "clsact"
	addedLocal := false
	addedLocalICMP := false
	addedShared := false
	addedSharedICMP := false
	rollbackAdded := func(startErr error) error {
		var rollbackErr error
		if addedSharedICMP {
			rollbackErr = E.Errors(rollbackErr, detachTCFilterOwnedWith(&attachment.sharedICMPFilter, ops.detachFilter))
		}
		if addedShared {
			rollbackErr = E.Errors(rollbackErr, detachTCFilterOwnedWith(&attachment.sharedFilter, ops.detachFilter))
		}
		if addedLocalICMP {
			rollbackErr = E.Errors(rollbackErr, detachTCFilterOwnedWith(&attachment.localICMPFilter, ops.detachFilter))
		}
		if addedLocal {
			rollbackErr = E.Errors(rollbackErr, detachTCFilterOwnedWith(&attachment.localFilter, ops.detachFilter))
		}
		return E.Errors(startErr, rollbackErr)
	}
	if role.local && attachment.localFilter == nil {
		attachment.localFilter, err = attachment.attachSlotFilter(
			link,
			tcFilterRoleLocal,
			rawTCBackend(backend).LocalEgressProgramFD(attachment.framing),
			priority,
			ops.attachFilter,
		)
		if err != nil {
			return E.Cause(err, "attach TC local egress filter on interface ", attachment.interfaceName)
		}
		addedLocal = true
	}
	if role.local && backend.ICMPEchoReplyEnabled() && attachment.localICMPFilter == nil {
		attachment.localICMPFilter, err = attachment.attachSlotFilter(
			link,
			tcFilterRoleLocalICMP,
			rawTCBackend(backend).ICMPEchoLocalReplyProgramFD(attachment.framing),
			priority,
			ops.attachFilter,
		)
		if err != nil {
			return rollbackAdded(E.Cause(err, "attach icmp_echo_reply local reply filter on interface ", attachment.interfaceName))
		}
		addedLocalICMP = true
	}
	if role.shared && attachment.sharedFilter == nil {
		attachment.sharedFilter, err = attachment.attachSlotFilter(
			link,
			tcFilterRoleShared,
			rawTCBackend(backend).SharedIngressProgramFD(attachment.framing),
			priority,
			ops.attachFilter,
		)
		if err != nil {
			return rollbackAdded(E.Cause(err, "attach TC shared ingress filter on interface ", attachment.interfaceName))
		}
		addedShared = true
	}
	if role.shared && backend.ICMPEchoReplyEnabled() && attachment.sharedICMPFilter == nil {
		attachment.sharedICMPFilter, err = attachment.attachSlotFilter(
			link,
			tcFilterRoleSharedICMP,
			rawTCBackend(backend).ICMPEchoSharedReplyProgramFD(attachment.framing),
			priority,
			ops.attachFilter,
		)
		if err != nil {
			return rollbackAdded(E.Cause(err, "attach icmp_echo_reply shared reply filter on interface ", attachment.interfaceName))
		}
		addedSharedICMP = true
	}
	if !role.shared {
		if err = detachTCFilterOwnedWith(&attachment.sharedICMPFilter, ops.detachFilter); err != nil {
			return rollbackAdded(E.Cause(err, "detach icmp_echo_reply shared reply filter from interface ", attachment.interfaceName))
		}
		if err = detachTCFilterOwnedWith(&attachment.sharedFilter, ops.detachFilter); err != nil {
			return rollbackAdded(E.Cause(err, "detach TC shared ingress filter from interface ", attachment.interfaceName))
		}
	}
	if !role.local {
		if err = detachTCFilterOwnedWith(&attachment.localICMPFilter, ops.detachFilter); err != nil {
			return rollbackAdded(E.Cause(err, "detach icmp_echo_reply local reply filter from interface ", attachment.interfaceName))
		}
		if err = detachTCFilterOwnedWith(&attachment.localFilter, ops.detachFilter); err != nil {
			return rollbackAdded(E.Cause(err, "detach TC local egress filter from interface ", attachment.interfaceName))
		}
	}
	attachment.role = role
	return nil
}

// updateTCXInterfaceAttachment reconciles a TCX attachment toward role.
// There is deliberately no role == attachment.role fast return here: the
// hasLocal/hasShared computation transitionTCXInterfaceRole receives below
// folds icmp_echo_reply link health into an unchanged role's own "is this role
// actually fully attached" state specifically so a health-check-driven
// repair (role never changes, only a link silently went missing) reaches
// transitionTCXInterfaceRole's attach/detach logic instead of being told
// there is nothing to do before that logic ever sees the gap.
func updateTCXInterfaceAttachment(
	linkDevice netlink.Link,
	backend *commonEBPF.TCBackend,
	attachment *tcInterfaceAttachment,
	role tcInterfaceRole,
	priority uint16,
) error {
	attach := func(local bool) error {
		program := rawTCBackend(backend).SharedIngressProgram(attachment.framing)
		attachType := CiliumEBPF.AttachTCXIngress
		if local {
			program = rawTCBackend(backend).LocalEgressProgram(attachment.framing)
			attachType = CiliumEBPF.AttachTCXEgress
		}
		if program == nil {
			if local {
				return E.New("TC eBPF local program is unavailable")
			}
			return E.New("TC eBPF shared program is unavailable")
		}
		attached := attachment.sharedLink
		if local {
			attached = attachment.localLink
		}
		added := false
		if attached == nil {
			var err error
			attached, err = coreAttachTCXOrdered(linkDevice.Attrs().Index, attachType, program, priority)
			if err != nil {
				return err
			}
			added = true
			if local {
				attachment.localLink = attached
			} else {
				attachment.sharedLink = attached
			}
		}
		if backend.ICMPEchoReplyEnabled() {
			icmpExisting := attachment.sharedICMPLink
			if local {
				icmpExisting = attachment.localICMPLink
			}
			if icmpExisting != nil {
				return nil
			}
			icmpProgram := rawTCBackend(backend).ICMPEchoSharedReplyProgram(attachment.framing)
			if local {
				icmpProgram = rawTCBackend(backend).ICMPEchoLocalReplyProgram(attachment.framing)
			}
			if icmpProgram == nil {
				startErr := E.New("icmp_echo_reply shared reply program is unavailable")
				if local {
					startErr = E.New("icmp_echo_reply local reply program is unavailable")
				}
				if added {
					return E.Errors(startErr, closeTCXRoleLink(attachment, local))
				}
				return startErr
			}
			icmpAttached, err := coreAttachTCXOrdered(linkDevice.Attrs().Index, attachType, icmpProgram, priority)
			if err != nil {
				if added {
					return E.Errors(err, closeTCXRoleLink(attachment, local))
				}
				return err
			}
			if local {
				attachment.localICMPLink = icmpAttached
			} else {
				attachment.sharedICMPLink = icmpAttached
			}
		}
		return nil
	}
	detach := func(local bool) error {
		if local {
			if err := closeOwned(&attachment.localICMPLink); err != nil {
				return err
			}
			return closeTCXRoleLink(attachment, true)
		}
		if err := closeOwned(&attachment.sharedICMPLink); err != nil {
			return err
		}
		return closeTCXRoleLink(attachment, false)
	}
	if err := transitionTCXInterfaceRole(
		attachment.role,
		role,
		attachment.localLink != nil && (!backend.ICMPEchoReplyEnabled() || attachment.localICMPLink != nil),
		attachment.sharedLink != nil && (!backend.ICMPEchoReplyEnabled() || attachment.sharedICMPLink != nil),
		attach,
		detach,
	); err != nil {
		return E.Cause(err, "update TCX eBPF interface ", attachment.interfaceName)
	}
	attachment.role = role
	return nil
}

// transitionTCXInterfaceRole installs desired links before removing obsolete
// links. This keeps at least one interception direction active throughout a
// role change and rolls back links created by a failed update.
//
// It reconciles the attachment's actual link state (hasLocal/hasShared)
// toward desired, attaching or detaching only what the two disagree on — or,
// when the role itself is unchanged but hasLocal/hasShared says a role's
// link is missing anyway (the caller folds icmp_echo_reply link health into
// these two booleans specifically for this), repairing just that gap. There
// is deliberately no current == desired fast return before that: the four
// branches below already no-op on their own when hasLocal/hasShared already
// match what desired implies, so the only thing an early return before them
// could add is skipping a repair a caller asked for by passing
// hasLocal/hasShared false despite an unchanged role.
func transitionTCXInterfaceRole(
	current tcInterfaceRole,
	desired tcInterfaceRole,
	hasLocal bool,
	hasShared bool,
	attach func(local bool) error,
	detach func(local bool) error,
) error {
	created := make([]bool, 0, 2)
	rollback := func(startErr error) error {
		var rollbackErr error
		for index := len(created) - 1; index >= 0; index-- {
			rollbackErr = E.Errors(rollbackErr, detach(created[index]))
		}
		return E.Errors(startErr, rollbackErr)
	}
	if desired.local && !hasLocal {
		if err := attach(true); err != nil {
			return E.Cause(err, "attach TCX local egress")
		}
		hasLocal = true
		created = append(created, true)
	}
	if desired.shared && !hasShared {
		if err := attach(false); err != nil {
			return rollback(E.Cause(err, "attach TCX shared ingress"))
		}
		hasShared = true
		created = append(created, false)
	}
	if !desired.shared && hasShared {
		if err := detach(false); err != nil {
			return rollback(E.Cause(err, "detach TCX shared ingress"))
		}
		hasShared = false
	}
	if !desired.local && hasLocal {
		if err := detach(true); err != nil {
			return rollback(E.Cause(err, "detach TCX local egress"))
		}
	}
	return nil
}

func (a *tcInterfaceAttachment) resetAttachment() error {
	if a == nil {
		return nil
	}
	closeErr := E.Errors(a.closeFilters(), a.closeLinks())
	if closeErr == nil {
		a.attachmentType = ""
	}
	return closeErr
}

func restoreTCInterfaceAttachment(
	linkByName func(string) (netlink.Link, error),
	backend *commonEBPF.TCBackend,
	attachment *tcInterfaceAttachment,
	role tcInterfaceRole,
	sharedSourceMACPolicy bool,
	priority uint16,
) error {
	if attachment == nil {
		return nil
	}
	return updateTCInterfaceAttachment(linkByName, backend, attachment, role, sharedSourceMACPolicy, priority)
}
