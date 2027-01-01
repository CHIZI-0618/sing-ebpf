//go:build with_ebpf && (linux || android)

package runtime

import (
	"errors"
	"io"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

func attachTCInterfaceWithLock(
	linkByName func(string) (netlink.Link, error),
	backend *commonEBPF.TCBackend,
	interfaceName string,
	state tcAttachmentState,
	sharedSourceMACPolicy bool,
	priority uint16,
	interfaceLock io.Closer,
	lockOwned bool,
) (*tcInterfaceAttachment, error) {
	attachment := &tcInterfaceAttachment{
		selection:     commonEBPF.BackendSelection{Requested: "tcx", Probed: "unknown", Stage: "attach"},
		interfaceName: interfaceName, interfaceIndex: state.index,
		framing: state.framing, role: state.role, slot: tcLockSlot(interfaceLock),
		lock: interfaceLock, lockOwned: lockOwned,
	}
	cleanup := func(startErr error) (*tcInterfaceAttachment, error) {
		closeErr := attachment.Close()
		if !attachment.IsClosed() {
			return attachment, E.Errors(startErr, closeErr)
		}
		return nil, E.Errors(startErr, closeErr)
	}
	link, err := linkByName(interfaceName)
	if err != nil {
		return cleanup(err)
	}
	if link.Attrs().Index != state.index {
		return cleanup(E.New("TC eBPF interface ", interfaceName, " changed while attaching"))
	}
	framing := state.framing
	if state.role.shared && sharedSourceMACPolicy && framing != commonEBPF.TCLinkFramingEthernet {
		return cleanup(E.New("shared source MAC policy requires Ethernet framing on interface ", interfaceName))
	}
	if attachment.lock == nil {
		return nil, E.New("TC eBPF interface lock is unavailable")
	}
	// TCX keeps the priority contract through the ordered attach: sing-ebpf
	// programs on one hook run in ascending priority order.
	if tcxSupport.Load() != tcxSupportUnavailable {
		tcxAttachment, tcxErr := attachTCXInterface(link, backend, attachment, priority)
		if tcxErr == nil && tcxAttachment {
			tcxSupport.Store(tcxSupportAvailable)
			attachment.attachmentType = "tcx"
			attachment.selection.Verify("tcx", "attach")
			return attachment, nil
		}
		if attachment.hasAttachedResources() {
			return cleanup(tcxErr)
		}
		if tcxErr != nil {
			attachment.selection.Reject("tcx", "attach", "tcx_attach_unavailable", tcxErr)
		}
		if tcxUnsupportedError(tcxErr) {
			tcxSupport.CompareAndSwap(tcxSupportUnknown, tcxSupportUnavailable)
		}
	}
	if err = ensureTCClsact(link); err != nil {
		return cleanup(E.Cause(err, "ensure TC clsact on interface ", interfaceName))
	}
	attachment.attachmentType = "clsact"
	attachment.selection.Verify("clsact", "attach")
	if state.role.local {
		attachment.localFilter, err = attachment.attachSlotFilter(
			link,
			tcFilterRoleLocal,
			rawTCBackend(backend).LocalEgressProgramFD(framing),
			priority,
			attachTCFilter,
		)
		if err != nil {
			return cleanup(E.Cause(err, "attach TC local egress filter on interface ", interfaceName))
		}
		if backend.ICMPEchoReplyEnabled() {
			attachment.localICMPFilter, err = attachment.attachSlotFilter(
				link,
				tcFilterRoleLocalICMP,
				rawTCBackend(backend).ICMPEchoLocalReplyProgramFD(framing),
				priority,
				attachTCFilter,
			)
			if err != nil {
				return cleanup(E.Cause(err, "attach icmp_echo_reply local reply filter on interface ", interfaceName))
			}
		}
	}
	if state.role.shared {
		attachment.sharedFilter, err = attachment.attachSlotFilter(
			link,
			tcFilterRoleShared,
			rawTCBackend(backend).SharedIngressProgramFD(framing),
			priority,
			attachTCFilter,
		)
		if err != nil {
			return cleanup(E.Cause(err, "attach TC shared ingress filter on interface ", interfaceName))
		}
		if backend.ICMPEchoReplyEnabled() {
			attachment.sharedICMPFilter, err = attachment.attachSlotFilter(
				link,
				tcFilterRoleSharedICMP,
				rawTCBackend(backend).ICMPEchoSharedReplyProgramFD(framing),
				priority,
				attachTCFilter,
			)
			if err != nil {
				return cleanup(E.Cause(err, "attach icmp_echo_reply shared reply filter on interface ", interfaceName))
			}
		}
	}
	return attachment, nil
}

// attachSlotFilter adds the clsact filter of role under this attachment's slot.
func (a *tcInterfaceAttachment) attachSlotFilter(
	link netlink.Link,
	role tcFilterRole,
	programFD int,
	priority uint16,
	attachFilter func(netlink.Link, uint32, int, string, uint16, uint16) (*netlink.BpfFilter, error),
) (*netlink.BpfFilter, error) {
	identity := tcSlotFilter(a.slot, 0, role)
	return attachFilter(link, identity.parent, programFD, identity.name, identity.handle, priority)
}

func tcxUnsupportedError(err error) bool {
	return err != nil && (errors.Is(err, CiliumEBPF.ErrNotSupported) ||
		errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.EINVAL))
}

func attachTCXInterface(linkDevice netlink.Link, backend *commonEBPF.TCBackend, attachment *tcInterfaceAttachment, priority uint16) (bool, error) {
	closeLinks := func(err error) (bool, error) {
		return false, E.Errors(err, attachment.closeLinks())
	}
	icmpEchoReplyEnabled := backend.ICMPEchoReplyEnabled()
	pairs := []struct {
		enabled     bool
		role        string
		attachType  CiliumEBPF.AttachType
		program     *CiliumEBPF.Program
		icmpProgram *CiliumEBPF.Program
		mainLink    *link.Link
		icmpLink    *tcxAttachedLink
	}{
		{attachment.role.local, "local", CiliumEBPF.AttachTCXEgress,
			rawTCBackend(backend).LocalEgressProgram(attachment.framing), rawTCBackend(backend).ICMPEchoLocalReplyProgram(attachment.framing),
			&attachment.localLink, &attachment.localICMPLink},
		{attachment.role.shared, "shared", CiliumEBPF.AttachTCXIngress,
			rawTCBackend(backend).SharedIngressProgram(attachment.framing), rawTCBackend(backend).ICMPEchoSharedReplyProgram(attachment.framing),
			&attachment.sharedLink, &attachment.sharedICMPLink},
	}
	for _, pair := range pairs {
		if !pair.enabled {
			continue
		}
		mainLink, icmpLink, err := attachTCXProgramPair(
			linkDevice.Attrs().Index, pair.attachType, pair.program, pair.icmpProgram, icmpEchoReplyEnabled, pair.role, priority,
		)
		if err != nil {
			return closeLinks(err)
		}
		*pair.mainLink = mainLink
		*pair.icmpLink = icmpLink
	}
	return true, nil
}

func attachTCXProgramPair(
	interfaceIndex int,
	attachType CiliumEBPF.AttachType,
	program *CiliumEBPF.Program,
	icmpProgram *CiliumEBPF.Program,
	icmpEnabled bool,
	role string,
	priority uint16,
) (link.Link, link.Link, error) {
	if program == nil {
		return nil, nil, E.New("TC eBPF ", role, " program is unavailable")
	}
	mainLink, err := coreAttachTCXOrdered(interfaceIndex, attachType, program, priority)
	if err != nil {
		return nil, nil, err
	}
	if !icmpEnabled {
		return mainLink, nil, nil
	}
	if icmpProgram == nil {
		return nil, nil, E.Errors(E.New("icmp_echo_reply ", role, " reply program is unavailable"), mainLink.Close())
	}
	icmpLink, err := coreAttachTCXOrdered(interfaceIndex, attachType, icmpProgram, priority)
	if err != nil {
		return nil, nil, E.Errors(err, mainLink.Close())
	}
	return mainLink, icmpLink, nil
}
