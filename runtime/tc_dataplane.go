//go:build with_ebpf && (linux || android)

package runtime

import (
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	tcLocalFilterHandle           = 0x5344
	tcSharedFilterHandle          = 0x5345
	tcDeliveryFilterHandle        = 0x5346
	tcLocalICMPReplyFilterHandle  = 0x5347
	tcSharedICMPReplyFilterHandle = 0x5348
)

var tcVethSequence atomic.Uint32
var tcxSupport atomic.Int32

const (
	tcxSupportUnknown int32 = iota
	tcxSupportAvailable
	tcxSupportUnavailable = -1
)

// A failed Close can leave a link pending while reconcile keeps discovering
// new replacements. Bound the retained references so a permanently failing
// kernel cleanup cannot grow memory and file-descriptor usage without limit.
const maxRetiredTCResources = 16

type tcInterfaceRole struct {
	local  bool
	shared bool
}

func (r tcInterfaceRole) String() string {
	if r.local && r.shared {
		return "local+shared"
	}
	if r.shared {
		return "shared"
	}
	return "local"
}

// tcxLinkInfo is the subset of cilium/ebpf's link.Link that tcxLinkAttached
// actually calls. Narrower than link.Link so the same health-check helper
// also accepts tcxAttachedLink below.
type tcxLinkInfo interface {
	Info() (*link.Info, error)
}

// tcxAttachedLink is the subset of link.Link the icmp_echo_reply TCX link fields
// use: closing it, and inspecting whether it is still live. Narrower than
// link.Link (which cannot be implemented outside cilium/ebpf, so a test
// double could never satisfy it anyway) so a test double only needs these
// two methods.
type tcxAttachedLink interface {
	io.Closer
	tcxLinkInfo
}

type tcInterfaceAttachment struct {
	selection      commonEBPF.BackendSelection
	interfaceName  string
	interfaceIndex int
	framing        commonEBPF.TCLinkFraming
	role           tcInterfaceRole
	// slot is the interface instance slot lock holds. It keys this runtime's
	// clsact filter names and handles on the interface.
	slot           int
	lock           io.Closer
	lockOwned      bool
	closing        bool
	localFilter    *netlink.BpfFilter
	sharedFilter   *netlink.BpfFilter
	localLink      link.Link
	sharedLink     link.Link
	attachmentType string
	// localICMPFilter/sharedICMPFilter/localICMPLink/sharedICMPLink are the
	// icmp_echo_reply reply filters, attached alongside localFilter/sharedFilter
	// under the same role and only when backend.ICMPEchoReplyEnabled(); nil
	// whenever that feature is off, the same as every other field here is nil
	// whenever its own role/attachment-type does not apply.
	localICMPFilter  *netlink.BpfFilter
	sharedICMPFilter *netlink.BpfFilter
	localICMPLink    tcxAttachedLink
	sharedICMPLink   tcxAttachedLink
	// detachFilter is nil in production; tests inject detach failures per owner.
	detachFilter func(*netlink.BpfFilter) error
}

type tcDeliveryLink struct {
	deliverySelection  commonEBPF.BackendSelection
	sharedRedirect     commonEBPF.BackendSelection
	hookSelection      commonEBPF.BackendSelection
	deliveryHook       link.Link
	returnHook         link.Link
	netkitPrograms     []*CiliumEBPF.Program
	privateLookup      *CiliumEBPF.Collection
	privateLookupLink  link.Link
	privateGeneration  uint32
	reservedHeadroom   bool
	udpLookupSelection *commonEBPF.BackendSelection
	namespace          *TCNamespace
	returnFilter       *netlink.BpfFilter
	udpLookupLink      link.Link
	udpLookupMode      string
	udpLookupFallback  string
	enableIPv6         bool
	replyMTU           int
	redirectName       string
	deliveryName       string
	redirect           netlink.Link
	delivery           netlink.Link
	filter             *netlink.BpfFilter
	// deliveryMAC is the private end's address programmed into the backend
	// as every redirected frame's destination.
	deliveryMAC commonEBPF.MACAddress
}

type tcDataPlane struct {
	namespace             *TCNamespace
	enableIPv6            bool
	replyMTU              int
	access                sync.Mutex
	backend               *commonEBPF.TCBackend
	routing               *tcPolicyRouting
	delivery              *tcDeliveryLink
	attachments           []*tcInterfaceAttachment
	retiredAttachments    []*tcInterfaceAttachment
	retiredDeliveries     []*tcDeliveryLink
	closing               bool
	localInterface        string
	sharedInterfaces      []string
	hostAddresses         []netip.Addr
	sharedSourceMACPolicy bool
	priority              uint16
	// hooks is nil in production. Tests set it to reconcile against synthetic
	// interfaces, which is the only way to reach the ordering between releasing
	// an attachment and taking the interface lock of the one that replaced it.
	hooks *tcDataPlaneHooks
}

func (d *tcDataPlane) retainRetiredAttachment(attachment *tcInterfaceAttachment) {
	if d == nil || attachment == nil || attachment.IsClosed() {
		return
	}
	if len(d.retiredAttachments) >= maxRetiredTCResources {
		d.retiredAttachments = append(d.retiredAttachments[:0], d.retiredAttachments[1:]...)
	}
	d.retiredAttachments = append(d.retiredAttachments, attachment)
}

func (d *tcDataPlane) retainRetiredDelivery(delivery *tcDeliveryLink) {
	if d == nil || delivery == nil || delivery.IsClosed() {
		return
	}
	if len(d.retiredDeliveries) >= maxRetiredTCResources {
		d.retiredDeliveries = append(d.retiredDeliveries[:0], d.retiredDeliveries[1:]...)
	}
	d.retiredDeliveries = append(d.retiredDeliveries, delivery)
}

type tcDataPlaneHooks struct {
	linkByName func(string) (netlink.Link, error)
	// attach returns any owner whose cleanup failed alongside the error.
	attach func(
		interfaceName string,
		state tcAttachmentState,
		lock io.Closer,
		lockOwned bool,
	) (*tcInterfaceAttachment, error)
}

func (d *tcDataPlane) linkByName() func(string) (netlink.Link, error) {
	if d.hooks != nil && d.hooks.linkByName != nil {
		return d.hooks.linkByName
	}
	return netlink.LinkByName
}

func (d *tcDataPlane) attachInterface(
	interfaceName string,
	state tcAttachmentState,
	lock io.Closer,
	lockOwned bool,
) (*tcInterfaceAttachment, error) {
	if d.hooks != nil && d.hooks.attach != nil {
		return d.hooks.attach(interfaceName, state, lock, lockOwned)
	}
	return attachTCInterfaceWithLock(
		d.linkByName(),
		d.backend,
		interfaceName,
		state,
		d.sharedSourceMACPolicy,
		d.priority,
		lock,
		lockOwned,
	)
}

func startTCDataPlane(
	backend *commonEBPF.TCBackend,
	enableIPv6 bool,
	localInterface string,
	sharedInterfaces []string,
	hostAddresses []netip.Addr,
	sharedSourceMACPolicy bool,
	priority uint16,
	namespace *TCNamespace,
) (*tcDataPlane, error) {
	dataPlane := &tcDataPlane{backend: backend, sharedSourceMACPolicy: sharedSourceMACPolicy, priority: priority}
	dataPlane.namespace = namespace
	dataPlane.enableIPv6 = enableIPv6
	cleanup := func(startErr error) (*tcDataPlane, error) {
		closeErr := dataPlane.Close()
		if !dataPlane.IsClosed() {
			return dataPlane, E.Errors(startErr, closeErr)
		}
		return nil, E.Errors(startErr, closeErr)
	}
	if namespace == nil {
		return cleanup(E.New("socket assignment requires a private listener namespace"))
	}
	if dataPlane.namespace != nil {
		var err error
		dataPlane.replyMTU, err = dataPlane.isolatedReplyMTU(localInterface, sharedInterfaces)
		if err != nil {
			return cleanup(err)
		}
	}
	err := dataPlane.inNamespace(func() error {
		var err error
		dataPlane.routing, err = startTCPolicyRouting(enableIPv6)
		return err
	})
	if err != nil {
		return cleanup(err)
	}
	if err = backend.SetRoutingMark(dataPlane.routing.mark); err != nil {
		return cleanup(E.Cause(err, "set TC eBPF routing mark"))
	}
	{
		delivery, err := dataPlane.createIsolatedTCDeliveryLink()
		dataPlane.delivery = delivery
		if err != nil {
			return cleanup(err)
		}
	}
	attachments, err := dataPlane.attachTCInterfaces(localInterface, sharedInterfaces)
	dataPlane.attachments = attachments
	if err != nil {
		return cleanup(err)
	}
	dataPlane.localInterface = localInterface
	dataPlane.sharedInterfaces = slices.Clone(sharedInterfaces)
	if err = backend.UpdateHostAddresses(hostAddresses); err != nil {
		return cleanup(err)
	}
	dataPlane.hostAddresses = slices.Clone(hostAddresses)
	return dataPlane, nil
}

func (d *tcDataPlane) attachTCInterfaces(
	localInterface string,
	sharedInterfaces []string,
) ([]*tcInterfaceAttachment, error) {
	roles := make(map[string]tcInterfaceRole, len(sharedInterfaces)+1)
	if localInterface != "" {
		roles[localInterface] = tcInterfaceRole{local: true}
	}
	for _, interfaceName := range sharedInterfaces {
		role := roles[interfaceName]
		role.shared = true
		roles[interfaceName] = role
	}
	names := make([]string, 0, len(roles))
	for interfaceName := range roles {
		names = append(names, interfaceName)
	}
	// reconcile walks its interfaces in this order too. Iterating the map
	// directly would leave it to chance which interfaces are already attached
	// when a later one fails, which is the situation the cleanup below covers.
	slices.Sort(names)
	attachments := make([]*tcInterfaceAttachment, 0, len(names))
	linkByName := d.linkByName()
	// Return unfinished owners even on failure, so startup cleanup can retry
	// without dropping their filters or releasing their interface locks early.
	cleanup := func(startErr error) ([]*tcInterfaceAttachment, error) {
		closeErr := closeTCInterfaceAttachments(attachments)
		return openTCAttachments(attachments), E.Errors(startErr, closeErr)
	}
	for _, interfaceName := range names {
		role := roles[interfaceName]
		link, err := linkByName(interfaceName)
		if err != nil && role.shared && !role.local && tcLinkNotFound(err) {
			continue
		}
		if err != nil {
			return cleanup(E.Cause(err, "find TC eBPF interface ", interfaceName))
		}
		attachment, err := d.lockAndAttachInterface(interfaceName, link, role)
		if attachment != nil {
			attachments = append(attachments, attachment)
		}
		if err != nil {
			return cleanup(E.Cause(err, "attach TC eBPF interface ", interfaceName))
		}
	}
	return attachments, nil
}

// lockAndAttachInterface takes the interface lock and attaches through the same
// seam reconcile uses, so both paths agree on who owns the lock when the attach
// fails.
func (d *tcDataPlane) lockAndAttachInterface(
	interfaceName string,
	link netlink.Link,
	role tcInterfaceRole,
) (*tcInterfaceAttachment, error) {
	framing, err := tcLinkFraming(link)
	if err != nil {
		return nil, err
	}
	interfaceLock, err := acquireTCInterfaceLock(interfaceName, link.Attrs().Index)
	if err != nil {
		return nil, err
	}
	return d.attachInterface(
		interfaceName,
		tcAttachmentState{index: link.Attrs().Index, framing: framing, role: role},
		interfaceLock,
		true,
	)
}

func (d *tcDataPlane) deliveryName() string {
	if d == nil || d.delivery == nil {
		return ""
	}
	return d.delivery.deliveryName
}

func closeTCInterfaceAttachments(attachments []*tcInterfaceAttachment) error {
	var closeErr error
	for _, attachment := range slices.Backward(attachments) {
		closeErr = E.Errors(closeErr, attachment.Close())
	}
	return closeErr
}

// attachmentDiagnostics returns the structured attachment snapshot.
func (d *tcDataPlane) attachmentDiagnostics() []commonEBPF.AttachmentInfo {
	if d == nil {
		return nil
	}
	d.access.Lock()
	defer d.access.Unlock()
	diagnostics := make([]commonEBPF.AttachmentInfo, 0, len(d.attachments))
	for _, attachment := range d.attachments {
		icmpEchoReply := attachment.localICMPFilter != nil || attachment.sharedICMPFilter != nil ||
			attachment.localICMPLink != nil || attachment.sharedICMPLink != nil
		diagnostics = append(diagnostics, commonEBPF.AttachmentInfo{
			InterfaceName:  attachment.interfaceName,
			InterfaceIndex: attachment.interfaceIndex,
			Role:           attachment.role.String(),
			Framing:        attachment.framing.String(),
			Selections: commonEBPF.BackendSelections{
				"attachment": attachment.selection.Snapshot(),
				"framing":    {Requested: "auto", Probed: "unknown", Verified: true, Selected: attachment.framing.String(), Stage: "interface_classification"},
			},
			Mechanism:     attachment.attachmentType,
			ICMPEchoReply: icmpEchoReply,
			Slot:          attachment.slot,
		})
		if attachment.role.shared && d.delivery != nil {
			redirect := ordinaryRedirect("interface_classification")
			if attachment.framing == commonEBPF.TCLinkFramingEthernet {
				redirect = d.delivery.sharedRedirect.Snapshot()
			}
			diagnostics[len(diagnostics)-1].Selections["shared_redirect"] = redirect
		}
	}
	slices.SortFunc(diagnostics, func(a, b commonEBPF.AttachmentInfo) int {
		return strings.Compare(a.InterfaceName, b.InterfaceName)
	})
	return diagnostics
}

func (d *tcDataPlane) attachmentDescriptions() []string {
	if d == nil {
		return nil
	}
	d.access.Lock()
	defer d.access.Unlock()
	descriptions := make([]string, 0, len(d.attachments))
	for _, attachment := range d.attachments {
		descriptions = append(
			descriptions,
			attachment.interfaceName+"("+attachment.role.String()+","+attachment.framing.String()+","+attachment.attachmentType+")",
		)
	}
	slices.Sort(descriptions)
	return descriptions
}

func (d *tcDataPlane) disable() error {
	if d == nil {
		return nil
	}
	d.access.Lock()
	defer d.access.Unlock()
	if d.backend == nil {
		return nil
	}
	return d.backend.Disable()
}
