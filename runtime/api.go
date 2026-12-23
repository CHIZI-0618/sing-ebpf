//go:build with_ebpf && (linux || android)

package runtime

import (
	"net/netip"

	core "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	// DefaultTCPriority is used when a runtime config leaves Priority unset.
	// Priority orders the runtimes that share an interface hook: lower values
	// run first, as clsact filter priorities and, through the ordered attach,
	// TCX programs do. Runtimes with equal priorities have no defined order.
	DefaultTCPriority uint16 = 1
	defaultTCPriority        = DefaultTCPriority
)

// AvailableLocalTCInterface returns the current local TC target, treating a
// missing interface as a transient no-target state.
func AvailableLocalTCInterface(enabled bool, interfaceName string) (string, error) {
	if !enabled || interfaceName == "" {
		return "", nil
	}
	_, err := netlink.LinkByName(interfaceName)
	if err != nil && tcLinkNotFound(err) {
		return "", nil
	}
	if err != nil {
		return "", E.Cause(err, "find local TC eBPF interface ", interfaceName)
	}
	return interfaceName, nil
}

// TCRuntime is the complete TC socket-assignment resource lifetime.
type TCRuntime interface {
	Backend() *core.TCBackend
	TCDiagnostics() core.TCDiagnostics
	RuntimeResources() core.RuntimeResources
	Reconcile(localInterface string, sharedInterfaces []string, hostAddresses []netip.Addr) error
	HealthCheck(localInterface string, sharedInterfaces []string, hostAddresses []netip.Addr) (bool, error)
	RepairInfrastructure() (bool, error)
	AttachmentStateChanged(localInterface string, sharedInterfaces []string) (bool, error)
	AttachmentDiagnostics() []core.AttachmentInfo
	UpdateHostAddresses(hostAddresses []netip.Addr) error
	SetNetworkGeneration(generation uint32) error
	Disable() error
	IsClosed() bool
	Close() error
}

// RuntimeResources includes the actual caller-owned native hooks and private
// lookup object in addition to the backend's shared resources.
func (d *tcDataPlane) RuntimeResources() (resources core.RuntimeResources) {
	d.access.Lock()
	defer d.access.Unlock()
	if d.backend == nil {
		return
	}
	resources = d.backend.RuntimeResources()
	if d.delivery != nil {
		extra := rawTCBackend(d.backend).DeliveryResources(d.delivery.netkitPrograms, d.delivery.privateLookup)
		resources.Programs = append(resources.Programs, extra.Programs...)
		resources.Maps = append(resources.Maps, extra.Maps...)
		resources.Error = E.Errors(resources.Error, extra.Error)
	}
	return
}

// SetNetworkGeneration revokes private-entry gates before replacing the pair.
// Legacy tuple-validated delivery requires no pair replacement.
func (d *tcDataPlane) SetNetworkGeneration(generation uint32) error {
	d.access.Lock()
	if d.backend == nil || d.closing {
		d.access.Unlock()
		return E.New("TC eBPF data plane is closed")
	}
	err := d.backend.SetNetworkGeneration(generation)
	rebuild := err == nil && d.delivery != nil && d.delivery.privateLookup != nil &&
		d.delivery.privateGeneration != rawTCBackend(d.backend).NetworkGeneration()
	d.access.Unlock()
	if err != nil || !rebuild {
		return err
	}
	_, err = d.repairInfrastructure()
	return err
}

// TCRuntimeConfig contains only mechanism-level startup state.
type TCRuntimeConfig struct {
	// Namespace remains caller-owned and must outlive the runtime and listeners.
	Namespace             *TCNamespace
	Backend               *core.TCBackend
	IPv6Enabled           bool
	LocalInterface        string
	SharedInterfaces      []string
	HostAddresses         []netip.Addr
	SharedSourceMACPolicy bool
	Priority              uint16
}

// NewTCRuntime starts and returns one complete TC resource owner. If startup
// and its rollback both fail, runtime is non-nil and the caller must retain it
// and retry Close. On an ordinary startup failure runtime is nil.
func NewTCRuntime(config TCRuntimeConfig) (TCRuntime, error) {
	if config.Backend == nil {
		return nil, E.New("TC eBPF backend is required")
	}
	if config.Priority == 0 {
		config.Priority = DefaultTCPriority
	}
	return startTCDataPlane(
		config.Backend,
		config.IPv6Enabled,
		config.LocalInterface,
		config.SharedInterfaces,
		config.HostAddresses,
		config.SharedSourceMACPolicy,
		config.Priority,
		config.Namespace,
	)
}

// NewUnstartedTCRuntime transfers a prepared backend into a runtime owner so
// startup cleanup follows the same retryable lifetime as a started runtime.
// A nil backend produces an already-closed owner.
func NewUnstartedTCRuntime(backend *core.TCBackend) TCRuntime {
	return &tcDataPlane{backend: backend}
}

func (d *tcDataPlane) Backend() *core.TCBackend {
	if d == nil {
		return nil
	}
	d.access.Lock()
	defer d.access.Unlock()
	return d.backend
}

// TCDiagnostics returns the effective attachment and delivery state without
// exposing links, filters, maps, or file descriptors. It is intentionally a
// request-driven snapshot; no map or netlink scan is performed here.
func (d *tcDataPlane) TCDiagnostics() core.TCDiagnostics {
	if d == nil {
		return core.TCDiagnostics{}
	}
	d.access.Lock()
	defer d.access.Unlock()
	info := core.TCNetworkInfo{}
	if d.namespace != nil {
		info.Namespace = d.namespace.Path()
	}
	if d.delivery != nil {
		info.DeliveryInterface = d.delivery.deliveryName
		if d.delivery.delivery != nil && d.delivery.delivery.Attrs() != nil {
			info.DeliveryInterfaceIndex = d.delivery.delivery.Attrs().Index
		}
	}
	if d.routing != nil {
		info.RoutingMark = d.routing.mark
		info.RoutingTable = d.routing.table
		info.RoutingPriority = d.routing.priority
		info.RoutingSlot = d.routing.slot
	}
	mode := ""
	for _, attachment := range d.attachments {
		if attachment.attachmentType == "" {
			continue
		}
		if mode == "" {
			mode = attachment.attachmentType
		} else if mode != attachment.attachmentType {
			mode = "mixed"
		}
	}
	listenerLookupMode := ""
	udpListenerLookupMode := ""
	udpListenerLookupFallback := ""
	requiresRebuild := false
	selections := make(core.BackendSelections)
	if d.backend != nil {
		selections, listenerLookupMode, udpListenerLookupMode, requiresRebuild = d.backend.SelectionSnapshot()
		if selections == nil {
			selections = make(core.BackendSelections)
		}
	}
	if d.delivery != nil {
		udpListenerLookupMode = d.delivery.udpLookupMode
		udpListenerLookupFallback = d.delivery.udpLookupFallback
		selections["delivery_link"] = d.delivery.deliverySelection.Snapshot()
		selections["delivery_hook"] = d.delivery.hookSelection.Snapshot()
		for _, attachment := range d.attachments {
			if !attachment.role.shared {
				continue
			}
			if attachment.framing == core.TCLinkFramingEthernet {
				selections["shared_redirect"] = d.delivery.sharedRedirect.Snapshot()
				break
			}
			selections["shared_redirect"] = ordinaryRedirect("interface_classification")
		}
		if udpListenerLookupMode != "" {
			selection := selections["udp_sk_lookup"]
			selection.Verify(udpListenerLookupMode, "attach")
			selection.FallbackReason = udpListenerLookupFallback
			if d.delivery.udpLookupSelection != nil {
				selection = d.delivery.udpLookupSelection.Snapshot()
			}
			selections["udp_delivery"] = selection
		}
	}
	// The optional object may be loaded but not attached. Only udp_delivery
	// describes the live dispatch path; keep the object's evidence in that state.
	delete(selections, "udp_sk_lookup")
	return core.TCDiagnostics{
		Selections:                selections,
		NetworkInfo:               info,
		ListenerLookupMode:        listenerLookupMode,
		UDPListenerLookupMode:     udpListenerLookupMode,
		UDPListenerLookupFallback: udpListenerLookupFallback,
		AttachmentMode:            mode,
		AttachmentCount:           len(d.attachments),
		RetiredAttachmentCount:    len(d.retiredAttachments),
		RetiredDeliveryCount:      len(d.retiredDeliveries),
		Priority:                  d.priority,
		RequiresRebuild:           requiresRebuild,
	}
}

func (d *tcDataPlane) Reconcile(localInterface string, sharedInterfaces []string, hostAddresses []netip.Addr) error {
	return d.reconcile(localInterface, sharedInterfaces, hostAddresses)
}

func (d *tcDataPlane) HealthCheck(localInterface string, sharedInterfaces []string, hostAddresses []netip.Addr) (bool, error) {
	return d.healthCheck(localInterface, sharedInterfaces, hostAddresses)
}

func (d *tcDataPlane) RepairInfrastructure() (bool, error) {
	return d.repairInfrastructure()
}

func (d *tcDataPlane) AttachmentStateChanged(localInterface string, sharedInterfaces []string) (bool, error) {
	return d.attachmentStateChanged(localInterface, sharedInterfaces)
}

func (d *tcDataPlane) AttachmentDiagnostics() []core.AttachmentInfo {
	return d.attachmentDiagnostics()
}

func (d *tcDataPlane) UpdateHostAddresses(hostAddresses []netip.Addr) error {
	return d.updateHostAddresses(hostAddresses)
}

func (d *tcDataPlane) Disable() error { return d.disable() }

var _ TCRuntime = (*tcDataPlane)(nil)

// SharedPacketRewriteRuntime is the complete shared packet-rewrite resource
// lifetime. Retry scheduling remains an application concern.
type SharedPacketRewriteRuntime interface {
	Backend() *core.SharedPacketRewriteBackend
	Reconcile(interfaceNames []string, hostAddresses []netip.Addr) error
	HealthCheck(interfaceNames []string, hostAddresses []netip.Addr) (bool, error)
	State() SharedPacketRewriteState
	AttachmentDiagnostics() []core.AttachmentInfo
	IsClosed() bool
	Close() error
}

// SharedPacketRewriteState is a coherent, allocation-free lifetime snapshot.
// Enabled describes interception; Closed describes the owner lifetime. A
// runtime waiting for its first interface is neither enabled nor closed.
type SharedPacketRewriteState struct {
	Enabled         bool
	Closed          bool
	BackendClosed   bool
	RequiresRebuild bool
}

// SharedPacketRewriteHooks are the only application actions requested by the
// shared runtime. PurgeUserspaceFlow, Ready, and WarnFlowPurge are delivered
// after the runtime lock is released and may call back into the runtime.
// PrepareBackend is a synchronous factory used by the locked reconciliation
// transaction; it must not call back into the runtime and transfers ownership
// of a successful result to it.
type SharedPacketRewriteHooks struct {
	PrepareBackend     func() (*core.SharedPacketRewriteBackend, error)
	PurgeUserspaceFlow func()
	Ready              func([]string)
	WarnFlowPurge      func(interfaceName string, err error)
}

type SharedPacketRewriteRuntimeConfig struct {
	Hooks    SharedPacketRewriteHooks
	Priority uint16
}

// NewSharedPacketRewriteRuntime creates a runtime that may initially wait with
// no backend until one of its configured interfaces appears. A zero Priority
// selects DefaultTCPriority.
func NewSharedPacketRewriteRuntime(config SharedPacketRewriteRuntimeConfig) SharedPacketRewriteRuntime {
	if config.Priority == 0 {
		config.Priority = DefaultTCPriority
	}
	return newSharedRewriteDataPlane(config.Hooks, config.Priority)
}

func (d *sharedRewriteDataPlane) Backend() *core.SharedPacketRewriteBackend {
	if d == nil {
		return nil
	}
	d.access.Lock()
	defer d.access.Unlock()
	return d.backend
}

func (d *sharedRewriteDataPlane) Reconcile(interfaceNames []string, hostAddresses []netip.Addr) error {
	return d.reconcile(interfaceNames, hostAddresses)
}

func (d *sharedRewriteDataPlane) HealthCheck(interfaceNames []string, hostAddresses []netip.Addr) (bool, error) {
	return d.healthCheck(interfaceNames, hostAddresses)
}

func (d *sharedRewriteDataPlane) AttachmentDiagnostics() []core.AttachmentInfo {
	return d.attachmentDiagnostics()
}

func (d *sharedRewriteDataPlane) IsClosed() bool {
	if d == nil {
		return true
	}
	d.access.Lock()
	defer d.access.Unlock()
	return d.closed
}

func (d *sharedRewriteDataPlane) State() SharedPacketRewriteState {
	if d == nil {
		return SharedPacketRewriteState{Closed: true, BackendClosed: true}
	}
	d.access.Lock()
	defer d.access.Unlock()
	backendClosed, requiresRebuild := d.backendStateLocked()
	return SharedPacketRewriteState{
		Enabled:         d.enabled,
		Closed:          d.closed,
		BackendClosed:   d.closed || backendClosed,
		RequiresRebuild: requiresRebuild,
	}
}

var _ SharedPacketRewriteRuntime = (*sharedRewriteDataPlane)(nil)
