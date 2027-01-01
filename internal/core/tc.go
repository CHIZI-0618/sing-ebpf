//go:build with_ebpf && (linux || android)

package core

import (
	"net/netip"
	"sync"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"

	CiliumEBPF "github.com/cilium/ebpf"
)

const (
	tcProgramLocalEgressEthernet = iota
	tcProgramLocalEgressRawIP
	tcProgramSharedIngressEthernet
	tcProgramSharedIngressRawIP
	tcProgramDeliveryIngress
	tcProgramDeliveryIngressSKLookup
	tcProgramUDPSKLookup
	tcProgramIsolatedReturn
	tcProgramCount
)

const (
	// Assignment maps hold active local/shared flow state. Keep enough headroom
	// for bursts without reserving the oversized legacy Linux default on every
	// device. Platform-specific compact capacity is selected by sing-box.
	tcAssignmentCapacity        = 32768
	CompactTCAssignmentCapacity = 8192
	// TCPolicyPortCapacity bounds the expanded per-protocol destination-port
	// policy maps. Keep this public so integrations can reject oversized
	// port ranges before backend creation reports a low-level map error.
	TCPolicyPortCapacity = 4096
)

const (
	tcStatSocketLookupFailure uint32 = iota
	tcStatSKAssignFailure
	tcStatAssignmentUpdateFailure
	tcStatLocalFragmentPass
	tcStatSharedFragmentPass
	tcStatReturnUpdateFailure
	tcStatReturnConflict
	tcStatReturnFlowMissing
	tcStatReturnGenerationMismatch
	tcStatReturnFragmentMissing
	tcStatReturnFragmentExpired
	tcStatCount
)

// TCStats contains counters collected on native TC error and fragment pass
// paths. Values are cumulative for the lifetime of the backend and are summed
// across CPUs.
type TCStats struct {
	SocketLookupFailures     uint64
	SKAssignFailures         uint64
	AssignmentUpdateFailures uint64
	LocalFragmentPasses      uint64
	SharedFragmentPasses     uint64
	ReturnUpdateFailures     uint64
	ReturnConflicts          uint64
	ReturnFlowMissing        uint64
	ReturnGenerationMismatch uint64
	ReturnFragmentMissing    uint64
	ReturnFragmentExpired    uint64
	// ReturnLookupFailures is the compatibility aggregate of all classified
	// return lookup failures above.
	ReturnLookupFailures uint64
}

// DefaultTCRoutingMark is used only by standalone backend tests and callers
// that do not install policy routing. The TC data plane selects a free mark
// before enabling the backend.
const DefaultTCRoutingMark uint32 = 1 << 29

const (
	tcFlagIPv4 = 1 << iota
	tcFlagLocalIPv6
	tcFlagTCP
	tcFlagUDP
)

const tcFlagSharedIPv6 = 1 << 18
const tcFlagBypassMark = 1 << 19
const (
	tcFlagLocalBypassPort  = 1 << 20
	tcFlagSharedBypassPort = 1 << 21
	tcFlagSharedBypassIPv4 = 1 << 22
	tcFlagSharedBypassIPv6 = 1 << 23
	tcFlagPrivateLookup    = 1 << 24
)

const (
	tcListenerTCP4 = iota
	tcListenerTCP6
	tcListenerUDP4
	tcListenerUDP6
)

const tcListenerTCPCount = 2

const (
	TCPathShared   = 1
	TCPathDelivery = 2
)

type TCConfig struct {
	ListenerPort      uint16
	EnableLocal       bool
	EnableShared      bool
	EnableIPv4        bool
	EnableLocalIPv6   bool
	EnableSharedIPv6  bool
	EnableTCP         bool
	EnableUDP         bool
	DeliveryInterface uint32
	Policy            CompiledPolicy
	// BypassMarks bypass local egress packets when (skb mark & Mask) == Mark.
	// This is an advanced opt-in policy and does not affect shared traffic.
	BypassMarks []MarkMatch
	// FilterNetns limits local egress interception to sockets in NetnsCookie.
	// A zero cookie uses the namespace of the calling thread during preparation.
	FilterNetns        bool
	NetnsCookie        uint64
	netnsCookie        uint64
	RoutingMark        uint32
	SelfBypassMap      *CiliumEBPF.Map
	SelfBypassStorage  *CiliumEBPF.Map
	TrackProcess       bool
	AssignmentCapacity uint32
	// NetworkGeneration identifies the current network incarnation. Zero uses
	// the initial generation for callers that do not track handovers.
	NetworkGeneration uint32
	// ICMPEchoReply loads the independent icmp_echo_reply object (see
	// tc_icmp_echo_reply.go) and attaches it wherever this TC data plane already
	// attaches local or shared filters. Left false, prepareTC never touches
	// that object, and this backend requires nothing beyond what it already
	// requires today.
	ICMPEchoReply bool
}

type PortRange struct {
	Start uint16
	End   uint16
}

type tcPortKey struct {
	Protocol uint8
	Reserved uint8
	Port     uint16
}

type tcControl struct {
	Enabled           uint32
	Flags             uint32
	DeliveryInterface uint32
	RoutingMark       uint32
	ListenerPort      uint16
	ReservedPolicy    uint16
	NetworkGeneration uint32
	DeliveryMAC       MACAddress
	Reserved          uint16
}

type tcBypassPolicy struct {
	Count uint32
	Marks [MaxBypassMarks]MarkMatch
}

type tcRuntime struct {
	maps        map[string]*CiliumEBPF.Map
	mapMetadata map[string]mapMetadata
	programs    []*CiliumEBPF.Program
}

// close releases the native TC object owned by this runtime. An externally
// supplied self-bypass map is removed from the object set first so the caller
// keeps ownership of that map while all generated resources are closed here.
func (r *tcRuntime) close(externalSelfMap, externalSelfStorage bool) error {
	if r == nil {
		return nil
	}
	if externalSelfMap {
		delete(r.maps, "tc_self_sockets")
	}
	if externalSelfStorage {
		delete(r.maps, "tc_self_storage")
	}
	err := closeObjectResources(r.programs, r.maps)
	r.programs = nil
	r.maps = nil
	return err
}

type TCBackend struct {
	selections          BackendSelections
	sharedRedirect      BackendSelection
	access              sync.RWMutex
	health              backendHealth
	runtime             *tcRuntime
	tcpListenerMap      bool
	tcpListenerEnabled  [2]bool
	udpEnabled          bool
	udpListenerMap      bool
	udpListenerEnabled  [2]bool
	programsExposed     bool
	control             tcControl
	controlMapFD        int
	bypassPolicy        tcBypassPolicy
	bypassPolicyMap     *CiliumEBPF.Map
	bypassPolicyPending bool
	flowStore           tcFlowStore
	selfMapExternal     bool
	selfStorageExternal bool
	selfStorageActive   bool
	selfStorageFallback string
	bypassIPv4          []netip.Prefix
	bypassIPv6          []netip.Prefix
	sharedBypassIPv4    []netip.Prefix
	sharedBypassIPv6    []netip.Prefix
	hostIPv4            [][4]byte
	hostIPv6            [][16]byte
	// icmpEchoReply is nil unless TCConfig.ICMPEchoReply was set; see
	// tc_icmp_echo_reply.go. It is a standalone backend (ICMPEchoReplyBackend) rather
	// than fields inline here because shared.data_plane: packet_rewrite hosts
	// the same native object with no TCBackend of its own to hold it in.
	icmpEchoReply *ICMPEchoReplyBackend
	// tcpListenerModes records, per listener family, whether the registered
	// listener is in the SOCKMAP or is found by port because it is MPTCP.
	tcpListenerModes    [tcListenerTCPCount]uint8
	udpListenerModes    [2]uint8
	udpSKLookupFallback string
}

func (b *TCBackend) SetRoutingMark(mark uint32) error {
	if mark == 0 {
		return E.New("invalid TC eBPF routing mark")
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.requireUsableLocked(); err != nil {
		return err
	}
	previous := b.control.RoutingMark
	b.control.RoutingMark = mark
	if err := b.updateControlLocked(); err != nil {
		b.control.RoutingMark = previous
		return err
	}
	return nil
}

func tcFlags(config TCConfig, policy CompiledPolicy) uint32 {
	return policyVector{
		EnableTCP:           config.EnableTCP,
		EnableUDP:           config.EnableUDP,
		EnableIPv4:          config.EnableIPv4,
		EnableLocalIPv6:     config.EnableLocalIPv6,
		EnableSharedIPv6:    config.EnableSharedIPv6,
		UIDPolicy:           len(policy.uidEntries) > 0 || policy.uidDefaultBypass,
		UIDDefaultBypass:    policy.uidDefaultBypass,
		SharedDefaultBypass: policy.sharedDefaultBypass,
		LocalBypassPort:     len(policy.localBypassPortEntries) > 0,
		SharedBypassPort:    len(policy.sharedBypassPortEntries) > 0,
		ForceInterceptIPv4:  (len(policy.localForce.ipv4)+len(policy.sharedForce.ipv4) > 0),
		ForceInterceptIPv6:  (len(policy.localForce.ipv6)+len(policy.sharedForce.ipv6) > 0),
		IncludeSource:       len(policy.includeSource.ipv4)+len(policy.includeSource.ipv6) > 0,
		ExcludeSource:       len(policy.excludeSource.ipv4)+len(policy.excludeSource.ipv6) > 0,
		IncludeSourceMAC:    len(policy.includeSourceMAC) > 0,
		ExcludeSourceMAC:    len(policy.excludeSourceMAC) > 0,
	}.tcFlags()
}

func (b *TCBackend) requireUsableLocked() error {
	return b.health.requireUsable(b.runtime != nil)
}

// RequiresRebuild reports whether a previous operation's internal rollback
// itself failed, leaving this backend's maps and control flags no longer
// agreeing with each other and with no known-good state left to compute the
// next incremental update from -- invalidateLocked already disabled the
// data path when this happened. Every operation on it fails from then on,
// so a caller retrying one can stop instead of repeating work that cannot
// succeed. Mirrors SharedPacketRewriteBackend.RequiresRebuild.
func (b *TCBackend) RequiresRebuild() bool {
	if b == nil {
		return false
	}
	b.access.RLock()
	defer b.access.RUnlock()
	return b.health.rebuildRequired != nil
}

func (b *TCBackend) IsClosed() bool {
	if b == nil {
		return true
	}
	b.access.RLock()
	defer b.access.RUnlock()
	return b.runtime == nil
}

// invalidateLocked marks the backend unusable after a policy update failed and
// its rollback failed too. The policy maps and the control flags that gate them
// no longer agree and there is no longer a known-good state to compute the next
// incremental update from, so the data path is switched off and every later
// operation is refused until the backend is rebuilt. This mirrors
// SharedPacketRewriteBackend.invalidateLocked.
func (b *TCBackend) invalidateLocked(operation string, cause error) error {
	rebuildRequired := b.health.invalidate("TC", operation)
	b.control.Enabled = 0
	disableErr := b.updateControlLocked()
	if disableErr != nil {
		disableErr = E.Cause(disableErr, "disable unusable TC backend")
	}
	return E.Errors(cause, disableErr, rebuildRequired)
}

func (b *TCBackend) updateControlLocked() error {
	key := uint32(0)
	if b.bypassPolicyPending {
		if err := b.bypassPolicyMap.Put(key, b.bypassPolicy); err != nil {
			return eBPFOperationError("update TC eBPF bypass mark policy", err)
		}
		b.bypassPolicyPending = false
	}
	if err := updateMap(b.controlMapFD, unsafe.Pointer(&key), unsafe.Pointer(&b.control)); err != nil {
		return eBPFOperationError("update TC eBPF control", err)
	}
	return nil
}

func (b *TCBackend) Enable() error {
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.requireUsableLocked(); err != nil {
		return err
	}
	previousEnabled := b.control.Enabled
	b.control.Enabled = 1
	if err := b.updateControlLocked(); err != nil {
		b.control.Enabled = previousEnabled
		return err
	}
	return nil
}

func (b *TCBackend) Disable() error {
	b.access.Lock()
	defer b.access.Unlock()
	if b.runtime == nil {
		return nil
	}
	previousEnabled := b.control.Enabled
	b.control.Enabled = 0
	if err := b.updateControlLocked(); err != nil {
		b.control.Enabled = previousEnabled
		return err
	}
	return nil
}

func (b *TCBackend) SetDeliveryInterface(interfaceIndex uint32, hardwareAddress MACAddress) error {
	return b.SetDeliveryTarget(interfaceIndex, hardwareAddress, false, false)
}

// SetDeliveryTarget publishes the forwarding mode with the pair it was verified on.
func (b *TCBackend) SetDeliveryTarget(interfaceIndex uint32, hardwareAddress MACAddress, peer, privateLookup bool) error {
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.requireUsableLocked(); err != nil {
		return err
	}
	if interfaceIndex&tcDeliveryPeer != 0 {
		return E.New("invalid TC delivery interface index")
	}
	previous := b.control
	if peer {
		if interfaceIndex == 0 || !peerProgramLoaded(b.sharedRedirect) {
			return E.New("TC peer redirection is unavailable")
		}
		interfaceIndex |= tcDeliveryPeer
	}
	b.control.Flags &^= tcFlagPrivateLookup
	if privateLookup && b.control.Flags&tcFlagUDP != 0 {
		b.control.Flags |= tcFlagPrivateLookup
	}
	b.control.DeliveryInterface = interfaceIndex
	b.control.DeliveryMAC = hardwareAddress
	if err := b.updateControlLocked(); err != nil {
		b.control = previous
		return err
	}
	return nil
}

// SetNetworkGeneration advances the network incarnation used by the TC
// packet path. Existing assignments and return routes remain in their maps
// for bounded asynchronous reclamation, but are no longer eligible for lookup.
func (b *TCBackend) SetNetworkGeneration(generation uint32) error {
	generation = normalizeNetworkGeneration(generation)
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.requireUsableLocked(); err != nil {
		return err
	}
	previous := b.control.NetworkGeneration
	b.control.NetworkGeneration = generation
	if err := b.updateControlLocked(); err != nil {
		b.control.NetworkGeneration = previous
		return err
	}
	return nil
}

// UsesSelfBypassStorage reports the path selected by the representative TC
// object load, not merely preliminary map/helper availability.
func (b *TCBackend) UsesSelfBypassStorage() bool {
	return b != nil && b.selfStorageActive
}

func (b *TCBackend) SelfBypassStorageFallbackReason() string {
	if b == nil {
		return ""
	}
	return b.selfStorageFallback
}

// Stats reads the native TC error counters on demand. It performs one map
// lookup per counter and never runs from a background worker or timer.
func (b *TCBackend) Stats() (TCStats, error) {
	if b == nil {
		return TCStats{}, errBackendClosed
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil {
		return TCStats{}, errBackendClosed
	}
	statsMap := b.runtime.maps["tc_stats"]
	if statsMap == nil {
		return TCStats{}, errBackendClosed
	}
	read := func(index uint32) (uint64, error) {
		var perCPU []uint64
		if err := statsMap.Lookup(&index, &perCPU); err != nil {
			return 0, err
		}
		var total uint64
		for _, value := range perCPU {
			total += value
		}
		return total, nil
	}
	var stats TCStats
	var err error
	if stats.SocketLookupFailures, err = read(tcStatSocketLookupFailure); err != nil {
		return TCStats{}, err
	}
	if stats.SKAssignFailures, err = read(tcStatSKAssignFailure); err != nil {
		return TCStats{}, err
	}
	if stats.AssignmentUpdateFailures, err = read(tcStatAssignmentUpdateFailure); err != nil {
		return TCStats{}, err
	}
	if stats.LocalFragmentPasses, err = read(tcStatLocalFragmentPass); err != nil {
		return TCStats{}, err
	}
	if stats.SharedFragmentPasses, err = read(tcStatSharedFragmentPass); err != nil {
		return TCStats{}, err
	}
	if stats.ReturnUpdateFailures, err = read(tcStatReturnUpdateFailure); err != nil {
		return TCStats{}, err
	}
	if stats.ReturnConflicts, err = read(tcStatReturnConflict); err != nil {
		return TCStats{}, err
	}
	if stats.ReturnFlowMissing, err = read(tcStatReturnFlowMissing); err != nil {
		return TCStats{}, err
	}
	if stats.ReturnGenerationMismatch, err = read(tcStatReturnGenerationMismatch); err != nil {
		return TCStats{}, err
	}
	if stats.ReturnFragmentMissing, err = read(tcStatReturnFragmentMissing); err != nil {
		return TCStats{}, err
	}
	if stats.ReturnFragmentExpired, err = read(tcStatReturnFragmentExpired); err != nil {
		return TCStats{}, err
	}
	stats.ReturnLookupFailures = stats.ReturnFlowMissing + stats.ReturnGenerationMismatch + stats.ReturnFragmentMissing + stats.ReturnFragmentExpired
	return stats, nil
}

func (b *TCBackend) Close() error {
	if b == nil {
		return nil
	}
	// Keep the same order used by SweepFlows: assignment traversal, backend
	// lifetime, then return-route references. This prevents a sweep waiting for
	// the backend lock while Close clears the sweep state or closes its maps.
	b.flowStore.assignment.sweepAccess.Lock()
	defer b.flowStore.assignment.sweepAccess.Unlock()
	b.access.Lock()
	defer b.access.Unlock()
	b.flowStore.returns.access.Lock()
	defer b.flowStore.returns.access.Unlock()
	if b.runtime == nil {
		return nil
	}
	b.control.Enabled = 0
	_ = b.updateControlLocked()
	closeErr := b.runtime.close(b.selfMapExternal, b.selfStorageExternal)
	closeErr = E.Errors(closeErr, b.icmpEchoReply.Close())
	b.icmpEchoReply = nil
	b.runtime = nil
	b.controlMapFD = -1
	b.flowStore.reset()
	b.selfMapExternal = false
	b.bypassIPv4 = nil
	b.bypassIPv6 = nil
	b.sharedBypassIPv4 = nil
	b.sharedBypassIPv6 = nil
	b.hostIPv4 = nil
	b.hostIPv6 = nil
	return closeErr
}
