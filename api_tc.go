//go:build with_ebpf && (linux || android)

package singebpf

import (
	"errors"
	"net/netip"
	"time"

	core "github.com/CHIZI-0618/sing-ebpf/internal/core"
)

type TCConfig struct {
	// TCP and UDP preserve their tuples in a required private listener namespace.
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
	// This advanced policy has no effect on shared traffic.
	BypassMarks []MarkMatch
	// FilterNetns limits local interception to sockets in NetnsCookie. If the
	// cookie is zero, PrepareTC uses the caller's current network namespace.
	FilterNetns        bool
	NetnsCookie        uint64
	RoutingMark        uint32
	SelfBypass         *SelfBypass
	TrackProcess       bool
	ICMPEchoReply      bool
	AssignmentCapacity uint32
	NetworkGeneration  uint32
}

type TCBackend struct {
	core.TCBackendHandle
}

// PrepareTC loads the assignment backend without attaching interface hooks.
// Close it unless ownership is transferred to a TC runtime.
func PrepareTC(config TCConfig) (*TCBackend, error) {
	backend, err := core.PrepareTCWithSelfBypass(core.TCConfig{
		ListenerPort:       config.ListenerPort,
		EnableLocal:        config.EnableLocal,
		EnableShared:       config.EnableShared,
		EnableIPv4:         config.EnableIPv4,
		EnableLocalIPv6:    config.EnableLocalIPv6,
		EnableSharedIPv6:   config.EnableSharedIPv6,
		EnableTCP:          config.EnableTCP,
		EnableUDP:          config.EnableUDP,
		DeliveryInterface:  config.DeliveryInterface,
		Policy:             config.Policy,
		BypassMarks:        config.BypassMarks,
		FilterNetns:        config.FilterNetns,
		NetnsCookie:        config.NetnsCookie,
		RoutingMark:        config.RoutingMark,
		TrackProcess:       config.TrackProcess,
		ICMPEchoReply:      config.ICMPEchoReply,
		AssignmentCapacity: config.AssignmentCapacity,
		NetworkGeneration:  config.NetworkGeneration,
	}, config.SelfBypass)
	if err != nil {
		return nil, err
	}
	return wrapTCBackend(backend), nil
}

func wrapTCBackend(backend *core.TCBackend) *TCBackend {
	if backend == nil {
		return nil
	}
	return &TCBackend{TCBackendHandle: core.NewTCBackendHandle(backend)}
}

func (b *TCBackend) RegisterTCPListener(ipv6 bool, fd int) error {
	return core.UnwrapTCBackend(b).RegisterTCPListener(ipv6, fd)
}

// SelectionSnapshot samples backend selections, listener modes and rebuild
// state together. The data plane adds attachment and routing information.
func (b *TCBackend) SelectionSnapshot() TCDiagnostics {
	return core.UnwrapTCBackend(b).SelectionSnapshot()
}

func (b *TCBackend) RegisterUDPListener(ipv6 bool, fd int) error {
	return core.UnwrapTCBackend(b).RegisterUDPListener(ipv6, fd)
}

// AcceptTCP consumes setup metadata when supported and pins the reply route.
// Release the handle once after closing the connection. On error close the
// connection without retrying the accept.
func (b *TCBackend) AcceptTCP(source, destination netip.AddrPort) (TCAssignment, TCReturnHandle, error) {
	return core.UnwrapTCBackend(b).AcceptTCP(source, destination)
}

// LookupUDPAssignment reads the published assignment without retiring it.
func (b *TCBackend) LookupUDPAssignment(source, destination netip.AddrPort, interfaceIndex uint32) (TCAssignment, error) {
	return core.UnwrapTCBackend(b).LookupUDPAssignment(source, destination, interfaceIndex)
}

// AcquireUDPReturnRoute pins the route for a new or changed binding. Pass
// the network generation from LookupUDPAssignment. Release the handle once.
func (b *TCBackend) AcquireUDPReturnRoute(source, destination netip.AddrPort, networkGeneration uint32) (TCReturnHandle, error) {
	return core.UnwrapTCBackend(b).AcquireUDPReturnRoute(source, destination, networkGeneration)
}

// AcquireReplyRoute pins an alternate UDP reply source on a retained route.
func (b *TCBackend) AcquireReplyRoute(original TCReturnHandle, source netip.AddrPort) (TCReturnHandle, error) {
	return core.UnwrapTCBackend(b).AcquireReplyRoute(original, source)
}

// ReleaseUDPAssignmentIfMatch marks just this publication for delayed cleanup.
func (b *TCBackend) ReleaseUDPAssignmentIfMatch(source, destination netip.AddrPort, interfaceIndex uint32, expected TCAssignment) (bool, error) {
	return core.UnwrapTCBackend(b).ReleaseUDPAssignmentIfMatch(source, destination, interfaceIndex, expected)
}

func (b *TCBackend) SweepFlows(maxIdle time.Duration, fallbackBudget uint32) (TCFlowSweepResult, error) {
	return core.UnwrapTCBackend(b).SweepFlows(maxIdle, fallbackBudget)
}

func (b *TCBackend) Stats() (TCStats, error) {
	return core.UnwrapTCBackend(b).Stats()
}

func (b *TCBackend) SetDeliveryInterface(interfaceIndex uint32, hardwareAddress MACAddress) error {
	return core.UnwrapTCBackend(b).SetDeliveryInterface(interfaceIndex, hardwareAddress)
}

func (b *TCBackend) SetNetworkGeneration(generation uint32) error {
	return core.UnwrapTCBackend(b).SetNetworkGeneration(generation)
}

func (b *TCBackend) SetRoutingMark(mark uint32) error {
	return core.UnwrapTCBackend(b).SetRoutingMark(mark)
}

func (b *TCBackend) Enable() error { return core.UnwrapTCBackend(b).Enable() }
func (b *TCBackend) Disable() error {
	backend := core.UnwrapTCBackend(b)
	if backend == nil {
		return nil
	}
	return backend.Disable()
}
func (b *TCBackend) UpdateHostAddresses(addresses []netip.Addr) error {
	return core.UnwrapTCBackend(b).UpdateHostAddresses(addresses)
}

// UpdateLocalDestinationDecisions applies final destination actions to the
// local TC path. The backend accepts only pass entries for this mutable map;
// intercept decisions remain part of the immutable startup policy.
func (b *TCBackend) UpdateLocalDestinationDecisions(decisions []CIDRDecision) (bool, error) {
	backend := core.UnwrapTCBackend(b)
	if backend == nil {
		return false, errors.New("uninitialized TC eBPF backend")
	}
	return backend.UpdateLocalDestinationDecisions(decisions)
}

// UpdateSharedDestinationDecisions applies final destination actions to the
// shared TC path.
func (b *TCBackend) UpdateSharedDestinationDecisions(decisions []CIDRDecision) (bool, error) {
	backend := core.UnwrapTCBackend(b)
	if backend == nil {
		return false, errors.New("uninitialized TC eBPF backend")
	}
	return backend.UpdateSharedDestinationDecisions(decisions)
}
func (b *TCBackend) UDPListenerLookupMode() string {
	return core.UnwrapTCBackend(b).UDPListenerLookupMode()
}
func (b *TCBackend) RequiresRebuild() bool {
	return b != nil && core.UnwrapTCBackend(b).RequiresRebuild()
}
func (b *TCBackend) IsClosed() bool {
	return b == nil || core.UnwrapTCBackend(b).IsClosed()
}
func (b *TCBackend) ICMPEchoReplyEnabled() bool {
	return b != nil && core.UnwrapTCBackend(b).ICMPEchoReplyEnabled()
}
func (b *TCBackend) ICMPEchoReplyCount() (uint64, error) {
	return core.UnwrapTCBackend(b).ICMPEchoReplyCount()
}
func (b *TCBackend) ICMPEchoPassThroughCount() (uint64, error) {
	return core.UnwrapTCBackend(b).ICMPEchoPassThroughCount()
}
func (b *TCBackend) ICMPEchoRewriteFailureCount() (uint64, error) {
	return core.UnwrapTCBackend(b).ICMPEchoRewriteFailureCount()
}
func (b *TCBackend) Close() error {
	if b == nil {
		return nil
	}
	backend := core.UnwrapTCBackend(b)
	if backend == nil {
		return nil
	}
	return backend.Close()
}
