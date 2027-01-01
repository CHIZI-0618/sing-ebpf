//go:build with_ebpf && (linux || android)

package singebpf

import (
	"errors"
	"net"
	"net/netip"
	"time"

	core "github.com/CHIZI-0618/sing-ebpf/internal/core"
)

type SharedPacketRewriteBackend struct {
	core.SharedPacketRewriteBackendHandle
}

func (b *SharedPacketRewriteBackend) Selections() BackendSelections {
	return core.UnwrapSharedPacketRewriteBackend(b).Selections()
}

// PrepareSharedPacketRewrite prepares a disabled rewrite backend. A successful
// runtime factory transfers close ownership to the shared rewrite runtime.
func PrepareSharedPacketRewrite(config SharedPacketRewriteConfig) (*SharedPacketRewriteBackend, error) {
	backend, err := core.PrepareSharedPacketRewrite(config)
	if err != nil {
		return nil, err
	}
	return wrapSharedPacketRewriteBackend(backend), nil
}

func wrapSharedPacketRewriteBackend(backend *core.SharedPacketRewriteBackend) *SharedPacketRewriteBackend {
	if backend == nil {
		return nil
	}
	return &SharedPacketRewriteBackend{SharedPacketRewriteBackendHandle: core.NewSharedPacketRewriteBackendHandle(backend)}
}

func (b *SharedPacketRewriteBackend) Enable() error {
	return core.UnwrapSharedPacketRewriteBackend(b).Enable()
}
func (b *SharedPacketRewriteBackend) Disable() error {
	backend := core.UnwrapSharedPacketRewriteBackend(b)
	if backend == nil {
		return nil
	}
	return backend.Disable()
}
func (b *SharedPacketRewriteBackend) LookupFlow(protocol uint8, client, tokenDestination netip.AddrPort) (OriginalDestination, *SharedPacketRewriteFlowHandle, error) {
	return core.UnwrapSharedPacketRewriteBackend(b).LookupFlow(protocol, client, tokenDestination)
}
func (b *SharedPacketRewriteBackend) ReserveUDPReplyFlow(base *SharedPacketRewriteFlowHandle, destination netip.AddrPort, sourceMAC net.HardwareAddr) (netip.Addr, *SharedPacketRewriteFlowHandle, error) {
	return core.UnwrapSharedPacketRewriteBackend(b).ReserveUDPReplyFlow(base, destination, sourceMAC)
}
func (b *SharedPacketRewriteBackend) ReleaseFlow(flow *SharedPacketRewriteFlowHandle) error {
	return core.UnwrapSharedPacketRewriteBackend(b).ReleaseFlow(flow)
}
func (b *SharedPacketRewriteBackend) FlowWake() <-chan struct{} {
	return core.UnwrapSharedPacketRewriteBackend(b).FlowWake()
}
func (b *SharedPacketRewriteBackend) NextFlowReleaseDelay(now time.Time) (time.Duration, bool) {
	return core.UnwrapSharedPacketRewriteBackend(b).NextFlowReleaseDelay(now)
}
func (b *SharedPacketRewriteBackend) FlushReleasedFlows(now time.Time, budget uint32) (uint32, error) {
	return core.UnwrapSharedPacketRewriteBackend(b).FlushReleasedFlows(now, budget)
}
func (b *SharedPacketRewriteBackend) SweepOrphanedFlows(maxIdle time.Duration, fallbackBudget uint32) (SharedPacketRewriteSweepResult, error) {
	return core.UnwrapSharedPacketRewriteBackend(b).SweepOrphanedFlows(maxIdle, fallbackBudget)
}
func (b *SharedPacketRewriteBackend) PurgeInterfaceFlows(interfaceIndex uint32, budget uint32) (uint32, bool, error) {
	return core.UnwrapSharedPacketRewriteBackend(b).PurgeInterfaceFlows(interfaceIndex, budget)
}
func (b *SharedPacketRewriteBackend) MapCapacity() SharedPacketRewriteMapCapacity {
	return core.UnwrapSharedPacketRewriteBackend(b).MapCapacity()
}
func (b *SharedPacketRewriteBackend) KnownFlowUsage() MapUsage {
	return core.UnwrapSharedPacketRewriteBackend(b).KnownFlowUsage()
}
func (b *SharedPacketRewriteBackend) RequestMaintenance() {
	core.UnwrapSharedPacketRewriteBackend(b).RequestMaintenance()
}
func (b *SharedPacketRewriteBackend) UpdateHostAddresses(addresses []netip.Addr) error {
	return core.UnwrapSharedPacketRewriteBackend(b).UpdateHostAddresses(addresses)
}

// UpdateDestinationDecisions applies final destination actions to the shared
// packet-rewrite path.
func (b *SharedPacketRewriteBackend) UpdateDestinationDecisions(decisions []CIDRDecision) (bool, error) {
	backend := core.UnwrapSharedPacketRewriteBackend(b)
	if backend == nil {
		return false, errors.New("uninitialized shared packet-rewrite eBPF backend")
	}
	return backend.UpdateDestinationDecisions(decisions)
}
func (b *SharedPacketRewriteBackend) BypassCIDRCount() (int, int) {
	return core.UnwrapSharedPacketRewriteBackend(b).BypassCIDRCount()
}
func (b *SharedPacketRewriteBackend) TokenReservationFailures() (uint64, error) {
	return core.UnwrapSharedPacketRewriteBackend(b).TokenReservationFailures()
}
func (b *SharedPacketRewriteBackend) RewriteFailures() (uint64, error) {
	return core.UnwrapSharedPacketRewriteBackend(b).RewriteFailures()
}
func (b *SharedPacketRewriteBackend) IngressFragmentPasses() (uint64, error) {
	return core.UnwrapSharedPacketRewriteBackend(b).IngressFragmentPasses()
}
func (b *SharedPacketRewriteBackend) EgressFragmentPasses() (uint64, error) {
	return core.UnwrapSharedPacketRewriteBackend(b).EgressFragmentPasses()
}
func (b *SharedPacketRewriteBackend) ICMPEchoReplyEnabled() bool {
	return b != nil && core.UnwrapSharedPacketRewriteBackend(b).ICMPEchoReplyEnabled()
}
func (b *SharedPacketRewriteBackend) ICMPEchoReplyCount() (uint64, error) {
	return core.UnwrapSharedPacketRewriteBackend(b).ICMPEchoReplyCount()
}
func (b *SharedPacketRewriteBackend) ICMPEchoPassThroughCount() (uint64, error) {
	return core.UnwrapSharedPacketRewriteBackend(b).ICMPEchoPassThroughCount()
}
func (b *SharedPacketRewriteBackend) ICMPEchoRewriteFailureCount() (uint64, error) {
	return core.UnwrapSharedPacketRewriteBackend(b).ICMPEchoRewriteFailureCount()
}
func (b *SharedPacketRewriteBackend) RequiresRebuild() bool {
	return b != nil && core.UnwrapSharedPacketRewriteBackend(b).RequiresRebuild()
}
func (b *SharedPacketRewriteBackend) IsClosed() bool {
	return b == nil || core.UnwrapSharedPacketRewriteBackend(b).IsClosed()
}
func (b *SharedPacketRewriteBackend) Close() error {
	if b == nil {
		return nil
	}
	backend := core.UnwrapSharedPacketRewriteBackend(b)
	if backend == nil {
		return nil
	}
	return backend.Close()
}
