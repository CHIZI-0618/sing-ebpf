//go:build with_ebpf && (linux || android)

package singebpf

import (
	"context"
	"io"
	"net/netip"

	core "github.com/CHIZI-0618/sing-ebpf/internal/core"
)

type (
	Decision                       = core.Decision
	ActionPolicy                   = core.ActionPolicy
	ActionScope                    = core.ActionScope
	CIDRDecision                   = core.CIDRDecision
	PortDecision                   = core.PortDecision
	UIDDecision                    = core.UIDDecision
	MACDecision                    = core.MACDecision
	MACAddress                     = core.MACAddress
	MarkMatch                      = core.MarkMatch
	CompiledPolicy                 = core.CompiledPolicy
	CgroupMapCapacity              = core.CgroupMapCapacity
	MapUsage                       = core.MapUsage
	SharedPacketRewriteMapCapacity = core.SharedPacketRewriteMapCapacity
	OriginalDestination            = core.OriginalDestination
	CgroupBackend                  = core.CgroupBackend
	CgroupUDPStat                  = core.CgroupUDPStat
	SharedPacketRewriteConfig      = core.SharedPacketRewriteConfig
	SharedPacketRewriteFlowHandle  = core.SharedPacketRewriteFlowHandle
	SharedPacketRewriteSweepResult = core.SharedPacketRewriteSweepResult
	TCAssignment                   = core.TCAssignment
	TCReturnHandle                 = core.TCReturnHandle
	TCFlowSweepResult              = core.TCFlowSweepResult
	TCStats                        = core.TCStats
	TCLinkFraming                  = core.TCLinkFraming
	AttachmentInfo                 = core.AttachmentInfo
	TCNetworkInfo                  = core.TCNetworkInfo
	TCDiagnostics                  = core.TCDiagnostics
	BackendSelection               = core.BackendSelection
	BackendSelections              = core.BackendSelections
	SelfBypassCgroupConfig         = core.SelfBypassCgroupConfig
	SelfBypassMode                 = core.SelfBypassMode
	SelfBypassDiagnostics          = core.SelfBypassDiagnostics
	SelfBypassFallbackAttempt      = core.SelfBypassFallbackAttempt
	SocketRegistration             = core.SocketRegistration
	ProcessSocketOwner             = core.ProcessSocketOwner
	ProcessTrackerStats            = core.ProcessTrackerStats
	ProcessTracker                 = core.ProcessTracker
	LocalRouteSet                  = core.LocalRouteSet
	KernelProbeMode                = core.KernelProbeMode
	KernelProbeDataPlane           = core.KernelProbeDataPlane
	KernelProbeStatus              = core.KernelProbeStatus
	KernelProbeImportance          = core.KernelProbeImportance
	KernelProbeOptions             = core.KernelProbeOptions
	KernelProbeFinding             = core.KernelProbeFinding
	KernelProbeReport              = core.KernelProbeReport
	RuntimeProgram                 = core.RuntimeProgram
	RuntimeState                   = core.RuntimeState
	RuntimeResources               = core.RuntimeResources
	MapCategory                    = core.MapCategory
	MapSemantics                   = core.MapSemantics
	MapOccupancy                   = core.MapOccupancy
	MapEntryCount                  = core.MapEntryCount
	MapOccupancyReport             = core.MapOccupancyReport
	UDPStateDiagnostics            = core.UDPStateDiagnostics
	CgroupDiagnostics              = core.CgroupDiagnostics
	UDPReleaseEvent                = core.UDPReleaseEvent
	UDPRecoverySweepResult         = core.UDPRecoverySweepResult
	UDPSocketReclaimResult         = core.UDPSocketReclaimResult
	UDPSocketLivenessWork          = core.UDPSocketLivenessWork
	UDPDestroyReader               = core.UDPDestroyReader
)

const (
	CgroupUDPStatReleaseNotificationDrops = core.CgroupUDPStatReleaseNotificationDrops
	CgroupUDPStatTCPRedirectFailure       = core.CgroupUDPStatTCPRedirectFailure
	CgroupUDPStatUDPRedirectFailure       = core.CgroupUDPStatUDPRedirectFailure
	CgroupUDPStatUDPTokenFailure          = core.CgroupUDPStatUDPTokenFailure
	CgroupUDPStatUDPTokenReverseFailure   = core.CgroupUDPStatUDPTokenReverseFailure
	CgroupUDPStatUDPPeerFailure           = core.CgroupUDPStatUDPPeerFailure
	CgroupUDPStatTCPPeerFailure           = core.CgroupUDPStatTCPPeerFailure
	CgroupUDPStatUDPRecoveryFailure       = core.CgroupUDPStatUDPRecoveryFailure
)

const MaxCgroupBypassMarks = core.MaxCgroupBypassMarks

// MaxBypassMarks is the maximum number of fwmark bypass rules accepted by
// cgroup and TC local data planes.
const MaxBypassMarks = core.MaxBypassMarks

const (
	UDPSocketReclaimNotRequired      = core.UDPSocketReclaimNotRequired
	UDPSocketReclaimForeignNamespace = core.UDPSocketReclaimForeignNamespace
	UDPSocketReclaimDiagUnavailable  = core.UDPSocketReclaimDiagUnavailable
)

const (
	DecisionPass      = core.DecisionPass
	DecisionIntercept = core.DecisionIntercept

	ProtocolTCP = core.ProtocolTCP
	ProtocolUDP = core.ProtocolUDP

	SocketMetadataSelfBypass      = core.SocketMetadataSelfBypass
	SocketMetadataPolicyBypass    = core.SocketMetadataPolicyBypass
	SocketMetadataPolicyIntercept = core.SocketMetadataPolicyIntercept

	TCPRedirectMapCapacity                   = core.TCPRedirectMapCapacity
	UDPRedirectMapCapacity                   = core.UDPRedirectMapCapacity
	UDPPeerMapCapacity                       = core.UDPPeerMapCapacity
	UDPFlowMapCapacity                       = core.UDPFlowMapCapacity
	SocketBypassMapCapacity                  = core.SocketBypassMapCapacity
	SharedPacketRewriteProxyCapacity         = core.SharedPacketRewriteProxyCapacity
	SharedPacketRewriteBypassCapacity        = core.SharedPacketRewriteBypassCapacity
	CompactSharedPacketRewriteBypassCapacity = core.CompactSharedPacketRewriteBypassCapacity
	UDPRecoveryMapCapacity                   = core.UDPRecoveryMapCapacity
	CompactSelfBypassSocketCapacity          = core.CompactSelfBypassSocketCapacity
	CompactTCAssignmentCapacity              = core.CompactTCAssignmentCapacity
	TCPolicyPortCapacity                     = core.TCPolicyPortCapacity
	MaxConfigurableMapCapacity               = core.MaxConfigurableMapCapacity
	MapCategoryRuntime                       = core.MapCategoryRuntime
	MapCategoryConfiguredPolicy              = core.MapCategoryConfiguredPolicy

	DefaultTCRoutingMark = core.DefaultTCRoutingMark
	TCPathShared         = core.TCPathShared
	TCPathDelivery       = core.TCPathDelivery

	TCLinkFramingUnsupported = core.TCLinkFramingUnsupported
	TCLinkFramingEthernet    = core.TCLinkFramingEthernet
	TCLinkFramingRawIP       = core.TCLinkFramingRawIP

	SelfBypassUserspace               = core.SelfBypassUserspace
	SelfBypassCgroupSocket            = core.SelfBypassCgroupSocket
	SelfBypassCgroupSocketAddrRelease = core.SelfBypassCgroupSocketAddrRelease
	SelfBypassCgroupSocketAddr        = core.SelfBypassCgroupSocketAddr
	SelfBypassUserspaceRelease        = core.SelfBypassUserspaceRelease
	SelfBypassDirectTGID              = core.SelfBypassDirectTGID

	KernelProbeModeAll    = core.KernelProbeModeAll
	KernelProbeModeLocal  = core.KernelProbeModeLocal
	KernelProbeModeShared = core.KernelProbeModeShared

	KernelProbeDataPlaneCgroup        = core.KernelProbeDataPlaneCgroup
	KernelProbeDataPlaneSocketAssign  = core.KernelProbeDataPlaneSocketAssign
	KernelProbeDataPlanePacketRewrite = core.KernelProbeDataPlanePacketRewrite

	KernelProbePass    = core.KernelProbePass
	KernelProbeWarn    = core.KernelProbeWarn
	KernelProbeFail    = core.KernelProbeFail
	KernelProbeUnknown = core.KernelProbeUnknown

	KernelProbeRequired    = core.KernelProbeRequired
	KernelProbePerformance = core.KernelProbePerformance
)

// ErrCgroupHookOccupied is matched with errors.Is when a cgroup attachment is
// refused because the hook already holds a program in single-program mode.
// The error text names the programs currently attached to that hook and why
// the owner was kept. A pass-through owner, such as the placeholder Android
// 15+ netd keeps on the root socket-address hooks, is not refused: it is
// replaced for the backend's lifetime and restored on detach.
var ErrCgroupHookOccupied = core.ErrCgroupHookOccupied

// ErrTCAssignmentNotFound and ErrTCAssignmentStale classify userspace TC
// assignment lookup failures without exposing map or ABI implementation
// details. Both may wrap a kernel ENOENT and are matched with errors.Is.
var (
	ErrTCAssignmentNotFound = core.ErrTCAssignmentNotFound
	ErrTCAssignmentStale    = core.ErrTCAssignmentStale
)

// CompileActionPolicy accepts only final pass/intercept rules. Configuration
// semantics such as DNS, FakeIP and rule-sets must be compiled by the caller.
func CompileActionPolicy(config ActionPolicy) (CompiledPolicy, error) {
	return core.CompileActionPolicy(config)
}

func DefaultCgroupMapCapacity() CgroupMapCapacity {
	return core.DefaultCgroupMapCapacity()
}

func CompactSharedPacketRewriteMapCapacity() SharedPacketRewriteMapCapacity {
	return core.CompactSharedPacketRewriteMapCapacity()
}

// InspectMapOccupancy performs a one-shot inspection of maps owned by
// sing-ebpf. It does not start a background scan or affect active datapaths.
func InspectMapOccupancy() MapOccupancyReport {
	return core.InspectMapOccupancy()
}

// InspectRuntimeState performs a one-shot inspection of active sing-ebpf
// programs and maps. It does not start a background scan or affect active
// data paths.
func InspectRuntimeState() RuntimeState {
	return core.InspectRuntimeState()
}

func CompactCgroupMapCapacity() CgroupMapCapacity {
	return core.CompactCgroupMapCapacity()
}

func DefaultSharedPacketRewriteMapCapacity() SharedPacketRewriteMapCapacity {
	return core.DefaultSharedPacketRewriteMapCapacity()
}

func SelectRedirectPrefix(family int, candidates []netip.Prefix, excluded []netip.Prefix) (netip.Prefix, error) {
	return core.SelectRedirectPrefix(family, candidates, excluded)
}

func ValidateRedirectPrefix(prefix netip.Prefix) error {
	return core.ValidateRedirectPrefix(prefix)
}

func NewLocalRouteSet(prefixes []netip.Prefix) (*LocalRouteSet, error) {
	return core.NewLocalRouteSet(prefixes)
}

func DetectProcessCgroup2Path() (string, error) { return core.DetectProcessCgroup2Path() }
func DetectCgroup2Root() (string, error)        { return core.DetectCgroup2Root() }

// ReclaimCgroup detaches the interception programs that backends which are no
// longer alive left attached to the cgroup, after a panic, SIGKILL or the OOM
// killer, and gives an Android netd hook one of them took over back to netd.
// Live backends and their programs are never touched. An empty path selects
// the cgroup v2 root.
func ReclaimCgroup(cgroupPath string) error { return core.ReclaimCgroup(cgroupPath) }

// ReclaimRedirectRoutes removes the loopback and interface routes of redirect
// prefixes that no live LocalRouteSet uses, left by owners that exited without
// closing. Routes a live set uses or adopted, and local routes sing-ebpf did not
// install, are never touched.
func ReclaimRedirectRoutes() error { return core.ReclaimRedirectRoutes() }

func ClassifyTCLinkFraming(encapsulation string, hardwareType int) TCLinkFraming {
	return core.ClassifyTCLinkFraming(encapsulation, hardwareType)
}

// ProbeKernel checks capabilities and representative object loads without
// attaching interception programs. Verify actual attachment during startup.
func ProbeKernel(options KernelProbeOptions) (*KernelProbeReport, error) {
	return core.ProbeKernel(options)
}

func WriteKernelProbeReport(writer io.Writer, report *KernelProbeReport) error {
	return core.WriteKernelProbeReport(writer, report)
}

func WriteKernelProbeReportJSON(writer io.Writer, report *KernelProbeReport) error {
	return core.WriteKernelProbeReportJSON(writer, report)
}
func (b *TCBackend) RuntimeResources() RuntimeResources {
	if b == nil {
		return RuntimeResources{}
	}
	return core.UnwrapTCBackend(b).RuntimeResources()
}
func (b *SharedPacketRewriteBackend) RuntimeResources() RuntimeResources {
	if b == nil {
		return RuntimeResources{}
	}
	return core.UnwrapSharedPacketRewriteBackend(b).RuntimeResources()
}
func (b *SelfBypass) RuntimeResources() RuntimeResources {
	if b == nil {
		return RuntimeResources{}
	}
	return core.UnwrapSelfBypass(b).RuntimeResources()
}

// InspectRuntimeResources inspects only the IDs supplied by resource owners.
func InspectRuntimeResources(owners ...RuntimeResources) RuntimeState {
	return core.InspectRuntimeResources(owners...)
}

// InspectRuntimeResourcesContext performs cancellable, bounded inspection of
// owned resources. Incomplete scans report partial_scan, never healthy zeroes.
func InspectRuntimeResourcesContext(ctx context.Context, owners ...RuntimeResources) RuntimeState {
	return core.InspectRuntimeResourcesContext(ctx, owners...)
}
