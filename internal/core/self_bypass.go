//go:build with_ebpf && (linux || android)

package core

import (
	"sync"
	"sync/atomic"

	selectionModel "github.com/CHIZI-0618/sing-ebpf/internal/selection"
	CiliumEBPF "github.com/cilium/ebpf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	// Socket-cookie entries are short-lived runtime state reclaimed by socket
	// release or userspace unregister, with closed-socket reclamation as fallback.
	selfBypassSocketCapacity        = 16384
	CompactSelfBypassSocketCapacity = 8192
)

// SelfBypass owns the socket-cookie metadata fallback used by the local TC
// classifier. Self-bypass flags are populated by process cgroup hooks or
// socket controls.
// ProcessTracker may also write application UID policy flags into this map;
// those entries require the tracker's wider cgroup release coverage.
//
// The kernel map is created on first use rather than by the constructor.
// Consumers construct SelfBypass while building their configuration, and
// that step also runs where no BPF privilege exists: configuration checks,
// including the unprivileged worker of a desktop client. Creating the map
// there fails with EPERM although the privileged runtime could use it.
// Every path that needs the map creates it first: data-plane preparation
// (through PreparedMap), cgroup attachment, and socket registration.
type SelfBypass struct {
	access            sync.RWMutex
	capacity          uint32
	sockets           *CiliumEBPF.Map
	storage           *CiliumEBPF.Map
	storageRequested  bool
	storagePreferred  bool
	storageProducer   bool
	storageActive     bool
	closed            bool
	programs          []*CiliumEBPF.Program
	links             []cgroupProgramLink
	mode              atomic.Uint32
	lifecycle         atomic.Uint32
	decisionBackend   string
	producerBackend   string
	visibilityBackend string
	cleanupBackend    string
	reclaimBackend    string
	attachmentBackend string
	fallbackReason    string
	fallbackAttempts  []SelfBypassFallbackAttempt
	reclaimAttempts   atomic.Uint64
	reclaimedSockets  atomic.Uint64
	reclaimFailures   atomic.Uint64
	reclaimLastAt     atomic.Int64
	storageWriteFails atomic.Uint64
	cookieFallbacks   atomic.Uint64
	directTGID        uint32
	directVerified    bool
	requestedDecision string
	decisionProbe     string
	directFallback    SelfBypassCgroupConfig
	cgroupPath        string
	cgroupConfig      SelfBypassCgroupConfig
	cgroupOwnerTGID   uint32
}

type SelfBypassCgroupConfig struct {
	EnableTCP  bool
	EnableUDP  bool
	EnableIPv6 bool
	Direct     bool
	// EnableSocketStorage requests the optional TC socket-local visibility
	// backend. It never changes the selected data plane and remains subject to
	// map, helper and representative object-load fallback.
	EnableSocketStorage bool
}

type SelfBypassMode uint32

const (
	selfBypassLifecycleConfigured = 1 << iota
	selfBypassLifecycleRegistration
	selfBypassLifecycleUnregister
)

const (
	SelfBypassUserspace SelfBypassMode = iota
	SelfBypassCgroupSocket
	// SelfBypassCgroupSocketAddrRelease combines socket-address registration with
	// sock_release cleanup. The release hook is best-effort because vendor
	// kernels may reject it while accepting the address hooks.
	SelfBypassCgroupSocketAddrRelease
	// SelfBypassUserspaceRelease keeps userspace socket registration while
	// using a cgroup sock_release hook for lifecycle cleanup. This is useful
	// when socket-create/connect hooks are unavailable, including TC-only
	// deployments where the cgroup data plane is not loaded.
	SelfBypassUserspaceRelease
	// SelfBypassCgroupSocketAddr uses connect/sendmsg hooks and userspace
	// cookie cleanup when the kernel has no usable sock_release hook.
	SelfBypassCgroupSocketAddr
	// SelfBypassDirectTGID lets the local cgroup data plane compare the current
	// TGID directly without publishing per-socket cookie state.
	SelfBypassDirectTGID
)

func (m SelfBypassMode) String() string {
	switch m {
	case SelfBypassCgroupSocket:
		return "cgroup_socket_cookie"
	case SelfBypassCgroupSocketAddr:
		return "cgroup_socket_addr"
	case SelfBypassCgroupSocketAddrRelease:
		return "cgroup_socket_addr_release"
	case SelfBypassUserspaceRelease:
		return "userspace_socket_cookie_release"
	case SelfBypassDirectTGID:
		return "direct_tgid"
	default:
		return "userspace_socket_cookie"
	}
}

// SelfBypassDiagnostics describes the independently selected ownership and
// cleanup paths. Mode is retained as a compatibility summary for callers that
// still consume the historical composite enum.
type SelfBypassDiagnostics struct {
	Selections        BackendSelections `json:"selections"`
	Mode              string            `json:"mode"`
	DecisionBackend   string            `json:"decision_backend"`
	ProducerBackend   string            `json:"producer_backend"`
	VisibilityBackend string            `json:"visibility_backend"`
	CleanupBackend    string            `json:"cleanup_backend"`
	ReclaimBackend    string            `json:"reclaim_backend"`
	AttachmentBackend string            `json:"attachment_backend"`
	FallbackReason    string            `json:"fallback_reason,omitempty"`
	ReclaimAttempts   uint64            `json:"reclaim_attempts"`
	ReclaimedSockets  uint64            `json:"reclaimed_sockets"`
	ReclaimFailures   uint64            `json:"reclaim_failures"`
	ReclaimLastAt     int64             `json:"reclaim_last_at,omitempty"`
	StorageWriteFails uint64            `json:"storage_write_failures"`
	CookieFallbacks   uint64            `json:"cookie_fallbacks"`

	FallbackAttempts []SelfBypassFallbackAttempt `json:"fallback_attempts,omitempty"`
}

// SelfBypassFallbackAttempt records one rejected candidate in selection order.
// Detail is deliberately bounded so verifier logs cannot make diagnostics
// unbounded or expose an implementation-sized error payload.
type SelfBypassFallbackAttempt = selectionModel.FallbackAttempt

const (
	maxSelfBypassFallbackAttempts = selectionModel.MaxFallbackAttempts
	maxSelfBypassFallbackDetail   = selectionModel.MaxFallbackDetail
)

// SocketRegistration is the lifecycle token returned for a userspace-published
// socket cookie. A zero value means that the selected producer did not require
// userspace registration.
type SocketRegistration struct {
	Cookie uint64
}

func (r SocketRegistration) Active() bool { return r.Cookie != 0 }

const (
	selfBypassDecisionCgroupTGID   = "cgroup_tgid"
	selfBypassDecisionDirectTGID   = "direct_tgid"
	selfBypassDecisionUserspace    = "userspace_control"
	selfBypassProducerSocketCreate = "cgroup_sock_create"
	selfBypassProducerCgroupAddr   = "cgroup_addr"
	selfBypassProducerUserspace    = "userspace_control"
	selfBypassProducerNone         = "none"
	selfBypassVisibilityCookieHash = "cookie_hash"
	selfBypassVisibilitySKStorage  = "sk_storage"
	selfBypassVisibilityDirectTGID = "direct_tgid"
	selfBypassCleanupSocketRelease = "socket_release"
	selfBypassCleanupUserspace     = "userspace_unregister"
	selfBypassCleanupNone          = "none"
	selfBypassCleanupSKStorage     = "sk_storage"
	selfBypassReclaimProcFD        = "proc_fd_reclaim"
	// struct bpf_sock_addr places its kernel socket pointer after the writable
	// address fields. __bpf_md_ptr is 8-byte aligned, so this offset is stable
	// on supported 32-bit and 64-bit ABIs.
	bpfSockAddrSocketOffset = 64
)

// selfBypassPath is the resolved ownership contract for one running backend.
// Keeping the fields together prevents fallback branches from updating the
// decision, producer, visibility and cleanup diagnostics independently.
type selfBypassPath struct {
	decision   string
	producer   string
	visibility string
	cleanup    string
	reclaim    string
	register   bool
	unregister bool
}

var (
	selfBypassUserspacePath = selfBypassPath{
		decision:   selfBypassDecisionUserspace,
		producer:   selfBypassProducerUserspace,
		visibility: selfBypassVisibilityCookieHash,
		cleanup:    selfBypassCleanupUserspace,
		reclaim:    selfBypassReclaimProcFD,
		register:   true,
		unregister: true,
	}
	selfBypassCgroupSocketPath = selfBypassPath{
		decision:   selfBypassDecisionCgroupTGID,
		producer:   selfBypassProducerSocketCreate,
		visibility: selfBypassVisibilityCookieHash,
		cleanup:    selfBypassCleanupSocketRelease,
		reclaim:    "none",
	}
	selfBypassCgroupAddressPath = selfBypassPath{
		decision:   selfBypassDecisionCgroupTGID,
		producer:   selfBypassProducerCgroupAddr,
		visibility: selfBypassVisibilityCookieHash,
		cleanup:    selfBypassCleanupUserspace,
		reclaim:    selfBypassReclaimProcFD,
		register:   true,
		unregister: true,
	}
	selfBypassCgroupAddressReleasePath = selfBypassPath{
		decision:   selfBypassDecisionCgroupTGID,
		producer:   selfBypassProducerCgroupAddr,
		visibility: selfBypassVisibilityCookieHash,
		cleanup:    selfBypassCleanupSocketRelease,
		reclaim:    "none",
	}
	selfBypassUserspaceReleasePath = selfBypassPath{
		decision:   selfBypassDecisionUserspace,
		producer:   selfBypassProducerUserspace,
		visibility: selfBypassVisibilityCookieHash,
		cleanup:    selfBypassCleanupUserspace,
		reclaim:    selfBypassReclaimProcFD,
		register:   true,
		unregister: true,
	}
	selfBypassDirectTGIDPath = selfBypassPath{
		decision:   selfBypassDecisionDirectTGID,
		producer:   selfBypassProducerNone,
		visibility: selfBypassVisibilityDirectTGID,
		cleanup:    selfBypassCleanupNone,
		reclaim:    "none",
	}
)

// CleanupMode reports how entries in the self-bypass map are removed.
// UserspaceRelease deliberately reports userspace_unregister as well: its
// release hook is only a fallback, while the owner that registered the socket
// remains responsible for deleting it before close.
func (m SelfBypassMode) CleanupMode() string {
	switch m {
	case SelfBypassCgroupSocket, SelfBypassCgroupSocketAddrRelease:
		return "socket_release"
	case SelfBypassDirectTGID:
		return "none"
	default:
		return "userspace_unregister"
	}
}

func NewSelfBypass() (*SelfBypass, error) {
	return NewSelfBypassWithCapacity(selfBypassSocketCapacity)
}

func NewSelfBypassWithCapacity(capacity uint32) (*SelfBypass, error) {
	if capacity == 0 || capacity > MaxConfigurableMapCapacity {
		return nil, E.New("invalid eBPF self-bypass socket map capacity: ", capacity)
	}
	return &SelfBypass{
		capacity: capacity,
	}, nil
}

var errSelfBypassClosed = E.New("eBPF self-bypass is closed")

// Prepare creates the socket-cookie map if it does not exist yet. It reports
// the same errors map creation would, so a privileged runtime can surface
// missing privileges at startup instead of at the first dial.
func (b *SelfBypass) Prepare() error {
	_, err := b.PreparedMap()
	return err
}

// PreparedMap returns the socket-cookie map, creating it first if needed.
// Data planes that share the map must use it instead of Map: a data plane
// that silently created its own map would never see registered sockets.
func (b *SelfBypass) PreparedMap() (*CiliumEBPF.Map, error) {
	if b == nil {
		return nil, E.New("eBPF self-bypass map is unavailable")
	}
	b.access.Lock()
	defer b.access.Unlock()
	return b.prepareMapLocked()
}

func (b *SelfBypass) prepareMapLocked() (*CiliumEBPF.Map, error) {
	if b.closed {
		return nil, errSelfBypassClosed
	}
	if b.sockets != nil {
		return b.sockets, nil
	}
	if b.capacity == 0 {
		return nil, E.New("eBPF self-bypass map is unavailable")
	}
	// This is usually the first BPF object a consumer creates, so its EPERM is
	// where a missing privilege first surfaces. Explain it precisely.
	memlockErr := raiseMemlockLimit()
	sockets, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{
		Name:       "sb_self_sockets",
		Type:       CiliumEBPF.Hash,
		KeySize:    8,
		ValueSize:  4,
		MaxEntries: b.capacity,
		Flags:      bpfFlagNoPrealloc,
	})
	if err != nil {
		return nil, E.Cause(explainBPFPermissionError(err, memlockErr), "create eBPF self-bypass socket map")
	}
	b.sockets = sockets
	return sockets, nil
}

// Map returns the map that must be shared with the local TC programs, or nil
// before it has been created; use PreparedMap to create it. The map is
// borrowed: callers must not close or retain it beyond SelfBypass.Close.
func (b *SelfBypass) Map() *CiliumEBPF.Map {
	if b == nil {
		return nil
	}
	b.access.RLock()
	defer b.access.RUnlock()
	return b.sockets
}

func (b *SelfBypass) verifyDirectCgroup() {
	if b == nil {
		return
	}
	b.access.Lock()
	defer b.access.Unlock()
	if b.directTGID != 0 && !b.closed {
		b.directVerified = true
	}
}

// NeedsUserspaceRegistration reports whether socket controls must publish
// socket cookies into the shared visibility map.
func (b *SelfBypass) NeedsUserspaceRegistration() bool {
	if b == nil {
		return false
	}
	state := b.lifecycle.Load()
	return state == 0 || state&selfBypassLifecycleRegistration != 0
}

// NeedsUserspaceUnregister reports whether the userspace owner must release
// registrations before closing their sockets.
func (b *SelfBypass) NeedsUserspaceUnregister() bool {
	if b == nil {
		return false
	}
	state := b.lifecycle.Load()
	return state == 0 || state&selfBypassLifecycleUnregister != 0
}

// CleanupBackend reports the primary kernel/userspace cleanup path.
func (b *SelfBypass) CleanupBackend() string { return b.Diagnostics().CleanupBackend }

func (b *SelfBypass) CgroupAttached() bool {
	if b == nil {
		return false
	}
	mode := SelfBypassMode(b.mode.Load())
	return mode == SelfBypassCgroupSocket || mode == SelfBypassCgroupSocketAddr ||
		mode == SelfBypassCgroupSocketAddrRelease || mode == SelfBypassDirectTGID
}

func (b *SelfBypass) Mode() SelfBypassMode {
	if b == nil {
		return SelfBypassUserspace
	}
	return SelfBypassMode(b.mode.Load())
}

func (b *SelfBypass) DirectCgroupTGID() uint32 {
	if b == nil {
		return 0
	}
	b.access.RLock()
	defer b.access.RUnlock()
	return b.directTGID
}

// fallbackDirectCgroup activates the cookie bridge after a representative
// direct-TGID object load failed on a vendor kernel. It is called before the
// interception programs attach, so the transition cannot expose a mixed path.
func (b *SelfBypass) fallbackDirectCgroup() error {
	if b == nil {
		return nil
	}
	b.access.Lock()
	if b.directTGID == 0 {
		b.access.Unlock()
		return nil
	}
	config := b.directFallback
	b.directTGID = 0
	b.directVerified = false
	b.directFallback = SelfBypassCgroupConfig{}
	b.mode.Store(uint32(SelfBypassUserspace))
	b.decisionBackend = ""
	b.producerBackend = ""
	b.visibilityBackend = ""
	b.cleanupBackend = ""
	b.reclaimBackend = ""
	b.attachmentBackend = "none"
	b.setLifecycleNeeds(true, true)
	b.fallbackReason = "direct_tgid_program_load_failed"
	b.recordFallbackAttemptLocked("direct_tgid", "representative_object_load", b.fallbackReason, nil)
	attempts := append([]SelfBypassFallbackAttempt(nil), b.fallbackAttempts...)
	b.access.Unlock()
	err := b.AttachCgroup(config)
	b.access.Lock()
	b.fallbackAttempts = append(attempts, b.fallbackAttempts...)
	if len(b.fallbackAttempts) > maxSelfBypassFallbackAttempts {
		b.fallbackAttempts = b.fallbackAttempts[:maxSelfBypassFallbackAttempts]
	}
	if err == nil {
		b.fallbackReason = "direct_tgid_program_load_failed"
	}
	b.access.Unlock()
	return err
}

// FallbackReason reports why the selected self-bypass mode fell back from a
// stronger cgroup hook set. It is empty when the socket-create mode is active.
func (b *SelfBypass) FallbackReason() string {
	if b == nil {
		return ""
	}
	b.access.RLock()
	defer b.access.RUnlock()
	return b.fallbackReason
}

func (b *SelfBypass) closeHooks() error {
	if b == nil {
		return nil
	}
	var closeErr error
	linksClosed := true
	for index := len(b.links) - 1; index >= 0; index-- {
		if b.links[index] != nil {
			linkErr := b.links[index].Close()
			closeErr = E.Errors(closeErr, linkErr)
			if cgroupProgramLinkCloseComplete(b.links[index], linkErr) {
				b.links[index] = nil
			} else {
				linksClosed = false
			}
		}
	}
	if !linksClosed {
		return closeErr
	}
	for index := len(b.programs) - 1; index >= 0; index-- {
		if b.programs[index] != nil {
			closeErr = E.Errors(closeErr, b.programs[index].Close())
			b.programs[index] = nil
		}
	}
	b.links = nil
	b.programs = nil
	b.mode.Store(uint32(SelfBypassUserspace))
	b.decisionBackend = selfBypassDecisionUserspace
	b.producerBackend = selfBypassProducerUserspace
	b.visibilityBackend = selfBypassVisibilityCookieHash
	b.cleanupBackend = selfBypassCleanupUserspace
	b.reclaimBackend = selfBypassReclaimProcFD
	b.attachmentBackend = "none"
	b.directTGID = 0
	b.directFallback = SelfBypassCgroupConfig{}
	b.storageProducer = false
	return closeErr
}

func (b *SelfBypass) Close() error {
	if b == nil {
		return nil
	}
	b.access.Lock()
	defer b.access.Unlock()
	// No new map may be created once closing has begun, even if hooks must
	// be retried.
	b.closed = true
	closeErr := b.closeHooks()
	if lenOpenCgroupProgramLinks(b.links) > 0 {
		return closeErr
	}
	closeErr = E.Errors(closeErr, b.closeStorageLocked())
	b.storageActive = false
	if b.sockets != nil {
		closeErr = E.Errors(closeErr, b.sockets.Close())
		b.sockets = nil
	}
	return closeErr
}

func (b *SelfBypass) IsClosed() bool {
	if b == nil {
		return true
	}
	b.access.RLock()
	defer b.access.RUnlock()
	return b.closed && b.sockets == nil && b.storage == nil && lenOpenCgroupProgramLinks(b.links) == 0
}
