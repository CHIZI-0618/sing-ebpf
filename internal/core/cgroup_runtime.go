//go:build with_ebpf && (linux || android)

package core

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"

	E "github.com/sagernet/sing/common/exceptions"

	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// UDPReleaseEvent identifies the recovery entry created when a UDP socket was
// released. It is emitted only by the optional socket-release ring buffer.
// The timestamp uses the same monotonic clock as recovery values and is used
// for ABA-safe delayed cleanup.
type UDPReleaseEvent struct {
	SocketCookie      uint64
	Listener          netip.AddrPort
	NetworkGeneration uint32
	ReleasedAtNS      uint64
}

const (
	cgroupUDPReleaseRingSize            = 64 * 1024
	cgroupUDPReleaseStatsCount          = 8
	cgroupUDPUserspaceCleanupDeadline   = "deadline"
	cgroupUDPUserspaceCleanupRingBuffer = "ringbuf"
	cgroupUDPStateFull                  = "full"
	cgroupUDPStateSocketRelease         = "socket_release"
	cgroupUDPStateReleaseNotification   = "release_notification"
	cgroupUDPStateTimeoutFallback       = "timeout_fallback"
	cgroupUDPStateRecoveryDegraded      = "recovery_degraded"
	cgroupUDPStateMapPressure           = "map_pressure"
)

// UDPStateDiagnostics describes the effective cleanup and recovery path. It
// is a snapshot and performs no map iteration or probing.
type UDPStateDiagnostics struct {
	State                 string `json:"state"`
	CleanupMode           string `json:"cleanup_mode"`
	UserspaceCleanupMode  string `json:"userspace_cleanup_mode"`
	RecoveryMode          string `json:"recovery_mode"`
	RecoveryConsumeMode   string `json:"recovery_consume_mode"`
	SocketRelease         bool   `json:"socket_release"`
	NetworkGeneration     uint32 `json:"network_generation"`
	MapPressure           string `json:"map_pressure"`
	ReleaseObserver       bool   `json:"release_observer"`
	ReleaseFallbackReason string `json:"release_fallback_reason,omitempty"`
	ReleaseProgram        string `json:"release_program,omitempty"`
}

// CgroupDiagnostics is a coherent snapshot of the loaded cgroup mechanism.
// Collecting it performs no probing, map iteration or per-CPU counter reads.
type CgroupDiagnostics struct {
	Selections BackendSelections
	Closed     bool
	Path       string
	AttachMode string
	UDPTime    string
	UDPStorage string
	UDP        UDPStateDiagnostics
}

func (b *CgroupBackend) Diagnostics() CgroupDiagnostics {
	if b == nil {
		return CgroupDiagnostics{Closed: true, AttachMode: "disabled", UDPTime: "disabled", UDPStorage: "disabled"}
	}
	b.access.RLock()
	defer b.access.RUnlock()
	result := CgroupDiagnostics{
		Closed: b.runtime == nil, Path: b.cgroupPath, AttachMode: "disabled",
		UDPTime: "disabled", UDPStorage: "disabled", UDP: b.udpStateDiagnosticsLocked(),
	}
	if b.runtime == nil {
		return result
	}
	if b.runtime.selections != nil {
		result.Selections = b.runtime.selections.Snapshot()
	}
	loaded := false
	for _, program := range b.runtime.programs {
		loaded = loaded || program != nil
	}
	for slot, mode := range b.runtime.attach_modes {
		if mode == "" || !b.runtime.attached[slot] {
			continue
		}
		if result.AttachMode == "disabled" {
			result.AttachMode = mode
		} else if result.AttachMode != mode {
			result.AttachMode = "mixed"
		}
	}
	if b.runtime.enable_udp {
		result.UDPTime = "precise"
		if b.runtime.coarse_time_supported {
			result.UDPTime = "coarse"
		}
		result.UDPStorage = "lru"
		if b.runtime.sk_storage {
			result.UDPStorage = "socket_storage"
		}
		if result.Selections != nil {
			for name, backend := range map[string]string{
				"udp_storage": result.UDPStorage, "udp_time": result.UDPTime,
				"udp_release": result.UDP.UserspaceCleanupMode,
			} {
				selection := result.Selections[name]
				if loaded {
					selection.Activate(backend, "object_load")
				}
				if name == "udp_release" && result.UDP.ReleaseFallbackReason != "" {
					selection.FallbackReason = result.UDP.ReleaseFallbackReason
				}
				result.Selections[name] = selection
			}
		}
	}
	if result.Selections != nil {
		appendPolicySelections(result.Selections)
		result.Selections["recovery_batch"] = b.recovery.scratch.lookupSupport.selection()
		attachment := result.Selections["cgroup_attachment"]
		attachment.Requested = "bpf_link"
		if result.AttachMode != "disabled" {
			attachment.Activate(result.AttachMode, "attach")
		} else {
			attachment.Selected, attachment.Verified = "", false
		}
		result.Selections["cgroup_attachment"] = attachment
		result.Selections["recovery_consume"] = selectedBackend("lookup_and_delete", result.UDP.RecoveryConsumeMode, "operation", result.UDP.RecoveryConsumeMode != "unknown" && b.runtime.enable_udp)
	}
	return result
}

func (b *CgroupBackend) UDPStateDiagnostics() UDPStateDiagnostics {
	result := UDPStateDiagnostics{State: cgroupUDPStateFull, RecoveryMode: "reverse_index", RecoveryConsumeMode: "unknown"}
	if b == nil {
		result.State = cgroupUDPStateRecoveryDegraded
		return result
	}
	b.access.RLock()
	defer b.access.RUnlock()
	return b.udpStateDiagnosticsLocked()
}

func (b *CgroupBackend) udpStateDiagnosticsLocked() UDPStateDiagnostics {
	result := UDPStateDiagnostics{State: cgroupUDPStateFull, RecoveryMode: "reverse_index", RecoveryConsumeMode: b.udpRecoveryConsumeModeString()}
	if b.runtime == nil || !b.runtime.enable_udp {
		result.State = cgroupUDPCleanupDisabled
		result.CleanupMode = cgroupUDPCleanupDisabled
		result.UserspaceCleanupMode = cgroupUDPCleanupDisabled
		result.RecoveryMode = "disabled"
		return result
	}
	result.CleanupMode = cgroupUDPCleanupModeLocked(b.runtime)
	result.UserspaceCleanupMode = cgroupUDPUserspaceCleanupModeLocked(b.runtime)
	result.SocketRelease = b.runtime.socket_release_supported
	result.ReleaseObserver = b.runtime.udp_release_observer && b.runtime.udp_release_reader != nil
	result.ReleaseFallbackReason = b.runtime.udp_release_fallback_reason
	if !b.runtime.socket_release_supported && result.ReleaseFallbackReason == "" {
		result.ReleaseFallbackReason = "socket_release_unsupported"
	}
	if b.runtime.socket_release_supported {
		result.ReleaseProgram = "sb_ebpf_rel"
		if result.ReleaseObserver {
			result.ReleaseProgram = "sb_ebpf_rel_notify"
		}
	}
	result.NetworkGeneration = b.networkGeneration
	if result.SocketRelease {
		result.State = cgroupUDPStateSocketRelease
		if result.UserspaceCleanupMode == cgroupUDPUserspaceCleanupRingBuffer {
			result.State = cgroupUDPStateReleaseNotification
		}
	} else {
		result.State = cgroupUDPStateTimeoutFallback
	}
	return result
}

func (b *CgroupBackend) udpRecoveryConsumeModeString() string {
	switch b.udpRecoveryConsumeMode.Load() {
	case mapLookupAndDeleteSupported:
		return "lookup_and_delete"
	case mapLookupAndDeleteUnsupported:
		return "lookup_only"
	default:
		return "unknown"
	}
}

func cgroupUDPUserspaceCleanupModeLocked(runtimeState *cgroupRuntime) string {
	if runtimeState != nil && runtimeState.enable_udp && runtimeState.udp_release_observer && runtimeState.udp_release_reader != nil {
		return cgroupUDPUserspaceCleanupRingBuffer
	}
	return cgroupUDPUserspaceCleanupDeadline
}

// InstanceSlot is the cgroup instance slot of this backend. Several
// interception backends can share a cgroup; slot 0 is the one single-instance
// builds used, and every other slot suffixes the kernel program names.
func (b *CgroupBackend) InstanceSlot() int {
	if b == nil {
		return 0
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil {
		return 0
	}
	return b.runtime.slot.Index()
}

func (b *CgroupBackend) CgroupPath() string {
	if b == nil {
		return ""
	}
	return b.cgroupPath
}

// PeerDestinationRestoreSupported reports whether the selected cgroup
// getpeername hook is available for the address family.  The hook is an
// optional compatibility enhancement: interception continues to work on
// kernels that do not implement it, but redirected connected sockets then
// expose the listener/token destination to userspace.
func (b *CgroupBackend) PeerDestinationRestoreSupported(ipv6 bool) bool {
	if b == nil || b.runtime == nil {
		return false
	}
	if ipv6 {
		return b.runtime.getpeername6_supported
	}
	return b.runtime.getpeername4_supported
}

// AttachModes returns the effective attach mechanism per loaded cgroup
// program. It is a diagnostic snapshot only; it never probes or changes
// attachments and therefore is safe to call from the request-driven API.
func (b *CgroupBackend) AttachModes() map[string]string {
	result := make(map[string]string)
	if b == nil {
		return result
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil {
		return result
	}
	for slot, mode := range b.runtime.attach_modes {
		if mode == "" || !b.runtime.attached[slot] {
			continue
		}
		result[cgroupProgramDefinitions[slot].kernelProgramName] = mode
	}
	return result
}

// AttachMode summarizes the path actually used for the cgroup programs. A
// mixed result is possible when a vendor kernel treats attach types
// differently; callers should prefer AttachModes when they need per-hook
// detail.
func (b *CgroupBackend) AttachMode() string {
	modes := b.AttachModes()
	var selected string
	for _, mode := range modes {
		if selected == "" {
			selected = mode
		} else if selected != mode {
			return "mixed"
		}
	}
	if selected == "" {
		return "disabled"
	}
	return selected
}

func (b *CgroupBackend) UDPCleanupMode() string {
	if b == nil {
		return cgroupUDPCleanupDisabled
	}
	b.access.RLock()
	defer b.access.RUnlock()
	return cgroupUDPCleanupModeLocked(b.runtime)
}

func (b *CgroupBackend) UDPTimeMode() string {
	if b == nil {
		return "disabled"
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil || !b.runtime.enable_udp {
		return "disabled"
	}
	if b.runtime.coarse_time_supported {
		return "coarse"
	}
	return "precise"
}

func (b *CgroupBackend) UDPStorageMode() string {
	if b == nil {
		return "disabled"
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil || !b.runtime.enable_udp {
		return "disabled"
	}
	if b.runtime.sk_storage {
		return "socket_storage"
	}
	return "lru"
}

func (b *CgroupBackend) UDPUserspaceCleanupMode() string {
	if b == nil {
		return cgroupUDPUserspaceCleanupDeadline
	}
	b.access.RLock()
	defer b.access.RUnlock()
	return cgroupUDPUserspaceCleanupModeLocked(b.runtime)
}

// UDPReleaseNotificationDrops returns the number of socket-release events
// that could not be submitted because the optional ring buffer was full.
// Diagnostics read it on demand; recovery watchdogs may also sample it at low
// frequency so loss triggers a bounded scan without scanning during healthy
// ring-buffer operation.
func (b *CgroupBackend) UDPReleaseNotificationDrops() (uint64, error) {
	return b.UDPReleaseStat(CgroupUDPStatReleaseNotificationDrops)
}

type CgroupUDPStat uint32

const (
	CgroupUDPStatReleaseNotificationDrops CgroupUDPStat = iota
	CgroupUDPStatTCPRedirectFailure
	CgroupUDPStatUDPRedirectFailure
	CgroupUDPStatUDPTokenFailure
	CgroupUDPStatUDPTokenReverseFailure
	CgroupUDPStatUDPPeerFailure
	CgroupUDPStatTCPPeerFailure
	CgroupUDPStatUDPRecoveryFailure
)

// UDPReleaseStat reads one aggregated per-CPU cgroup admission counter. Most
// callers are diagnostics; the recovery watchdog also samples the release-drop
// counter at low frequency so healthy ring-buffer operation needs no map scan.
func (b *CgroupBackend) UDPReleaseStat(stat CgroupUDPStat) (uint64, error) {
	if b == nil {
		return 0, unix.EOPNOTSUPP
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil || (stat == CgroupUDPStatReleaseNotificationDrops && !b.runtime.udp_release_observer) {
		return 0, unix.EOPNOTSUPP
	}
	statsMap := b.runtime.maps["cgroup_udp_release_stats"]
	if statsMap == nil {
		return 0, unix.EOPNOTSUPP
	}
	index := uint32(stat)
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

// ReadUDPRelease blocks until the cgroup socket-release hook reports a UDP
// recovery entry. The notification is optional:
// callers must retain their normal UDP deadline for unsupported kernels and
// ring-buffer overflow.
func (b *CgroupBackend) ReadUDPRelease() (UDPReleaseEvent, error) {
	if b == nil {
		return UDPReleaseEvent{}, unix.EOPNOTSUPP
	}
	b.access.RLock()
	runtimeState := b.runtime
	if runtimeState == nil || !runtimeState.udp_release_observer || runtimeState.udp_release_reader == nil {
		b.access.RUnlock()
		return UDPReleaseEvent{}, unix.EOPNOTSUPP
	}
	reader := runtimeState.udp_release_reader
	b.access.RUnlock()

	b.udpReleaseReadAccess.Lock()
	err := reader.ReadInto(&runtimeState.udp_release_record)
	if err != nil {
		b.udpReleaseReadAccess.Unlock()
		if errors.Is(err, ringbuf.ErrClosed) {
			return UDPReleaseEvent{}, os.ErrClosed
		}
		// A reader error is terminal for this ring-buffer instance. Do not
		// leave diagnostics claiming that release notifications are active:
		// userspace must fall back to deadline/watchdog cleanup instead.
		b.markUDPReleaseReaderFailed(reader)
		return UDPReleaseEvent{}, err
	}
	sample := runtimeState.udp_release_record.RawSample
	if len(sample) != 40 {
		b.udpReleaseReadAccess.Unlock()
		b.markUDPReleaseReaderFailed(reader)
		return UDPReleaseEvent{}, unix.EPROTO
	}
	var key listenerLookupKey
	key.Family = sample[8]
	key.Protocol = sample[9]
	key.ListenerPort = binary.NativeEndian.Uint16(sample[10:12])
	copy(key.TokenAddr[:], sample[12:28])
	if key.Protocol != ProtocolUDP {
		b.udpReleaseReadAccess.Unlock()
		b.markUDPReleaseReaderFailed(reader)
		return UDPReleaseEvent{}, unix.EPROTO
	}
	listener, err := listenerDestinationFromKey(key)
	if err != nil {
		b.udpReleaseReadAccess.Unlock()
		b.markUDPReleaseReaderFailed(reader)
		return UDPReleaseEvent{}, E.Cause(err, "decode UDP release listener")
	}
	b.udpReleaseReadAccess.Unlock()
	return UDPReleaseEvent{
		SocketCookie:      binary.NativeEndian.Uint64(sample[0:8]),
		Listener:          listener,
		NetworkGeneration: binary.NativeEndian.Uint32(sample[28:32]),
		ReleasedAtNS:      binary.NativeEndian.Uint64(sample[32:40]),
	}, nil
}

// markUDPReleaseReaderFailed disables only the userspace notification path.
// The kernel socket-release hook and its recovery map remain usable; callers
// continue through the deadline/watchdog cleanup path. The read lock is
// released by ReadUDPRelease before this method closes the failed reader.
func (b *CgroupBackend) markUDPReleaseReaderFailed(reader *ringbuf.Reader) {
	if b == nil || reader == nil {
		return
	}
	b.access.Lock()
	if b.runtime == nil || b.runtime.udp_release_reader != reader {
		b.access.Unlock()
		return
	}
	b.runtime.udp_release_reader = nil
	b.runtime.udp_release_observer = false
	b.runtime.udp_release_fallback_reason = "release_notification_reader_failed"
	b.runtime.rejectSelection("udp_release", "ringbuf", "read", "release_notification_reader_failed", nil)
	// Keep the already attached release hook on its cookie-only path. The
	// object does not need to be reloaded: clearing the control bit prevents
	// further ring-buffer submissions and avoids turning a reader failure into
	// a permanent kernel-side drop stream.
	if err := b.updateCgroupControl(b.listenerPort); err != nil {
		b.runtime.udp_release_fallback_reason = "release_notification_reader_failed_control_update"
	}
	b.access.Unlock()
	_ = reader.Close()
}

func cgroupUDPCleanupModeLocked(runtimeState *cgroupRuntime) string {
	if runtimeState == nil || !runtimeState.enable_udp {
		return cgroupUDPCleanupDisabled
	}
	if !runtimeState.socket_release_supported {
		return cgroupUDPCleanupLRUFallback
	}
	if len(runtimeState.programs) <= cgroupProgramSocketRelease ||
		runtimeState.programs[cgroupProgramSocketRelease] == nil {
		return cgroupUDPCleanupInvalid
	}
	return cgroupUDPCleanupSocketRelease
}
