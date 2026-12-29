//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func (b *CgroupBackend) LoadPrograms(listenerPort uint16) error {
	return b.loadPrograms(listenerPort)
}

func (b *CgroupBackend) loadPrograms(listenerPort uint16) error {
	if b == nil {
		return errBackendClosed
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.health.requireUsable(b.runtime != nil); err != nil {
		return err
	}
	for _, program := range b.runtime.programs {
		if program != nil {
			return eBPFOperationError("load eBPF cgroup programs", unix.EALREADY)
		}
	}
	if listenerPort == 0 {
		return E.New("missing eBPF redirect listener port")
	}
	b.listenerPort = listenerPort
	if err := b.updateCgroupControl(listenerPort); err != nil {
		b.listenerPort = 0
		return E.Cause(err, "update cgroup control map")
	}
	programs, err := b.loadCgroupObjectPrograms()
	if err != nil {
		b.listenerPort = 0
		return eBPFBackendOperationError("load eBPF cgroup programs", verifierErrorStage(err), err)
	}
	b.runtime.programs = programs
	if b.runtime.direct_tgid {
		b.selfBypass.verifyDirectCgroup()
	}
	return nil
}

func (b *CgroupBackend) loadCgroupObjectPrograms() ([]*CiliumEBPF.Program, error) {
	selections := make([]programSelection, 0, cgroupProgramCount)
	slots := make([]int, 0, cgroupProgramCount)
	for slot, definition := range cgroupProgramDefinitions {
		if !b.cgroupProgramEnabled(slot) {
			continue
		}
		selections = append(selections, programSelection{
			section:           b.cgroupProgramSection(slot),
			kernelProgramName: cgroupKernelProgramName(definition.kernelProgramName, b.runtime.slot.Index()),
		})
		slots = append(slots, slot)
	}
	normalSelections := selections
	normalSlots := slots
	selectedSpec, err := cgroupLoadSpec(b.runtime)
	if err != nil {
		return nil, err
	}
	loadSpec := withCgroupNetnsFilter(selectedSpec, b.netnsCookie)
	normalMaps := b.runtime.maps
	loaded, err := loadObjectPrograms(loadSpec, normalMaps, normalSelections)
	if err != nil && (b.runtime.getpeername4_supported || b.runtime.getpeername6_supported) {
		// The getpeername hooks are optional; a verifier that rejects them
		// must not take interception down with them.
		b.runtime.getpeername4_supported = false
		b.runtime.getpeername6_supported = false
		return b.loadCgroupObjectPrograms()
	}
	if err != nil && b.runtime.coarse_time_supported && coarseTimeUnavailable(err) {
		b.runtime.rejectSelection("udp_time", "coarse", "object_load", "coarse_object_load_failed", err)
		b.runtime.coarse_time_supported = false
		selectedSpec, err = cgroupLoadSpec(b.runtime)
		if err != nil {
			return nil, err
		}
		loadSpec = withCgroupNetnsFilter(selectedSpec, b.netnsCookie)
		loaded, err = loadObjectPrograms(loadSpec, normalMaps, normalSelections)
	}
	if err != nil {
		if b.runtime.udp_release_observer {
			b.runtime.rejectSelection("udp_release", "ringbuf", "object_load", "release_notification_program_load_failed", err)
			b.runtime.udp_release_fallback_reason = "release_notification_program_load_failed"
			if disableErr := b.disableUDPReleaseObserver(); disableErr != nil {
				return nil, E.Errors(err, disableErr)
			}
			return b.loadCgroupObjectPrograms()
		}
		if b.runtime.direct_tgid {
			b.runtime.direct_tgid = false
			b.selfBypassTGID = 0
			if b.selfBypass != nil {
				if fallbackErr := b.selfBypass.fallbackDirectCgroup(); fallbackErr != nil {
					return nil, E.Errors(err, E.Cause(fallbackErr, "activate cookie-based self-bypass fallback"))
				}
			}
			if b.listenerPort != 0 {
				if updateErr := b.updateCgroupControl(b.listenerPort); updateErr != nil {
					return nil, E.Errors(err, updateErr)
				}
			}
			return b.loadCgroupObjectPrograms()
		}
		return nil, err
	}
	programs := make([]*CiliumEBPF.Program, cgroupProgramCount)
	for index, slot := range normalSlots {
		programs[slot] = loaded[index]
	}
	if err = b.validateCgroupProgramSet(programs); err != nil {
		_ = closePrograms(programs)
		return nil, err
	}
	return programs, nil
}

func cgroupLoadSpec(runtimeState *cgroupRuntime) (func() (*CiliumEBPF.CollectionSpec, error), error) {
	variant, loaded := findCgroupObjectVariant(
		runtimeState.direct_tgid,
		runtimeState.bypass_marks,
		runtimeState.sk_storage,
		runtimeState.coarse_time_supported,
	)
	if !loaded {
		return nil, E.New("no generated cgroup object matches the selected feature set")
	}
	return variant.load, nil
}

type cgroupObjectVariant struct {
	name       string
	directTGID bool
	bypassMark bool
	skStorage  bool
	coarseTime bool
	load       func() (*CiliumEBPF.CollectionSpec, error)
}

// cgroupObjectVariants is the single runtime selection matrix for generated
// cgroup objects. Keep its four feature dimensions aligned with generate.go,
// native/cgroup_*.bpf.c, and the object-matrix tests below.
var cgroupObjectVariants = [...]cgroupObjectVariant{
	{name: "cgroup", load: loadCgroup},
	{name: "cgroup_mark", bypassMark: true, load: loadCgroupMark},
	{name: "cgroup_storage", skStorage: true, load: loadCgroupStorage},
	{name: "cgroup_mark_storage", bypassMark: true, skStorage: true, load: loadCgroupMarkStorage},
	{name: "cgroup_coarse", coarseTime: true, load: loadCgroupCoarse},
	{name: "cgroup_mark_coarse", bypassMark: true, coarseTime: true, load: loadCgroupMarkCoarse},
	{name: "cgroup_storage_coarse", skStorage: true, coarseTime: true, load: loadCgroupStorageCoarse},
	{name: "cgroup_mark_storage_coarse", bypassMark: true, skStorage: true, coarseTime: true, load: loadCgroupMarkStorageCoarse},
	{name: "cgroup_tgid", directTGID: true, load: loadCgroupTGID},
	{name: "cgroup_tgid_mark", directTGID: true, bypassMark: true, load: loadCgroupTGIDMark},
	{name: "cgroup_tgid_storage", directTGID: true, skStorage: true, load: loadCgroupTGIDStorage},
	{name: "cgroup_tgid_mark_storage", directTGID: true, bypassMark: true, skStorage: true, load: loadCgroupTGIDMarkStorage},
	{name: "cgroup_tgid_coarse", directTGID: true, coarseTime: true, load: loadCgroupTGIDCoarse},
	{name: "cgroup_tgid_mark_coarse", directTGID: true, bypassMark: true, coarseTime: true, load: loadCgroupTGIDMarkCoarse},
	{name: "cgroup_tgid_storage_coarse", directTGID: true, skStorage: true, coarseTime: true, load: loadCgroupTGIDStorageCoarse},
	{name: "cgroup_tgid_mark_storage_coarse", directTGID: true, bypassMark: true, skStorage: true, coarseTime: true, load: loadCgroupTGIDMarkStorageCoarse},
}

func findCgroupObjectVariant(directTGID, bypassMark, skStorage, coarseTime bool) (cgroupObjectVariant, bool) {
	for _, variant := range cgroupObjectVariants {
		if variant.directTGID == directTGID && variant.bypassMark == bypassMark &&
			variant.skStorage == skStorage && variant.coarseTime == coarseTime {
			return variant, true
		}
	}
	return cgroupObjectVariant{}, false
}

func (b *CgroupBackend) disableUDPReleaseObserver() error {
	if b.runtime == nil || !b.runtime.udp_release_observer {
		return nil
	}
	var closeErr error
	if b.runtime.udp_release_reader != nil {
		closeErr = b.runtime.udp_release_reader.Close()
		b.runtime.udp_release_reader = nil
	}
	b.runtime.udp_release_observer = false
	return E.Errors(closeErr, b.updateCgroupControl(b.listenerPort))
}

func coarseTimeUnavailable(err error) bool {
	return errors.Is(err, CiliumEBPF.ErrNotSupported) ||
		errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP)
}

func (b *CgroupBackend) validateCgroupProgramSet(programs []*CiliumEBPF.Program) error {
	if !b.runtime.enable_udp {
		return nil
	}
	if len(programs) <= cgroupProgramSocketRelease {
		return E.New("incomplete cgroup program set")
	}
	hasSocketRelease := programs[cgroupProgramSocketRelease] != nil
	if hasSocketRelease != b.runtime.socket_release_supported {
		return E.New(
			"inconsistent UDP cleanup program set: socket_release_program=", hasSocketRelease,
			", socket_release_probe=", b.runtime.socket_release_supported,
		)
	}
	return nil
}

func (b *CgroupBackend) cgroupProgramEnabled(slot int) bool {
	enableIPv4 := b.redirectIPv4.IsValid()
	enableIPv6 := b.enableIPv6
	switch slot {
	case cgroupProgramConnect4:
		return enableIPv4
	case cgroupProgramUDP4Sendmsg, cgroupProgramUDP4Recvmsg:
		return enableIPv4 && b.runtime.enable_udp
	case cgroupProgramConnect6:
		return enableIPv4 || enableIPv6
	case cgroupProgramUDP6Sendmsg, cgroupProgramUDP6Recvmsg:
		return (enableIPv4 || enableIPv6) && b.runtime.enable_udp
	case cgroupProgramSocketRelease:
		return b.runtime.enable_udp && b.runtime.socket_release_supported
	case cgroupProgramGetpeername4:
		return enableIPv4 && b.runtime.getpeername4_supported
	case cgroupProgramGetpeername6:
		return (enableIPv4 || enableIPv6) && b.runtime.getpeername6_supported
	default:
		return false
	}
}

func (b *CgroupBackend) cgroupProgramSection(slot int) string {
	protocolSuffix := ""
	if b.runtime.enable_tcp && !b.runtime.enable_udp {
		protocolSuffix = "_tcp"
	} else if !b.runtime.enable_tcp && b.runtime.enable_udp {
		protocolSuffix = "_udp"
	}
	switch slot {
	case cgroupProgramConnect4:
		return "cgroup/connect4_cookie" + protocolSuffix
	case cgroupProgramUDP4Sendmsg:
		return "cgroup/sendmsg4_cookie"
	case cgroupProgramUDP4Recvmsg:
		return "cgroup/recvmsg4"
	case cgroupProgramConnect6:
		if !b.enableIPv6 {
			return "cgroup/connect6_mapped_cookie" + protocolSuffix
		}
		return "cgroup/connect6_cookie" + protocolSuffix
	case cgroupProgramUDP6Sendmsg:
		if !b.enableIPv6 {
			return "cgroup/sendmsg6_mapped_cookie"
		}
		return "cgroup/sendmsg6_cookie"
	case cgroupProgramUDP6Recvmsg:
		if !b.enableIPv6 {
			return "cgroup/recvmsg6_mapped"
		}
		return "cgroup/recvmsg6"
	case cgroupProgramSocketRelease:
		if b.runtime.udp_release_observer {
			return "cgroup/sock_release_notify"
		}
		return "cgroup/sock_release_cookie"
	case cgroupProgramGetpeername4:
		return "cgroup/getpeername4"
	case cgroupProgramGetpeername6:
		if !b.enableIPv6 {
			return "cgroup/getpeername6_mapped"
		}
		return "cgroup/getpeername6"
	default:
		return ""
	}
}

func (b *CgroupBackend) updateCgroupControl(listenerPort uint16) error {
	enableTCP := b.runtime.enable_tcp
	enableUDP := b.runtime.enable_udp
	if b.health.rebuildRequired != nil {
		// Once invalidated, disable new connect/sendmsg interception while
		// preserving IPv4/IPv6 flags and listenerPort so recvmsg, getpeername,
		// and sock_release can still finish cleaning up existing sockets.
		enableTCP = false
		enableUDP = false
	}
	flags := policyVector{
		EnableTCP:          enableTCP,
		EnableUDP:          enableUDP,
		EnableIPv4:         b.redirectIPv4.IsValid(),
		EnableLocalIPv6:    b.enableIPv6,
		UIDPolicy:          b.runtime.uid_policy,
		UIDDefaultBypass:   b.runtime.uid_default_bypass,
		BypassIPv4:         b.runtime.bypass_ipv4_policy,
		BypassIPv6:         b.runtime.bypass_ipv6_policy,
		HostIPv4:           len(b.hostIPv4) > 0,
		HostIPv6:           b.enableIPv6 && len(b.hostIPv6) > 0,
		LocalBypassPort:    b.runtime.bypass_port_policy,
		ForceInterceptIPv4: b.forceIPv4,
		ForceInterceptIPv6: b.forceIPv6,
		BypassMark:         len(b.bypassMarks) > 0,
	}.cgroupFlags()
	if b.runtime.udp_release_observer {
		flags |= cgroupFlagUDPReleaseNotify
	}
	ipv4Prefix, ipv4HostMask := cgroupIPv4Redirect(b.redirectIPv4)
	control := cgroupControl{
		Flags:                flags,
		NetworkGeneration:    b.networkGeneration,
		UDPTimeoutSeconds:    b.udpTimeoutSeconds,
		RedirectIPv4Prefix:   ipv4Prefix,
		RedirectIPv4HostMask: ipv4HostMask,
		ListenerPort:         listenerPort,
		SelfBypassTGID:       b.selfBypassTGID,
		BypassMarkCount:      uint32(len(b.bypassMarks)),
	}
	for index, rule := range b.bypassMarks {
		if index >= len(control.BypassMarks) {
			break
		}
		control.BypassMarks[index] = cgroupMarkMatch{Mark: rule.Mark, Mask: rule.Mask}
	}
	if b.redirectIPv6.IsValid() {
		address := b.redirectIPv6.Addr().As16()
		copy(control.RedirectIPv6Prefix[:], address[:8])
	}
	key := uint32(0)
	return updateMap(b.runtime.control_map_fd, unsafe.Pointer(&key), unsafe.Pointer(&control))
}
