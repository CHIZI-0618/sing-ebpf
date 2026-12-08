//go:build with_ebpf && (linux || android)

package core

import (
	"errors"

	E "github.com/sagernet/sing/common/exceptions"

	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// The sk_storage map is declared as a minimal bpf_map_def in the generated
// object because the program only needs the kernel socket as its key. Android
// GKI kernels nevertheless validate the full local-storage ABI at map-create
// time: a four-byte integer key, BPF_F_NO_PREALLOC, and non-zero BTF IDs for
// both key and value. Keep those types here, next to the override that uses
// them, so the object and loader share one documented ABI.
func cgroupSocketPeerStorageKeyType() btf.Type {
	return &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
}

func cgroupSocketPeerStorageValueType() btf.Type {
	u8 := &btf.Int{Name: "__u8", Size: 1, Encoding: btf.Unsigned}
	u16 := &btf.Int{Name: "__u16", Size: 2, Encoding: btf.Unsigned}
	u32 := &btf.Int{Name: "__u32", Size: 4, Encoding: btf.Unsigned}
	peer := &btf.Struct{
		Name: "sb_ebpf_udp_peer_value",
		Size: 20,
		Members: []btf.Member{
			{Name: "family", Type: u8, Offset: 0},
			{Name: "protocol", Type: u8, Offset: 8},
			{Name: "port", Type: u16, Offset: 16},
			{Name: "addr", Type: &btf.Array{Index: u32, Type: u8, Nelems: 16}, Offset: 32},
		},
	}
	return &btf.Struct{
		Name:    "sb_ebpf_socket_peer_storage",
		Size:    20,
		Members: []btf.Member{{Name: "peer", Type: peer, Offset: 0}},
	}
}

func prepareCgroupMaps(runtimeState *cgroupRuntime, capacity CgroupMapCapacity, uidEntries int, localPortEntries int, selfBypassMap *CiliumEBPF.Map, force dualStackCIDRPrefixes) error {
	// A failed sk_storage attempt is retried with the cookie-map object; only
	// the attempt that loads may report why release notification is off.
	runtimeState.udp_release_fallback_reason = ""
	udpLayout := cgroupUDPMapConfiguration(
		runtimeState.enable_udp,
		runtimeState.socket_release_supported,
		capacity,
	)
	tcpCapacity := uint32(1)
	udpCapacity := uint32(1)
	if runtimeState.enable_tcp {
		tcpCapacity = capacity.TCPRedirect
	}
	if runtimeState.enable_udp {
		udpCapacity = capacity.UDPRedirect
	}
	recoveryCapacity := min(udpCapacity, uint32(UDPRecoveryMapCapacity))
	uidCapacity := uint32(uidEntries)
	if uidCapacity == 0 {
		uidCapacity = 1
	}
	overrides := map[string]mapSpecOverride{
		"cgroup_control":           {name: "sb_cg_control", mapType: CiliumEBPF.Array, maxEntries: 1},
		"cgroup_tcp_redirect":      runtimeCacheMap(mapSpecOverride{name: "sb_cg_tcp", mapType: CiliumEBPF.LRUHash, maxEntries: tcpCapacity}),
		"cgroup_udp_redirect":      criticalRuntimeMap(mapSpecOverride{name: "sb_cg_udp", mapType: udpLayout.cleanupType, maxEntries: udpCapacity, flags: udpLayout.cleanupFlags}),
		"cgroup_udp_recovery":      runtimeCacheMap(mapSpecOverride{name: "sb_cg_recover", mapType: CiliumEBPF.LRUHash, maxEntries: recoveryCapacity}),
		"cgroup_udp_token":         criticalRuntimeMap(mapSpecOverride{name: "sb_cg_token", mapType: udpLayout.cleanupType, maxEntries: udpCapacity, flags: udpLayout.cleanupFlags}),
		"cgroup_udp_token_reverse": criticalRuntimeMap(mapSpecOverride{name: "sb_cg_token_rev", mapType: udpLayout.cleanupType, maxEntries: udpCapacity, flags: udpLayout.cleanupFlags}),
		"cgroup_udp_flow":          runtimeCacheMap(mapSpecOverride{name: "sb_cg_flow", mapType: CiliumEBPF.LRUHash, maxEntries: udpLayout.flowCapacity}),
		"cgroup_socket_bypass":     criticalRuntimeMap(mapSpecOverride{name: "sb_cg_sock_byp", mapType: CiliumEBPF.LRUHash, maxEntries: capacity.SocketBypass}),
		"cgroup_bypass_port":       configuredPolicyMap(mapSpecOverride{name: "sb_cg_byp_port", mapType: CiliumEBPF.Hash, maxEntries: max(uint32(localPortEntries), 1), flags: bpfFlagNoPrealloc}),
		"cgroup_uid_policy":        configuredPolicyMap(mapSpecOverride{name: "sb_cg_uid", mapType: CiliumEBPF.LPMTrie, maxEntries: uidCapacity, flags: bpfFlagNoPrealloc}),
		"cgroup_bypass_ipv4":       configuredPolicyMap(mapSpecOverride{name: "sb_cg_bypass4", mapType: CiliumEBPF.LPMTrie, maxEntries: maxDestinationCIDRPolicyEntries, flags: bpfFlagNoPrealloc}),
		"cgroup_bypass_ipv6":       configuredPolicyMap(mapSpecOverride{name: "sb_cg_bypass6", mapType: CiliumEBPF.LPMTrie, maxEntries: maxDestinationCIDRPolicyEntries, flags: bpfFlagNoPrealloc}),
		"cgroup_host_ipv4":         configuredPolicyMap(mapSpecOverride{name: "sb_cg_host4", mapType: CiliumEBPF.Hash, maxEntries: maxHostAddressPolicyEntries, flags: bpfFlagNoPrealloc}),
		"cgroup_host_ipv6":         configuredPolicyMap(mapSpecOverride{name: "sb_cg_host6", mapType: CiliumEBPF.Hash, maxEntries: maxHostAddressPolicyEntries, flags: bpfFlagNoPrealloc}),
		"cgroup_udp_release_watch": {
			name: "sb_cg_rel_watch", mapType: CiliumEBPF.Hash, maxEntries: 1, flags: bpfFlagNoPrealloc,
		},
		"cgroup_udp_release_stats": {
			name: "sb_cg_rel_stat", mapType: CiliumEBPF.PerCPUArray, maxEntries: cgroupUDPReleaseStatsCount,
		},
	}
	loadSpec := loadCgroup
	if runtimeState.sk_storage {
		overrides["cgroup_socket_peer_storage"] = mapSpecOverride{
			name: "sb_cg_sk_peer", mapType: CiliumEBPF.SkStorage,
			flags: bpfFlagNoPrealloc, keySize: 4, valueSize: 20,
			keyType: cgroupSocketPeerStorageKeyType(), valueType: cgroupSocketPeerStorageValueType(),
		}
		setMapMetadata(overrides, mapMetadata{category: MapCategoryRuntime}, "cgroup_socket_peer_storage")
		loadSpec = loadCgroupStorage
		if runtimeState.coarse_time_supported {
			loadSpec = loadCgroupStorageCoarse
		}
	} else {
		overrides["cgroup_tcp_peer"] = runtimeCacheMap(mapSpecOverride{name: "sb_cg_tcp_peer", mapType: CiliumEBPF.LRUHash, maxEntries: tcpCapacity})
		overrides["cgroup_udp_peer"] = criticalRuntimeMap(mapSpecOverride{name: "sb_cg_peer", mapType: udpLayout.peerType, maxEntries: udpLayout.peerCapacity, flags: udpLayout.peerFlags})
	}
	addForceMapOverrides(overrides, "cgroup", "sb_cg_force", force)
	if selfBypassMap != nil {
		// The temporary object map is replaced by the shared owner below.
		overrides["cgroup_socket_bypass"] = mapSpecOverride{
			name: "sb_cg_sock_byp", mapType: CiliumEBPF.Hash, maxEntries: 1, flags: bpfFlagNoPrealloc,
		}
		setMapMetadata(overrides, selfBypassMapMetadata, "cgroup_socket_bypass")
	}
	ringbufSupported := features.HaveMapType(CiliumEBPF.RingBuf) == nil
	if runtimeState.selections != nil {
		selection := runtimeState.selections["udp_release"]
		selection.Probed = probeStatus(runtimeState.socket_release_supported && ringbufSupported)
		runtimeState.selections["udp_release"] = selection
	}
	if runtimeState.socket_release_supported && !ringbufSupported {
		runtimeState.udp_release_fallback_reason = "ringbuf_unsupported"
	}
	if runtimeState.socket_release_supported && ringbufSupported {
		overrides["cgroup_udp_release_watch"] = mapSpecOverride{
			name: "sb_cg_rel_watch", mapType: CiliumEBPF.Hash, maxEntries: udpCapacity, flags: bpfFlagNoPrealloc,
		}
		overrides["cgroup_udp_release_events"] = mapSpecOverride{
			name: "sb_cg_rel_evt", mapType: CiliumEBPF.RingBuf, maxEntries: cgroupUDPReleaseRingSize,
		}
	}
	// Watch inserts are best effort in BPF. A full watch map must not make the
	// runtime appear admission-critical or degrade the whole map report.
	setMapMetadata(overrides, mapMetadata{category: MapCategoryRuntime}, "cgroup_udp_release_watch")
	var err error
	runtimeState.maps, err = loadObjectMaps(loadSpec, overrides)
	if err != nil && overrides["cgroup_udp_release_events"].mapType == CiliumEBPF.RingBuf {
		runtimeState.rejectSelection("udp_release", "ringbuf", "map_create", "ringbuf_map_load_failed", err)
		runtimeState.udp_release_fallback_reason = "ringbuf_map_load_failed"
		delete(overrides, "cgroup_udp_release_events")
		overrides["cgroup_udp_release_watch"] = mapSpecOverride{
			name: "sb_cg_rel_watch", mapType: CiliumEBPF.Hash, maxEntries: 1, flags: bpfFlagNoPrealloc,
		}
		setMapMetadata(overrides, mapMetadata{category: MapCategoryRuntime}, "cgroup_udp_release_watch")
		runtimeState.maps, err = loadObjectMaps(loadSpec, overrides)
	}
	if err != nil {
		return err
	}
	runtimeState.mapMetadata = mapMetadataFromOverrides(overrides)
	if selfBypassMap == nil {
		return E.New("missing eBPF self-bypass map")
	}
	sharedSelfBypassMap, err := selfBypassMap.Clone()
	if err != nil {
		return E.Cause(err, "clone eBPF self-bypass map")
	}
	if closeErr := runtimeState.maps["cgroup_socket_bypass"].Close(); closeErr != nil {
		_ = sharedSelfBypassMap.Close()
		return closeErr
	}
	runtimeState.maps["cgroup_socket_bypass"] = sharedSelfBypassMap
	if err = validateCgroupUDPCleanupMaps(runtimeState); err != nil {
		return err
	}
	if events := runtimeState.maps["cgroup_udp_release_events"]; events != nil {
		reader, readerErr := ringbuf.NewReader(events)
		if readerErr == nil {
			runtimeState.udp_release_reader = reader
			runtimeState.udp_release_observer = true
		} else {
			runtimeState.rejectSelection("udp_release", "ringbuf", "reader_create", "ringbuf_reader_unavailable", readerErr)
			runtimeState.udp_release_fallback_reason = "ringbuf_reader_unavailable"
			_ = events.Close()
			delete(runtimeState.maps, "cgroup_udp_release_events")
		}
	}
	runtimeState.control_map_fd = runtimeState.maps["cgroup_control"].FD()
	runtimeState.tcp_redirect_map_fd = runtimeState.maps["cgroup_tcp_redirect"].FD()
	runtimeState.udp_redirect_map_fd = runtimeState.maps["cgroup_udp_redirect"].FD()
	runtimeState.udp_recovery_map_fd = runtimeState.maps["cgroup_udp_recovery"].FD()
	runtimeState.udp_token_map_fd = runtimeState.maps["cgroup_udp_token"].FD()
	runtimeState.udp_token_reverse_map_fd = runtimeState.maps["cgroup_udp_token_reverse"].FD()
	if peerMap := runtimeState.maps["cgroup_udp_peer"]; peerMap != nil {
		runtimeState.udp_peer_map_fd = peerMap.FD()
	} else {
		runtimeState.udp_peer_map_fd = -1
	}
	runtimeState.udp_flow_map_fd = runtimeState.maps["cgroup_udp_flow"].FD()
	runtimeState.bypass_socket_cookie_map_fd = runtimeState.maps["cgroup_socket_bypass"].FD()
	runtimeState.uid_policy_map_fd = runtimeState.maps["cgroup_uid_policy"].FD()
	runtimeState.bypass_ipv4_cidr_map_fd = runtimeState.maps["cgroup_bypass_ipv4"].FD()
	runtimeState.bypass_ipv6_cidr_map_fd = runtimeState.maps["cgroup_bypass_ipv6"].FD()
	runtimeState.host_ipv4_map_fd = runtimeState.maps["cgroup_host_ipv4"].FD()
	runtimeState.host_ipv6_map_fd = runtimeState.maps["cgroup_host_ipv6"].FD()
	return nil
}

type cgroupUDPMapLayout struct {
	cleanupType  CiliumEBPF.MapType
	cleanupFlags uint32
	peerType     CiliumEBPF.MapType
	peerFlags    uint32
	peerCapacity uint32
	flowCapacity uint32
}

func cgroupUDPMapConfiguration(
	enableUDP bool,
	socketReleaseSupported bool,
	capacity CgroupMapCapacity,
) cgroupUDPMapLayout {
	layout := cgroupUDPMapLayout{
		cleanupType:  CiliumEBPF.Hash,
		cleanupFlags: bpfFlagNoPrealloc,
		peerType:     CiliumEBPF.Hash,
		peerFlags:    bpfFlagNoPrealloc,
		peerCapacity: 1,
		flowCapacity: 1,
	}
	if !enableUDP {
		return layout
	}
	layout.peerCapacity = capacity.UDPPeer
	layout.flowCapacity = capacity.UDPFlow
	if socketReleaseSupported {
		return layout
	}
	layout.cleanupType = CiliumEBPF.LRUHash
	layout.cleanupFlags = 0
	layout.peerType = CiliumEBPF.LRUHash
	layout.peerFlags = 0
	return layout
}

func validateCgroupUDPCleanupMaps(runtimeState *cgroupRuntime) error {
	if !runtimeState.enable_udp {
		return nil
	}
	expectedType := CiliumEBPF.LRUHash
	if runtimeState.socket_release_supported {
		expectedType = CiliumEBPF.Hash
	}
	for _, name := range []string{"cgroup_udp_redirect", "cgroup_udp_token", "cgroup_udp_token_reverse"} {
		mapInstance := runtimeState.maps[name]
		if mapInstance == nil {
			return E.New("missing UDP cleanup map ", name)
		}
		info, err := mapInstance.Info()
		if err != nil {
			return E.Cause(err, "inspect UDP cleanup map ", name)
		}
		if info.Type != expectedType {
			return E.New("invalid UDP cleanup map type for ", name, ": ", info.Type, ", expected ", expectedType)
		}
	}
	return nil
}

func probeSocketReleaseSupport(cgroupFD int) (bool, error) {
	program, err := CiliumEBPF.NewProgram(&CiliumEBPF.ProgramSpec{
		Name:       kernelProgramNameReleaseProbe,
		Type:       CiliumEBPF.CGroupSock,
		AttachType: CiliumEBPF.AttachCgroupInetSockRelease,
		License:    "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 1),
			asm.Return(),
		},
	})
	if err != nil {
		// Socket-release is an optional cleanup optimization. Some Android
		// kernels allow the cgroup data plane itself but reject loading this
		// optional attach type with EPERM/EACCES (SELinux or a vendor policy).
		// Treat only this optional probe as unavailable; required cgroup hooks
		// still report their permission errors to the caller.
		if socketReleaseProbeUnavailable(err) {
			return false, nil
		}
		return false, err
	}
	if err = attachProgramRawMultiOnly(cgroupFD, program, CiliumEBPF.AttachCgroupInetSockRelease); err != nil {
		closeErr := program.Close()
		if socketReleaseAttachUnavailable(err) {
			return false, closeErr
		}
		return false, E.Errors(err, closeErr)
	}
	detachErr := rawDetachProgram(cgroupFD, program, CiliumEBPF.AttachCgroupInetSockRelease)
	closeErr := program.Close()
	if detachErr != nil {
		return false, E.Errors(detachErr, closeErr)
	}
	if closeErr != nil {
		return false, closeErr
	}
	return true, nil
}

func socketReleaseProbeUnavailable(err error) bool {
	return socketReleaseUnavailable(err) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)
}

func socketReleaseUnavailable(err error) bool {
	return errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, linuxErrnoNotSupported)
}

func socketReleaseAttachUnavailable(err error) bool {
	return socketReleaseUnavailable(err) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)
}
