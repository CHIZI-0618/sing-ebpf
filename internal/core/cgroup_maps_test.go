//go:build with_ebpf && (linux || android)

package core

import (
	"fmt"
	"testing"
	"unsafe"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestCgroupSocketPeerStorageMapABI(t *testing.T) {
	key := cgroupSocketPeerStorageKeyType()
	value := cgroupSocketPeerStorageValueType()
	if key.TypeName() != "int" || value.TypeName() != "sb_ebpf_socket_peer_storage" {
		t.Fatalf("unexpected sk_storage BTF types: key=%s value=%s", key.TypeName(), value.TypeName())
	}
}

func TestCgroupNetworkGenerationABI(t *testing.T) {
	if size := unsafe.Sizeof(cgroupControl{}); size != 168 {
		t.Fatalf("unexpected cgroup control size: %d", size)
	}
	if offset := unsafe.Offsetof(cgroupControl{}.NetworkGeneration); offset != 4 {
		t.Fatalf("unexpected cgroup network generation offset: %d", offset)
	}
	if offset := unsafe.Offsetof(cgroupControl{}.SelfBypassTGID); offset != 32 {
		t.Fatalf("unexpected cgroup self-bypass TGID offset: %d", offset)
	}
	if offset := unsafe.Offsetof(cgroupControl{}.BypassMarkCount); offset != 36 {
		t.Fatalf("unexpected cgroup bypass mark count offset: %d", offset)
	}
	if offset := unsafe.Offsetof(cgroupControl{}.BypassMarks); offset != 40 {
		t.Fatalf("unexpected cgroup bypass marks offset: %d", offset)
	}
	if size := unsafe.Sizeof(udpFlowValue{}); size != 32 {
		t.Fatalf("unexpected cgroup UDP flow value size: %d", size)
	}
	if offset := unsafe.Offsetof(udpFlowValue{}.NetworkGeneration); offset != 28 {
		t.Fatalf("unexpected UDP flow network generation offset: %d", offset)
	}
	if size := unsafe.Sizeof(udpTokenReverseValue{}); size != 16 {
		t.Fatalf("unexpected UDP token reverse value size: %d", size)
	}
	if offset := unsafe.Offsetof(udpTokenReverseValue{}.NetworkGeneration); offset != 8 {
		t.Fatalf("unexpected UDP token reverse generation offset: %d", offset)
	}
}

func TestNetworkGenerationWrapAndNormalization(t *testing.T) {
	for _, testCase := range []struct {
		input, want uint32
	}{
		{0, 1},
		{1, 1},
		{0x7ffffffe, 0x7ffffffe},
		{0x7fffffff, 0x7fffffff},
		{0xffffffff, 0x7fffffff},
	} {
		if got := normalizeNetworkGeneration(testCase.input); got != testCase.want {
			t.Fatalf("normalizeNetworkGeneration(%#x)=%#x, want %#x", testCase.input, got, testCase.want)
		}
	}
	if got := nextNetworkGeneration(0x7fffffff); got != 1 {
		t.Fatalf("nextNetworkGeneration(max)=%d, want 1", got)
	}
}

func TestCgroupUDPMapConfigurationKeepsFlowCacheWithoutSocketRelease(t *testing.T) {
	capacity := DefaultCgroupMapCapacity()
	for _, socketReleaseSupported := range []bool{false, true} {
		layout := cgroupUDPMapConfiguration(true, socketReleaseSupported, capacity)
		if layout.flowCapacity != capacity.UDPFlow {
			t.Fatalf("socket_release=%v: flow capacity=%d, want %d", socketReleaseSupported, layout.flowCapacity, capacity.UDPFlow)
		}
	}
	if layout := cgroupUDPMapConfiguration(false, false, capacity); layout.flowCapacity != 1 {
		t.Fatalf("UDP-disabled layout changed flow capacity: got %d, want 1", layout.flowCapacity)
	}
}

func TestMapPressureLevels(t *testing.T) {
	metadata := mapMetadata{category: MapCategoryRuntime, admissionCritical: true}
	for _, testCase := range []struct {
		entries, capacity uint32
		failed            bool
		want              string
	}{
		{10, 100, false, "healthy"},
		{85, 100, false, "warning"},
		{95, 100, false, "degraded"},
		{0, 100, true, "unavailable"},
	} {
		if got := mapPressure(metadata, testCase.entries, testCase.capacity, testCase.failed); got != testCase.want {
			t.Fatalf("mapPressure(%+v, %d/%d, %v)=%q, want %q", metadata, testCase.entries, testCase.capacity, testCase.failed, got, testCase.want)
		}
	}
}

func TestConfiguredPolicyMapPressureIsNeutral(t *testing.T) {
	metadata := mapMetadata{category: MapCategoryConfiguredPolicy}
	if got := mapPressure(metadata, 10, 10, false); got != "configured" {
		t.Fatalf("configured map pressure = %q, want configured", got)
	}
	if got := mapPressure(metadata, 0, 10, true); got != "unavailable" {
		t.Fatalf("failed configured map pressure = %q, want unavailable", got)
	}
	if got := mapPressure(metadata, 95, 100, false); got != "configured" {
		t.Fatalf("fixed-capacity policy map pressure = %q, want configured", got)
	}
}

func TestMapMetadataIsBoundToLoaderResource(t *testing.T) {
	overrides := map[string]mapSpecOverride{
		"policy": configuredPolicyMap(mapSpecOverride{name: "renamed_policy"}),
		"state":  criticalRuntimeMap(mapSpecOverride{name: "renamed_state"}),
		"cache":  runtimeCacheMap(mapSpecOverride{name: "renamed_cache"}),
	}
	metadata := mapMetadataFromOverrides(overrides)
	if metadata["policy"].category != MapCategoryConfiguredPolicy ||
		metadata["state"].category != MapCategoryRuntime || !metadata["state"].admissionCritical ||
		metadata["cache"].evictionMode != mapEvictionLRUSafeCache {
		t.Fatalf("loader-owned metadata = %+v", metadata)
	}
}

func TestSharedSelfBypassMetadataIsConsistent(t *testing.T) {
	owners := []mapMetadata{
		selfBypassMapMetadata,
		{category: MapCategoryRuntime, admissionCritical: true, valueKind: mapValueSocketMetadata},
	}
	for _, metadata := range owners {
		if metadata != selfBypassMapMetadata {
			t.Fatalf("self-bypass metadata differs between owners: got=%+v want=%+v", metadata, selfBypassMapMetadata)
		}
	}

	overrides := map[string]mapSpecOverride{
		"cgroup_socket_bypass":     {name: "sb_cg_sock_byp"},
		"cgroup_udp_release_watch": {name: "sb_cg_rel_watch"},
	}
	setMapMetadata(overrides, selfBypassMapMetadata, "cgroup_socket_bypass")
	setMapMetadata(overrides, mapMetadata{category: MapCategoryRuntime}, "cgroup_udp_release_watch")
	metadata := mapMetadataFromOverrides(overrides)
	if metadata["cgroup_socket_bypass"].normalized() != selfBypassMapMetadata.normalized() {
		t.Fatalf("shared socket map metadata = %+v, want %+v", metadata["cgroup_socket_bypass"], selfBypassMapMetadata)
	}
	if metadata["cgroup_udp_release_watch"].category != MapCategoryRuntime ||
		metadata["cgroup_udp_release_watch"].admissionCritical {
		t.Fatalf("release watch metadata = %+v, want non-critical runtime", metadata["cgroup_udp_release_watch"])
	}
}

func TestKernelObjectNameLimit(t *testing.T) {
	for _, testCase := range []struct {
		name string
		ok   bool
	}{
		{name: "sb_cg_byp_port", ok: true},
		{name: "123456789012345", ok: true},
		{name: "1234567890123456", ok: false},
	} {
		err := validateKernelObjectName(testCase.name)
		if (err == nil) != testCase.ok {
			t.Errorf("validateKernelObjectName(%q) = %v, want ok=%v", testCase.name, err, testCase.ok)
		}
	}
}

func TestMapOccupancyStatusIgnoresNonApplicableMaps(t *testing.T) {
	if got := mapOccupancyStatus([]MapOccupancy{{Pressure: "unavailable"}, {Pressure: "warning"}}); got != "unknown" {
		t.Fatalf("warning hid incomplete collection: %s", got)
	}
	status := mapOccupancyStatus([]MapOccupancy{
		{Pressure: "not_applicable", Supported: false},
		{Pressure: "configured", Supported: true},
		{Pressure: "healthy", Supported: true},
	})
	if status != "pass" {
		t.Fatalf("map occupancy status = %q, want pass", status)
	}
	status = mapOccupancyStatus([]MapOccupancy{
		{Pressure: "not_applicable", Supported: false},
		{Pressure: "configured", Supported: true},
		{Pressure: "warning", Supported: true},
	})
	if status != "warning" {
		t.Fatalf("map occupancy status = %q, want warning", status)
	}
	status = mapOccupancyStatus([]MapOccupancy{
		{Pressure: "not_applicable", Supported: false},
		{Pressure: "recovery_failed", Supported: true, Error: "map key iteration aborted"},
	})
	if status != "degraded" {
		t.Fatalf("map occupancy status = %q, want degraded after recovery failure", status)
	}
}

func TestSocketMetadataEntryKinds(t *testing.T) {
	for _, testCase := range []struct {
		value uint32
		want  string
	}{
		{0, "zero_value"},
		{SocketMetadataSelfBypass, "self_bypass"},
		{SocketMetadataPolicyBypass, "policy_bypass"},
		{SocketMetadataPolicyIntercept, "policy_intercept"},
		{SocketMetadataSelfBypass | SocketMetadataPolicyBypass, "combined"},
		{1 << 31, "unknown_flags"},
	} {
		if got := socketMetadataEntryKind(testCase.value); got != testCase.want {
			t.Fatalf("socketMetadataEntryKind(%#x)=%q, want %q", testCase.value, got, testCase.want)
		}
	}
}

func TestMapAllocationAndOccupancySemantics(t *testing.T) {
	for _, testCase := range []struct {
		info       CiliumEBPF.MapInfo
		allocation string
		reason     string
	}{
		{CiliumEBPF.MapInfo{Type: CiliumEBPF.Hash}, "preallocated", ""},
		{CiliumEBPF.MapInfo{Type: CiliumEBPF.Hash, Flags: bpfFlagNoPrealloc}, "dynamic", ""},
		{CiliumEBPF.MapInfo{Type: CiliumEBPF.SkStorage}, "kernel_managed", "socket_lifetime_managed"},
		{CiliumEBPF.MapInfo{Type: CiliumEBPF.SockMap}, "not_applicable", "socket_registry_not_enumerable"},
		{CiliumEBPF.MapInfo{Type: CiliumEBPF.PerCPUArray}, "preallocated", "fixed_index_map"},
	} {
		if got := mapAllocationMode(&testCase.info); got != testCase.allocation {
			t.Errorf("mapAllocationMode(%s)=%q, want %q", testCase.info.Type, got, testCase.allocation)
		}
		if testCase.reason != "" {
			if got := mapOccupancyReason(testCase.info.Type); got != testCase.reason {
				t.Errorf("mapOccupancyReason(%s)=%q, want %q", testCase.info.Type, got, testCase.reason)
			}
		}
	}
}

func TestMapMetadataDistinguishesAssignmentOwnership(t *testing.T) {
	assignment := criticalRuntimeMap(mapSpecOverride{}).metadata
	if assignment.category != MapCategoryRuntime || assignment.evictionMode != mapEvictionNone || !assignment.admissionCritical {
		t.Fatalf("assignment metadata = %+v, want retained admission-critical runtime state", assignment)
	}
	cache := runtimeCacheMap(mapSpecOverride{}).metadata
	if cache.evictionMode != mapEvictionLRUSafeCache || cache.admissionCritical {
		t.Fatalf("auxiliary metadata = %+v, want safe LRU cache", cache)
	}
	self := criticalRuntimeMap(mapSpecOverride{}).metadata
	if self.evictionMode != mapEvictionNone || !self.admissionCritical {
		t.Fatalf("self-bypass metadata = %+v, want non-evicting admission-critical state", self)
	}
	cgroupBypass := criticalRuntimeMap(mapSpecOverride{}).metadata
	if cgroupBypass.evictionMode != mapEvictionNone || !cgroupBypass.admissionCritical {
		t.Fatalf("cgroup bypass metadata = %+v, want non-evicting admission-critical state", cgroupBypass)
	}
	policy := configuredPolicyMap(mapSpecOverride{}).metadata
	if policy.category != MapCategoryConfiguredPolicy || policy.evictionMode != mapEvictionNone {
		t.Fatalf("policy metadata = %+v, want configured non-evicting policy", policy)
	}
}

func TestCgroupDiagnosticsReportsEffectiveFallback(t *testing.T) {
	backend := &CgroupBackend{runtime: &cgroupRuntime{
		enable_udp:                  true,
		socket_release_supported:    true,
		udp_release_fallback_reason: "release_notification_program_load_failed",
	}}
	state := backend.Diagnostics()
	if state.Closed || state.UDP.ReleaseObserver || state.UDP.ReleaseFallbackReason != "release_notification_program_load_failed" || state.UDP.ReleaseProgram != "sb_ebpf_rel" {
		t.Fatalf("release path = %+v", state)
	}
}

func TestCgroupDiagnosticsClosedAndMixedAttachments(t *testing.T) {
	for _, backend := range []*CgroupBackend{nil, {}} {
		state := backend.Diagnostics()
		if !state.Closed || state.AttachMode != "disabled" || state.UDPTime != "disabled" || state.UDPStorage != "disabled" {
			t.Fatalf("closed runtime = %+v", state)
		}
	}
	backend := &CgroupBackend{cgroupPath: "/sys/fs/cgroup/example", runtime: &cgroupRuntime{
		enable_udp: true, coarse_time_supported: true, sk_storage: true,
		attached:     [cgroupProgramCount]bool{true, true},
		attach_modes: [cgroupProgramCount]string{"link_create", "legacy_multi", "legacy_exclusive"},
	}}
	state := backend.Diagnostics()
	if state.Closed || state.Path != backend.cgroupPath || state.AttachMode != "mixed" || state.UDPTime != "coarse" || state.UDPStorage != "socket_storage" {
		t.Fatalf("effective runtime = %+v", state)
	}
	if allocations := testing.AllocsPerRun(100, func() { backend.Diagnostics() }); allocations != 0 {
		t.Fatalf("snapshot allocations = %g, want zero", allocations)
	}
}

func TestSocketReleaseAttachPermissionFallsBack(t *testing.T) {
	for _, errno := range []error{unix.EPERM, unix.EACCES} {
		if !socketReleaseAttachUnavailable(fmt.Errorf("attach socket release: %w", errno)) {
			t.Fatalf("attach error %v did not select the LRU fallback", errno)
		}
		if socketReleaseUnavailable(errno) {
			t.Fatalf("permission error %v was treated as general socket-release unavailability", errno)
		}
		if !socketReleaseProbeUnavailable(errno) {
			t.Fatalf("permission error %v did not downgrade the optional probe", errno)
		}
	}
	if socketReleaseAttachUnavailable(unix.EBADF) {
		t.Fatal("unrelated socket-release attach error selected the LRU fallback")
	}
}

func TestSocketReleaseProbeKeepsRequiredPermissionErrorsFatal(t *testing.T) {
	if socketReleaseProbeUnavailable(unix.EBADF) {
		t.Fatal("unrelated probe error was downgraded")
	}
	if socketReleaseUnavailable(unix.EPERM) {
		t.Fatal("required attach classifier must not treat permission as generic absence")
	}
}

func TestCgroupAttachModeReportsOnlyAttachedPrograms(t *testing.T) {
	backend := &CgroupBackend{runtime: &cgroupRuntime{
		attached:     [cgroupProgramCount]bool{true, true, false},
		attach_modes: [cgroupProgramCount]string{"link_create", "legacy_exclusive"},
	}}
	if got := backend.AttachMode(); got != "mixed" {
		t.Fatalf("attach mode = %q, want mixed", got)
	}
	modes := backend.AttachModes()
	if modes[kernelProgramNameCgroupConnect4] != "link_create" || modes[kernelProgramNameCgroupSendmsg4] != "legacy_exclusive" {
		t.Fatalf("unexpected attach modes: %#v", modes)
	}
}
