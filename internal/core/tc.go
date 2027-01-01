//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"net/netip"
	"slices"
	"sync"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"

	BPFGen "github.com/CHIZI-0618/sing-ebpf/internal/bpfgen"
	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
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

func PrepareTC(config TCConfig) (*TCBackend, error) {
	return prepareTC(config, false)
}

func prepareTC(config TCConfig, forceLegacyTCP bool) (*TCBackend, error) {
	if config.DeliveryInterface&tcDeliveryPeer != 0 {
		return nil, E.New("invalid TC delivery interface index")
	}
	if config.ListenerPort == 0 {
		return nil, E.New("invalid TC eBPF listener port")
	}
	if !config.EnableIPv4 && !config.EnableLocalIPv6 && !config.EnableSharedIPv6 {
		return nil, E.New("TC eBPF backend has no enabled address family")
	}
	if !config.EnableTCP && !config.EnableUDP {
		return nil, E.New("TC eBPF backend has no enabled protocol")
	}
	if !config.EnableLocal && !config.EnableShared {
		return nil, E.New("TC eBPF backend has no enabled data path")
	}
	if config.RoutingMark == 0 {
		config.RoutingMark = DefaultTCRoutingMark
	}
	if config.AssignmentCapacity == 0 {
		config.AssignmentCapacity = tcAssignmentCapacity
	} else if config.AssignmentCapacity > MaxConfigurableMapCapacity {
		return nil, E.New("invalid TC eBPF assignment map capacity: ", config.AssignmentCapacity)
	}
	bypassMarks, err := normalizeBypassMarks(config.BypassMarks)
	if err != nil {
		return nil, err
	}
	if len(bypassMarks) > 0 && !config.EnableLocal {
		return nil, E.New("TC eBPF bypass marks require the local data plane")
	}
	if config.FilterNetns && !config.EnableLocal {
		return nil, E.New("TC eBPF network namespace filtering requires the local data plane")
	}
	config.BypassMarks = bypassMarks
	config.netnsCookie, err = prepareTCNetnsFilter(config.FilterNetns, config.NetnsCookie)
	if err != nil {
		return nil, err
	}
	policy := config.Policy
	uidEntries := policy.uidEntries
	includeIPv4, includeIPv6 := policy.includeSource.ipv4, policy.includeSource.ipv6
	excludeIPv4, excludeIPv6 := policy.excludeSource.ipv4, policy.excludeSource.ipv6
	if err = checkLPMTriePolicyCompatibility(
		"TC eBPF UID and source CIDR",
		len(uidEntries)+len(includeIPv4)+len(includeIPv6)+len(excludeIPv4)+len(excludeIPv6),
	); err != nil {
		return nil, err
	}
	memlockErr := raiseMemlockLimit()
	mapOverrides := map[string]mapSpecOverride{
		"tc_control":             {name: "sb_tc_ctl", mapType: CiliumEBPF.Array, maxEntries: 1},
		"tc_bypass_marks":        {name: "sb_tc_byp_mark", mapType: CiliumEBPF.Array, maxEntries: 1},
		"tc_listener_sockets":    {name: "sb_tc_listen", mapType: CiliumEBPF.SockMap, maxEntries: 4},
		"tc_assignment":          {name: "sb_tc_assign", mapType: CiliumEBPF.Hash, maxEntries: config.AssignmentCapacity, flags: bpfFlagNoPrealloc},
		"tc_udp_lookup":          {name: "sb_tc_udplook", mapType: CiliumEBPF.Hash, maxEntries: config.AssignmentCapacity, flags: bpfFlagNoPrealloc},
		"tc_assignment_claim":    {name: "sb_tc_claim", mapType: CiliumEBPF.Hash, maxEntries: config.AssignmentCapacity, flags: bpfFlagNoPrealloc},
		"tc_stats":               {name: "sb_tc_stats", mapType: CiliumEBPF.PerCPUArray, maxEntries: tcStatCount},
		"tc_uid_policy":          {name: "sb_tc_uid", mapType: CiliumEBPF.LPMTrie, maxEntries: max(uint32(len(uidEntries)), 1), flags: bpfFlagNoPrealloc},
		"tc_local_bypass_ipv4":   {name: "sb_tc_lbypass4", mapType: CiliumEBPF.LPMTrie, maxEntries: maxDestinationCIDRPolicyEntries, flags: bpfFlagNoPrealloc},
		"tc_local_bypass_ipv6":   {name: "sb_tc_lbypass6", mapType: CiliumEBPF.LPMTrie, maxEntries: maxDestinationCIDRPolicyEntries, flags: bpfFlagNoPrealloc},
		"tc_shared_bypass_ipv4":  {name: "sb_tc_sbypass4", mapType: CiliumEBPF.LPMTrie, maxEntries: maxDestinationCIDRPolicyEntries, flags: bpfFlagNoPrealloc},
		"tc_shared_bypass_ipv6":  {name: "sb_tc_sbypass6", mapType: CiliumEBPF.LPMTrie, maxEntries: maxDestinationCIDRPolicyEntries, flags: bpfFlagNoPrealloc},
		"tc_include_source_ipv4": {name: "sb_tc_insrc4", mapType: CiliumEBPF.LPMTrie, maxEntries: max(uint32(len(includeIPv4)), 1), flags: bpfFlagNoPrealloc},
		"tc_include_source_ipv6": {name: "sb_tc_insrc6", mapType: CiliumEBPF.LPMTrie, maxEntries: max(uint32(len(includeIPv6)), 1), flags: bpfFlagNoPrealloc},
		"tc_exclude_source_ipv4": {name: "sb_tc_exsrc4", mapType: CiliumEBPF.LPMTrie, maxEntries: max(uint32(len(excludeIPv4)), 1), flags: bpfFlagNoPrealloc},
		"tc_exclude_source_ipv6": {name: "sb_tc_exsrc6", mapType: CiliumEBPF.LPMTrie, maxEntries: max(uint32(len(excludeIPv6)), 1), flags: bpfFlagNoPrealloc},
		"tc_include_source_mac":  {name: "sb_tc_insmac", mapType: CiliumEBPF.Hash, maxEntries: sourceMACMapCapacity(len(policy.includeSourceMAC))},
		"tc_exclude_source_mac":  {name: "sb_tc_exsmac", mapType: CiliumEBPF.Hash, maxEntries: sourceMACMapCapacity(len(policy.excludeSourceMAC))},
		"tc_host_ipv4":           {name: "sb_tc_host4", mapType: CiliumEBPF.Hash, maxEntries: maxHostAddressPolicyEntries, flags: bpfFlagNoPrealloc},
		"tc_host_ipv6":           {name: "sb_tc_host6", mapType: CiliumEBPF.Hash, maxEntries: maxHostAddressPolicyEntries, flags: bpfFlagNoPrealloc},
		"tc_local_bypass_port":   {name: "sb_tc_lport", mapType: CiliumEBPF.Hash, maxEntries: max(uint32(len(policy.localBypassPortEntries)), 1), flags: bpfFlagNoPrealloc},
		"tc_shared_bypass_port":  {name: "sb_tc_sport", mapType: CiliumEBPF.Hash, maxEntries: max(uint32(len(policy.sharedBypassPortEntries)), 1), flags: bpfFlagNoPrealloc},
	}
	addForceMapOverrides(mapOverrides, "tc_local", "sb_tc_lforce", policy.localForce)
	addForceMapOverrides(mapOverrides, "tc_shared", "sb_tc_sforce", policy.sharedForce)
	setMapMetadata(mapOverrides, mapMetadata{category: MapCategoryConfiguredPolicy},
		"tc_bypass_marks", "tc_uid_policy", "tc_local_bypass_ipv4", "tc_local_bypass_ipv6",
		"tc_shared_bypass_ipv4", "tc_shared_bypass_ipv6", "tc_include_source_ipv4",
		"tc_include_source_ipv6", "tc_exclude_source_ipv4", "tc_exclude_source_ipv6",
		"tc_include_source_mac", "tc_exclude_source_mac", "tc_host_ipv4", "tc_host_ipv6",
		"tc_local_bypass_port", "tc_shared_bypass_port")
	setMapMetadata(mapOverrides, mapMetadata{category: MapCategoryRuntime, admissionCritical: true},
		"tc_assignment", "tc_assignment_claim", "tc_udp_lookup")
	if config.EnableLocal {
		selfMapCapacity := uint32(selfBypassSocketCapacity)
		if config.SelfBypassMap != nil {
			// This map is replaced before programs are loaded. Avoid transiently
			// allocating a second full-size LRU map during every backend rebuild.
			selfMapCapacity = 1
		}
		mapOverrides["tc_self_sockets"] = mapSpecOverride{
			name: "sb_self_sockets", mapType: CiliumEBPF.Hash, maxEntries: selfMapCapacity, flags: bpfFlagNoPrealloc,
		}
		setMapMetadata(mapOverrides, selfBypassMapMetadata, "tc_self_sockets")
		if config.SelfBypassStorage != nil {
			mapOverrides["tc_self_storage"] = mapSpecOverride{
				name: "sb_self_store", mapType: CiliumEBPF.SkStorage,
				flags: bpfFlagNoPrealloc, keySize: 4, valueSize: 4,
				keyType: selfBypassStorageKeyType(), valueType: selfBypassStorageValueType(),
			}
			setMapMetadata(mapOverrides, mapMetadata{category: MapCategoryRuntime}, "tc_self_storage")
		}
	}
	legacyTCP := forceLegacyTCP || !config.EnableTCP
	mapOverrides["tc_return"] = mapSpecOverride{name: "sb_tc_return", mapType: CiliumEBPF.Hash, maxEntries: config.AssignmentCapacity}
	mapOverrides["tc_return_frag"] = mapSpecOverride{name: "sb_tc_rfrag", mapType: CiliumEBPF.LRUHash, maxEntries: min(config.AssignmentCapacity, 1024)}
	setMapMetadata(mapOverrides, mapMetadata{category: MapCategoryRuntime, admissionCritical: true}, "tc_return")
	setMapMetadata(mapOverrides, mapMetadata{category: MapCategoryRuntime, evictionMode: mapEvictionLRUSafeCache}, "tc_return_frag")
	useStorage := config.EnableLocal && config.SelfBypassStorage != nil
	storageAttempted := useStorage
	selections := BackendSelections{
		"tcp_listener":  {Requested: "sockmap", Probed: "unknown", Stage: "object_load"},
		"udp_listener":  {Requested: "sockmap", Probed: "unknown", Stage: "object_load"},
		"udp_sk_lookup": {Requested: "sk_lookup", Probed: "unknown", Stage: "object_load"},
	}
	if storageAttempted {
		selections["self_visibility"] = BackendSelection{Requested: "sk_storage", Probed: "unknown", Stage: "object_load"}
	}
	maps, loadedPrograms, selected, err := selectTCResources(tcLoadCandidate{LegacyTCP: legacyTCP, Storage: useStorage, Sockmap: true}, selections,
		func(candidate tcLoadCandidate) (map[string]*CiliumEBPF.Map, []*CiliumEBPF.Program, error) {
			return loadTCResources(config, mapOverrides, candidate, selections)
		})
	if err != nil {
		return nil, explainBPFPermissionError(err, memlockErr)
	}
	networkGeneration := config.NetworkGeneration
	if networkGeneration == 0 {
		networkGeneration = 1
	}
	controlValue := tcControl{
		Flags:             tcFlags(config, policy),
		DeliveryInterface: config.DeliveryInterface,
		RoutingMark:       config.RoutingMark,
		ListenerPort:      config.ListenerPort,
		NetworkGeneration: networkGeneration,
	}
	bypassPolicy := tcBypassPolicy{Count: uint32(len(bypassMarks))}
	copy(bypassPolicy.Marks[:], bypassMarks)
	if len(bypassMarks) > 0 {
		controlValue.Flags |= tcFlagBypassMark
	}
	if len(includeIPv4)+len(includeIPv6) > 0 {
		controlValue.Flags |= 1 << 12
	}
	if len(excludeIPv4)+len(excludeIPv6) > 0 {
		controlValue.Flags |= 1 << 13
	}
	if len(policy.includeSourceMAC) > 0 {
		controlValue.Flags |= 1 << 14
	}
	if len(policy.excludeSourceMAC) > 0 {
		controlValue.Flags |= 1 << 15
	}
	if len(policy.localInitialBypass.ipv4) > 0 {
		controlValue.Flags |= 1 << 8
	}
	if len(policy.localInitialBypass.ipv6) > 0 {
		controlValue.Flags |= 1 << 9
	}
	if len(policy.sharedInitialBypass.ipv4) > 0 {
		controlValue.Flags |= tcFlagSharedBypassIPv4
	}
	if len(policy.sharedInitialBypass.ipv6) > 0 {
		controlValue.Flags |= tcFlagSharedBypassIPv6
	}
	sharedRedirect := selections["shared_redirect"]
	delete(selections, "shared_redirect")
	backend := &TCBackend{
		sharedRedirect:      sharedRedirect,
		selections:          selections,
		runtime:             &tcRuntime{maps: maps, mapMetadata: mapMetadataFromOverrides(mapOverrides), programs: loadedPrograms},
		tcpListenerMap:      config.EnableTCP && !selected.LegacyTCP && selected.Sockmap,
		control:             controlValue,
		controlMapFD:        maps["tc_control"].FD(),
		bypassPolicy:        bypassPolicy,
		bypassPolicyMap:     maps["tc_bypass_marks"],
		bypassPolicyPending: true,
		flowStore: tcFlowStore{
			assignment: tcAssignmentStore{
				mapFD:       maps["tc_assignment"].FD(),
				udpLookupFD: maps["tc_udp_lookup"].FD(),
				capacity:    config.AssignmentCapacity,
			},
		},
		selfMapExternal:     config.EnableLocal && config.SelfBypassMap != nil,
		selfStorageExternal: selected.Storage,
		selfStorageActive:   selected.Storage,
		selfStorageFallback: func() string {
			if storageAttempted && !selected.Storage {
				return "tc_storage_object_load_failed"
			}
			return ""
		}(),
		udpEnabled:     config.EnableUDP,
		udpListenerMap: config.EnableUDP && selected.Sockmap,
		tcpListenerEnabled: [2]bool{
			config.EnableTCP && config.EnableIPv4,
			config.EnableTCP && (config.EnableLocalIPv6 || config.EnableSharedIPv6),
		},
		udpListenerEnabled: [2]bool{
			config.EnableUDP && config.EnableIPv4,
			config.EnableUDP && (config.EnableLocalIPv6 || config.EnableSharedIPv6),
		},
		bypassIPv4:       slices.Clone(policy.localInitialBypass.ipv4),
		bypassIPv6:       slices.Clone(policy.localInitialBypass.ipv6),
		sharedBypassIPv4: slices.Clone(policy.sharedInitialBypass.ipv4),
		sharedBypassIPv6: slices.Clone(policy.sharedInitialBypass.ipv6),
	}
	// From here, backend owns maps and loadedPrograms: giving up on either of the
	// steps below has to close it rather than just returning the step's error, or
	// what it already holds leaks. Close's own error is folded into the one
	// reported rather than discarded — calling Close does not by itself mean the
	// maps and programs it held were actually released, and an error out of it is
	// exactly the case where they may not have been.
	if err = backend.updateControlLocked(); err != nil {
		return nil, E.Errors(err, backend.Close())
	}
	if err = populateCompiledPolicyMaps(policyMapTargets{
		Scope:          "TC eBPF",
		LocalForceIPv4: maps["tc_local_force4"], LocalForceIPv6: maps["tc_local_force6"],
		SharedForceIPv4: maps["tc_shared_force4"], SharedForceIPv6: maps["tc_shared_force6"],
		UID:               maps["tc_uid_policy"],
		LocalPort:         maps["tc_local_bypass_port"],
		SharedPort:        maps["tc_shared_bypass_port"],
		LocalBypassIPv4:   maps["tc_local_bypass_ipv4"],
		LocalBypassIPv6:   maps["tc_local_bypass_ipv6"],
		SharedBypassIPv4:  maps["tc_shared_bypass_ipv4"],
		SharedBypassIPv6:  maps["tc_shared_bypass_ipv6"],
		IncludeSourceIPv4: maps["tc_include_source_ipv4"],
		IncludeSourceIPv6: maps["tc_include_source_ipv6"],
		ExcludeSourceIPv4: maps["tc_exclude_source_ipv4"],
		ExcludeSourceIPv6: maps["tc_exclude_source_ipv6"],
		IncludeSourceMAC:  maps["tc_include_source_mac"],
		ExcludeSourceMAC:  maps["tc_exclude_source_mac"],
	}, policy); err != nil {
		return nil, E.Errors(err, backend.Close())
	}
	if config.ICMPEchoReply {
		backend.icmpEchoReply, err = PrepareICMPEchoReply(
			config.EnableIPv4, config.EnableLocalIPv6, config.EnableSharedIPv6, policy,
		)
		if err != nil {
			return nil, E.Errors(err, backend.Close())
		}
	}
	return backend, nil
}

func loadTCResources(config TCConfig, baseOverrides map[string]mapSpecOverride, selected tcLoadCandidate, states BackendSelections) (map[string]*CiliumEBPF.Map, []*CiliumEBPF.Program, error) {
	mapOverrides := make(map[string]mapSpecOverride, len(baseOverrides))
	for name, override := range baseOverrides {
		mapOverrides[name] = override
	}
	// Keep the shared listener map for UDP even when TCP selected its legacy
	// direct lookup. UDP registration is independently optional and falls back
	// to sk_lookup_udp when a vendor kernel rejects the socket. A kernel that
	// cannot create SOCKMAP drops the map and loads a direct-lookup program.
	if !selected.Sockmap || (selected.LegacyTCP && !config.EnableUDP) {
		delete(mapOverrides, "tc_listener_sockets")
	}
	loadSpec := loadTC
	if selected.Storage {
		loadSpec = loadTCStorage
	} else {
		delete(mapOverrides, "tc_self_storage")
	}
	loadSpec = withTCNetnsFilter(loadSpec, config.netnsCookie)
	maps, err := loadObjectMaps(loadSpec, mapOverrides)
	if err != nil {
		return nil, nil, err
	}
	externalSelfMap := config.EnableLocal && config.SelfBypassMap != nil
	if externalSelfMap {
		createdMap := maps["tc_self_sockets"]
		maps["tc_self_sockets"] = config.SelfBypassMap
		_ = createdMap.Close()
	}
	externalSelfStorage := selected.Storage && config.SelfBypassStorage != nil
	if externalSelfStorage {
		createdMap := maps["tc_self_storage"]
		maps["tc_self_storage"] = config.SelfBypassStorage
		_ = createdMap.Close()
	}
	selections := make([]programSelection, 0, tcProgramCount)
	programIndexes := make([]int, 0, tcProgramCount)
	if config.EnableLocal {
		ethernet, rawIP := "classifier/local_egress_ethernet_isolated", "classifier/local_egress_raw_ip_isolated"
		if config.TrackProcess {
			ethernet += "_process"
			rawIP += "_process"
		}
		selections = append(selections, programSelection{section: ethernet, kernelProgramName: kernelProgramNameTCLocalEthernet}, programSelection{section: rawIP, kernelProgramName: kernelProgramNameTCLocalRawIP})
		programIndexes = append(programIndexes, tcProgramLocalEgressEthernet, tcProgramLocalEgressRawIP)
	}
	if config.EnableShared {
		selections = append(selections, programSelection{section: "classifier/shared_ingress_ethernet_isolated", kernelProgramName: kernelProgramNameTCSharedEthernet}, programSelection{section: "classifier/shared_ingress_raw_ip_isolated", kernelProgramName: kernelProgramNameTCSharedRawIP})
		programIndexes = append(programIndexes, tcProgramSharedIngressEthernet, tcProgramSharedIngressRawIP)
	}
	delivery := "classifier/isolated_delivery"
	deliverySKLookup := "classifier/isolated_delivery_sk_lookup"
	switch {
	case !config.EnableTCP && selected.Sockmap:
		delivery += "_udp"
		deliverySKLookup += "_udp"
	case !config.EnableTCP:
		delivery += "_udp_direct"
	case selected.LegacyTCP && selected.Sockmap && config.EnableUDP:
		delivery += "_legacy"
	case selected.LegacyTCP:
		delivery += "_direct"
	}
	selections = append(selections, programSelection{section: delivery, kernelProgramName: kernelProgramNameTCDelivery})
	programIndexes = append(programIndexes, tcProgramDeliveryIngress)
	if config.EnableUDP && selected.Sockmap {
		selections = append(selections, programSelection{section: deliverySKLookup, kernelProgramName: kernelProgramNameTCDeliverySKLookup})
		programIndexes = append(programIndexes, tcProgramDeliveryIngressSKLookup)
	}
	selections = append(selections, programSelection{section: "classifier/isolated_return", kernelProgramName: "sb_tc_return"})
	programIndexes = append(programIndexes, tcProgramIsolatedReturn)
	loadedPrograms, err := loadTCIngressPrograms(selections, states, func(selected []programSelection) ([]*CiliumEBPF.Program, error) {
		return loadObjectPrograms(loadSpec, maps, selected)
	})
	if err != nil {
		if externalSelfMap {
			// The caller's map is deleted from this map first so closeMaps below
			// does not reach it: it is not this function's to close, whether or
			// not the rest of the load succeeded.
			delete(maps, "tc_self_sockets")
		}
		if externalSelfStorage {
			delete(maps, "tc_self_storage")
		}
		// closeMaps closing something here does not mean the map it held is
		// actually gone — the same caveat as backend.Close() above — but a
		// failure out of it is still worth reporting alongside the load failure
		// that made this function give up, rather than being dropped.
		return nil, nil, E.Errors(err, closeMaps(maps))
	}
	programs := make([]*CiliumEBPF.Program, tcProgramCount)
	for index, program := range loadedPrograms {
		programs[programIndexes[index]] = program
	}
	if config.EnableUDP && selected.Sockmap {
		// SK_LOOKUP is an optional performance path. Loading it separately keeps
		// the established TC delivery program available on kernels that reject
		// this program type or its netns attachment.
		optional, optionalErr := loadObjectPrograms(loadSpec, maps, []programSelection{{
			section: "sk_lookup", kernelProgramName: kernelProgramNameUDPSKLookup,
		}})
		if optionalErr == nil {
			programs[tcProgramUDPSKLookup] = optional[0]
		} else {
			rejectBackend(states, "udp_sk_lookup", "sk_lookup", "object_load", "sk_lookup_program_load_failed", optionalErr)
		}
	}
	return maps, programs, nil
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

const (
	tcListenerUnregistered = iota
	tcListenerInSockmap
	tcListenerByPort
)

// RegisterTCPListener places a plain TCP listener in the SOCKMAP. A SOCKMAP
// rejects MPTCP sockets, which Go listeners use by default since Go 1.24, so
// an MPTCP listener is left out of it and the programs find its TCP subflow
// listener by port instead; that requires a wildcard bind. Registration must
// precede exposing/attaching any program. Any other listener rejection can
// still select direct lookup even when a synthetic probe or SOCKMAP creation
// succeeded (socket protocol and namespace both matter).
func (b *TCBackend) RegisterTCPListener(ipv6 bool, fd int) error {
	b.access.Lock()
	defer b.access.Unlock()
	if !b.tcpListenerMap {
		return nil
	}
	if fd < 0 {
		return E.New("invalid TC eBPF listener socket")
	}
	key := uint32(tcListenerTCP4)
	if ipv6 {
		key = tcListenerTCP6
	}
	value := uint32(fd)
	if err := b.requireUsableLocked(); err != nil {
		return err
	}
	listenerMapFD := b.runtime.maps["tc_listener_sockets"].FD()
	if protocol, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL); err == nil && protocol == unix.IPPROTO_MPTCP {
		// Deleting an empty SOCKMAP slot reports EINVAL rather than ENOENT.
		if err = deleteMap(listenerMapFD, unsafe.Pointer(&key)); err != nil &&
			!errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.EINVAL) {
			return E.Cause(err, "unregister previous TC eBPF TCP listener")
		}
		b.tcpListenerModes[key] = tcListenerByPort
		rejectBackend(b.selections, "tcp_listener", "sockmap", "socket_protocol", "mptcp_listener", nil)
		return nil
	}
	if err := updateMap(listenerMapFD, unsafe.Pointer(&key), unsafe.Pointer(&value)); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) && !b.programsExposed && b.control.Enabled == 0 {
			if fallbackErr := b.useDirectTCPListenersLocked(); fallbackErr == nil {
				rejectBackend(b.selections, "tcp_listener", "sockmap", "registration", "tcp_sockmap_registration_failed", err)
				return nil
			} else {
				return E.Errors(E.Cause(err, "register TC eBPF TCP listener"), fallbackErr)
			}
		}
		return E.Cause(err, "register TC eBPF TCP listener")
	}
	b.tcpListenerModes[key] = tcListenerInSockmap
	return nil
}

// RegisterUDPListener places a UDP listener in the optional SOCKMAP fast
// path. A failed update is deliberately non-fatal: the delivery program keeps
// its sk_lookup_udp fallback, which is required for vendor kernels that accept
// TCP listeners in SOCKMAP but reject UDP listeners or sockets from this
// namespace.
func (b *TCBackend) RegisterUDPListener(ipv6 bool, fd int) error {
	b.access.Lock()
	defer b.access.Unlock()
	if !b.udpListenerMap {
		return nil
	}
	if fd < 0 {
		return E.New("invalid TC eBPF UDP listener socket")
	}
	key := uint32(tcListenerUDP4)
	mode := 0
	if ipv6 {
		key = tcListenerUDP6
		mode = 1
	}
	if err := b.requireUsableLocked(); err != nil {
		return err
	}
	listenerMap, loaded := b.runtime.maps["tc_listener_sockets"]
	if !loaded || listenerMap == nil {
		b.udpListenerMap = false
		b.udpListenerModes[mode] = tcListenerByPort
		rejectBackend(b.selections, "udp_listener", "sockmap", "registration", "udp_listener_map_unavailable", nil)
		return nil
	}
	listenerMapFD := listenerMap.FD()
	value := uint32(fd)
	if err := updateMap(listenerMapFD, unsafe.Pointer(&key), unsafe.Pointer(&value)); err != nil {
		// This path is an optimization only. Clear the slot if a previous
		// registration existed, then let the BPF program use sk_lookup_udp.
		_ = deleteMap(listenerMapFD, unsafe.Pointer(&key))
		b.udpListenerModes[mode] = tcListenerByPort
		rejectBackend(b.selections, "udp_listener", "sockmap", "registration", "udp_sockmap_registration_failed", err)
		return nil
	}
	b.udpListenerModes[mode] = tcListenerInSockmap
	return nil
}

// UDPListenerLookupMode reports the effective UDP listener lookup path. It
// uses the same sockmap/direct/mixed vocabulary as TCP, but is tracked
// independently because UDP registration can fail while TCP succeeds.
func (b *TCBackend) UDPListenerLookupMode() string {
	b.access.RLock()
	defer b.access.RUnlock()
	return b.udpListenerLookupModeLocked()
}

func (b *TCBackend) udpListenerLookupModeLocked() string {
	if b.control.Flags&tcFlagUDP == 0 {
		return ""
	}
	if !b.udpListenerMap {
		return "direct"
	}
	var inSockmap, byPort, unregistered bool
	for family, mode := range b.udpListenerModes {
		if !b.udpListenerEnabled[family] {
			continue
		}
		switch mode {
		case tcListenerInSockmap:
			inSockmap = true
		case tcListenerByPort:
			byPort = true
		case tcListenerUnregistered:
			unregistered = true
		}
	}
	switch {
	case byPort && inSockmap:
		return "mixed"
	case byPort:
		return "direct"
	case unregistered:
		return "direct"
	default:
		return "sockmap"
	}
}

// UDPSKLookupReady reports whether the optional private-netns SK_LOOKUP path
// has both a loaded program and every enabled UDP listener in its SOCKMAP.
// Runtime attachment is still authoritative: a vendor kernel may load the
// program but reject BPF_LINK_CREATE for the target namespace.
func (b *TCBackend) UDPSKLookupReady() bool {
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil || b.runtime.programs[tcProgramUDPSKLookup] == nil {
		return false
	}
	for family, enabled := range b.udpListenerEnabled {
		if enabled && b.udpListenerModes[family] != tcListenerInSockmap {
			return false
		}
	}
	return b.udpListenerEnabled[0] || b.udpListenerEnabled[1]
}

// UDPEnabled reports whether this backend owns a UDP listener path. It keeps
// optional SK_LOOKUP diagnostics quiet for TCP-only runtimes. A direct UDP
// lookup path is still enabled without the SOCKMAP fast path.
func (b *TCBackend) UDPEnabled() bool {
	if b == nil {
		return false
	}
	b.access.RLock()
	defer b.access.RUnlock()
	return b.udpEnabled
}

func (b *TCBackend) useDirectTCPListenersLocked() error {
	if b.programsExposed || b.control.Enabled != 0 {
		return E.New("cannot replace exposed TC listener programs")
	}
	var selections []programSelection
	var indexes []int
	add := func(index int, section, name string) {
		if b.runtime.programs[index] != nil {
			indexes = append(indexes, index)
			selections = append(selections, programSelection{section: section, kernelProgramName: name})
		}
	}
	add(tcProgramDeliveryIngress, "classifier/isolated_delivery_legacy", kernelProgramNameTCDelivery)
	programs, err := loadObjectPrograms(loadTC, b.runtime.maps, selections)
	if err != nil {
		return err
	}
	var closeErr error
	for n, index := range indexes {
		closeErr = E.Errors(closeErr, b.runtime.programs[index].Close())
		b.runtime.programs[index] = programs[n]
	}
	b.tcpListenerMap = false
	return closeErr
}

// TCPListenerLookupMode reports "sockmap" or "direct", or "mixed" when one
// registered listener family is in the SOCKMAP and the other is found by port.
func (b *TCBackend) TCPListenerLookupMode() string {
	b.access.RLock()
	defer b.access.RUnlock()
	return b.tcpListenerLookupModeLocked()
}

func (b *TCBackend) tcpListenerLookupModeLocked() string {
	if !b.tcpListenerMap {
		return "direct"
	}
	var inSockmap, byPort bool
	for _, mode := range b.tcpListenerModes {
		switch mode {
		case tcListenerInSockmap:
			inSockmap = true
		case tcListenerByPort:
			byPort = true
		}
	}
	switch {
	case byPort && inSockmap:
		return "mixed"
	case byPort:
		return "direct"
	default:
		return "sockmap"
	}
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

// UpdateLocalDestinationDecisions applies final local pass decisions. The
// backend does not interpret the reason for a pass action.
func (b *TCBackend) UpdateLocalDestinationDecisions(decisions []CIDRDecision) (bool, error) {
	policy, err := compileDestinationPassDecisions(decisions)
	if err != nil {
		return false, err
	}
	return b.updateDestinationCIDRPolicy(policy, false)
}

// UpdateSharedDestinationDecisions applies final shared pass decisions. The
// backend does not interpret the reason for a pass action.
func (b *TCBackend) UpdateSharedDestinationDecisions(decisions []CIDRDecision) (bool, error) {
	policy, err := compileDestinationPassDecisions(decisions)
	if err != nil {
		return false, err
	}
	return b.updateDestinationCIDRPolicy(policy, true)
}

func (b *TCBackend) updateDestinationCIDRPolicy(policy dualStackCIDRPrefixes, shared bool) (bool, error) {
	if len(policy.ipv4) > maxDestinationCIDRPolicyEntries || len(policy.ipv6) > maxDestinationCIDRPolicyEntries {
		return false, E.New("TC eBPF bypass CIDR policy exceeds map capacity")
	}
	if err := checkLPMTriePolicyCompatibility("TC eBPF bypass CIDR", len(policy.ipv4)+len(policy.ipv6)); err != nil {
		return false, err
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.requireUsableLocked(); err != nil {
		return false, err
	}
	ipv4MapName, ipv6MapName := "tc_local_bypass_ipv4", "tc_local_bypass_ipv6"
	previousIPv4, previousIPv6 := b.bypassIPv4, b.bypassIPv6
	flagIPv4, flagIPv6 := uint32(1<<8), uint32(1<<9)
	if shared {
		ipv4MapName, ipv6MapName = "tc_shared_bypass_ipv4", "tc_shared_bypass_ipv6"
		previousIPv4, previousIPv6 = b.sharedBypassIPv4, b.sharedBypassIPv6
		flagIPv4, flagIPv6 = tcFlagSharedBypassIPv4, tcFlagSharedBypassIPv6
	}
	changed, err := replaceDualStackCIDRPolicy(
		b.runtime.maps[ipv4MapName],
		b.runtime.maps[ipv6MapName],
		dualStackCIDRPrefixes{previousIPv4, previousIPv6},
		policy,
		"TC ",
		"bypass CIDR",
	)
	if err != nil {
		// The replace helper rolls its own partial work back. When that rollback
		// fails too the maps hold neither policy and there is no state left to
		// compute the next incremental update from, so the backend has to be
		// marked unusable here rather than waiting for the control update below.
		if policyRollbackFailed(err) {
			return false, b.invalidateLocked("bypass CIDR policy", err)
		}
		return false, err
	}
	previousFlags := b.control.Flags
	if shared {
		b.sharedBypassIPv4 = slices.Clone(policy.ipv4)
		b.sharedBypassIPv6 = slices.Clone(policy.ipv6)
	} else {
		b.bypassIPv4 = slices.Clone(policy.ipv4)
		b.bypassIPv6 = slices.Clone(policy.ipv6)
	}
	if len(policy.ipv4) > 0 {
		b.control.Flags |= flagIPv4
	} else {
		b.control.Flags &^= flagIPv4
	}
	if len(policy.ipv6) > 0 {
		b.control.Flags |= flagIPv6
	} else {
		b.control.Flags &^= flagIPv6
	}
	if err = b.updateControlLocked(); err != nil {
		// The policy maps are already live while the control flags that gate them
		// are not, and the programs read the flag before the map, so leaving this
		// half-applied changes what the data plane matches. Put the maps back.
		_, restoreErr := replaceDualStackCIDRPolicy(
			b.runtime.maps[ipv4MapName],
			b.runtime.maps[ipv6MapName],
			dualStackCIDRPrefixes(policy),
			dualStackCIDRPrefixes{previousIPv4, previousIPv6},
			"TC ",
			"bypass CIDR",
		)
		if restoreErr != nil {
			// The maps hold neither the old nor the new policy now. Restoring the
			// in-memory fields would make the next incremental update diff against
			// a state the kernel is not in and skip the entries that need
			// repairing, so leave them and refuse further use instead.
			return false, b.invalidateLocked(
				"bypass CIDR policy",
				policyUpdateError(err, restoreErr),
			)
		}
		if shared {
			b.sharedBypassIPv4, b.sharedBypassIPv6 = previousIPv4, previousIPv6
		} else {
			b.bypassIPv4, b.bypassIPv6 = previousIPv4, previousIPv6
		}
		b.control.Flags = previousFlags
		return false, err
	}
	return changed, nil
}

func (b *TCBackend) UpdateHostAddresses(addresses []netip.Addr) error {
	if b == nil {
		return errBackendClosed
	}
	ipv4, ipv6 := compileHostAddresses(addresses)
	if len(ipv4) > maxHostAddressPolicyEntries || len(ipv6) > maxHostAddressPolicyEntries {
		return E.New("TC eBPF host address policy exceeds map capacity")
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.requireUsableLocked(); err != nil {
		return err
	}
	err := replaceHostAddressPolicy(
		b.runtime.maps["tc_host_ipv4"],
		b.runtime.maps["tc_host_ipv6"],
		b.hostIPv4,
		b.hostIPv6,
		ipv4,
		ipv6,
	)
	if err != nil {
		// The replace helper rolls its own partial work back. When that rollback
		// fails too the maps hold neither policy and there is no state left to
		// compute the next incremental update from, so the backend has to be
		// marked unusable here rather than waiting for the control update below.
		if policyRollbackFailed(err) {
			return b.invalidateLocked("host address policy", err)
		}
		return err
	}
	previousIPv4, previousIPv6 := b.hostIPv4, b.hostIPv6
	previousFlags := b.control.Flags
	b.hostIPv4 = slices.Clone(ipv4)
	b.hostIPv6 = slices.Clone(ipv6)
	if len(b.hostIPv4) > 0 {
		b.control.Flags |= 1 << 16
	} else {
		b.control.Flags &^= 1 << 16
	}
	if len(b.hostIPv6) > 0 {
		b.control.Flags |= 1 << 17
	} else {
		b.control.Flags &^= 1 << 17
	}
	if err = b.updateControlLocked(); err != nil {
		// host_selected() checks SB_TC_FLAG_HOST_IPV4/IPV6 before it looks the
		// address up, so a populated map behind a stale flag is not a bookkeeping
		// mismatch: the host-address check is skipped entirely. Roll the maps back
		// to the state the flags still describe.
		restoreErr := replaceHostAddressPolicy(
			b.runtime.maps["tc_host_ipv4"],
			b.runtime.maps["tc_host_ipv6"],
			ipv4,
			ipv6,
			previousIPv4,
			previousIPv6,
		)
		if restoreErr != nil {
			return b.invalidateLocked(
				"host address policy",
				policyUpdateError(err, restoreErr),
			)
		}
		b.hostIPv4, b.hostIPv6 = previousIPv4, previousIPv6
		b.control.Flags = previousFlags
		return err
	}
	return nil
}

func (b *TCBackend) LocalEgressProgramFD(framing TCLinkFraming) int {
	switch framing {
	case TCLinkFramingEthernet:
		return b.programFD(tcProgramLocalEgressEthernet)
	case TCLinkFramingRawIP:
		return b.programFD(tcProgramLocalEgressRawIP)
	default:
		return -1
	}
}

func (b *TCBackend) LocalEgressProgram(framing TCLinkFraming) *CiliumEBPF.Program {
	switch framing {
	case TCLinkFramingEthernet:
		return b.program(tcProgramLocalEgressEthernet)
	case TCLinkFramingRawIP:
		return b.program(tcProgramLocalEgressRawIP)
	default:
		return nil
	}
}

func (b *TCBackend) SharedIngressProgramFD(framing TCLinkFraming) int {
	switch framing {
	case TCLinkFramingEthernet:
		return b.programFD(tcProgramSharedIngressEthernet)
	case TCLinkFramingRawIP:
		return b.programFD(tcProgramSharedIngressRawIP)
	default:
		return -1
	}
}

func (b *TCBackend) SharedIngressProgram(framing TCLinkFraming) *CiliumEBPF.Program {
	switch framing {
	case TCLinkFramingEthernet:
		return b.program(tcProgramSharedIngressEthernet)
	case TCLinkFramingRawIP:
		return b.program(tcProgramSharedIngressRawIP)
	default:
		return nil
	}
}

func (b *TCBackend) DeliveryIngressProgramFD() int { return b.programFD(tcProgramDeliveryIngress) }
func (b *TCBackend) DeliveryIngressSKLookupProgramFD() int {
	return b.programFD(tcProgramDeliveryIngressSKLookup)
}
func (b *TCBackend) UDPSKLookupProgram() *CiliumEBPF.Program {
	return b.program(tcProgramUDPSKLookup)
}
func (b *TCBackend) IsolatedReturnProgramFD() int { return b.programFD(tcProgramIsolatedReturn) }

// LoadNetkitDeliveryPrograms borrows the runtime maps and returns caller-owned
// programs. Native hooks run on transmit: primary delivers to the private peer,
// peer returns to the host. They share the TC packet logic and action ABI.
func (b *TCBackend) LoadNetkitDeliveryPrograms(privateIngress, reservedHeadroom bool) ([]*CiliumEBPF.Program, error) {
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.requireUsableLocked(); err != nil {
		return nil, err
	}
	load := loadTC
	if b.selfStorageActive {
		load = loadTCStorage
	}
	deliveryAttach := CiliumEBPF.AttachNetkitPrimary
	if privateIngress {
		deliveryAttach = CiliumEBPF.AttachTCXIngress
	}
	reply := "classifier/isolated_return"
	if reservedHeadroom {
		reply = "classifier/netkit_reserved_return"
	}
	return loadObjectPrograms(load, b.runtime.maps, []programSelection{
		{section: "classifier/isolated_netkit_delivery", kernelProgramName: "sb_nk_deliver", attachType: deliveryAttach},
		{section: reply, kernelProgramName: "sb_nk_return", attachType: CiliumEBPF.AttachNetkitPeer},
	})
}

// PrivateLookupReady requires every enabled listener to be registered in the
// SOCKMAP. Native transmit hooks cannot assign sockets in the peer namespace.
func (b *TCBackend) PrivateLookupReady() bool {
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil {
		return false
	}
	for family := range 2 {
		if b.tcpListenerEnabled[family] && (!b.tcpListenerMap || b.tcpListenerModes[family] != tcListenerInSockmap) {
			return false
		}
		if b.udpListenerEnabled[family] && (!b.udpListenerMap || b.udpListenerModes[family] != tcListenerInSockmap) {
			return false
		}
	}
	return b.control.Flags&(tcFlagTCP|tcFlagUDP) != 0
}

func (b *TCBackend) NetworkGeneration() uint32 {
	b.access.RLock()
	defer b.access.RUnlock()
	return b.control.NetworkGeneration
}

// LoadPrivateLookup creates a caller-owned, frozen entry gate. Retiring a
// generation revokes it; callers must create a fresh delivery pair and gate.
func (b *TCBackend) LoadPrivateLookup(ifindex, generation uint32) (*CiliumEBPF.Collection, error) {
	b.access.RLock()
	defer b.access.RUnlock()
	if err := b.requireUsableLocked(); err != nil {
		return nil, err
	}
	if ifindex == 0 || generation != b.control.NetworkGeneration {
		return nil, E.New("stale private delivery entry")
	}
	spec, err := BPFGen.LoadPrivateLookup()
	if err != nil {
		return nil, err
	}
	spec.Maps["private_control_map"].Name = "sb_private_ctl"
	spec.Maps["private_listeners"].Name = "sb_private_sock"
	spec.Maps["private_entry_map"].Name = "sb_private_gate"
	spec.Programs["sing_ebpf_private_lookup"].Name = "sb_private_lkup"
	objects, err := CiliumEBPF.NewCollectionWithOptions(spec, CiliumEBPF.CollectionOptions{
		MapReplacements: map[string]*CiliumEBPF.Map{
			"private_control_map": b.runtime.maps["tc_control"],
			"private_listeners":   b.runtime.maps["tc_listener_sockets"],
		},
	})
	if err != nil {
		return nil, err
	}
	gate := objects.Maps["private_entry_map"]
	if err = gate.Put(uint32(0), [2]uint32{ifindex, generation}); err == nil {
		err = gate.Freeze()
	}
	if err != nil {
		objects.Close()
		return nil, err
	}
	return objects, nil
}

func (b *TCBackend) DeliveryIngressProgram(skLookup bool) *CiliumEBPF.Program {
	if skLookup {
		return b.program(tcProgramDeliveryIngressSKLookup)
	}
	return b.program(tcProgramDeliveryIngress)
}

func (b *TCBackend) IsolatedReturnProgram() *CiliumEBPF.Program {
	return b.program(tcProgramIsolatedReturn)
}

func (b *TCBackend) programFD(index int) int {
	if b == nil {
		return -1
	}
	b.access.Lock()
	defer b.access.Unlock()
	if b.runtime == nil || index < 0 || index >= len(b.runtime.programs) || b.runtime.programs[index] == nil {
		return -1
	}
	b.programsExposed = true
	return b.runtime.programs[index].FD()
}

func (b *TCBackend) program(index int) *CiliumEBPF.Program {
	if b == nil {
		return nil
	}
	b.access.Lock()
	defer b.access.Unlock()
	if b.runtime == nil || index < 0 || index >= len(b.runtime.programs) {
		return nil
	}
	b.programsExposed = true
	return b.runtime.programs[index]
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
