//go:build with_ebpf && (linux || android)

package core

import (
	"slices"

	E "github.com/sagernet/sing/common/exceptions"

	CiliumEBPF "github.com/cilium/ebpf"
)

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
	// The unified object references the UDP mirror even for TCP-only
	// backends. Keep a valid map but avoid allocating unused hash buckets.
	udpLookupCapacity := config.AssignmentCapacity
	if !config.EnableUDP {
		udpLookupCapacity = 1
	}
	mapOverrides := map[string]mapSpecOverride{
		"tc_control":             {name: "sb_tc_ctl", mapType: CiliumEBPF.Array, maxEntries: 1},
		"tc_bypass_marks":        {name: "sb_tc_byp_mark", mapType: CiliumEBPF.Array, maxEntries: 1},
		"tc_listener_sockets":    {name: "sb_tc_listen", mapType: CiliumEBPF.SockMap, maxEntries: 4},
		"tc_assignment":          {name: "sb_tc_assign", mapType: CiliumEBPF.Hash, maxEntries: config.AssignmentCapacity, flags: bpfFlagNoPrealloc},
		"tc_udp_lookup":          {name: "sb_tc_udplook", mapType: CiliumEBPF.Hash, maxEntries: udpLookupCapacity, flags: bpfFlagNoPrealloc},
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
