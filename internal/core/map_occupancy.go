//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"os"
	"sort"
	"strings"

	CiliumEBPF "github.com/cilium/ebpf"
)

// MapOccupancy describes one sing-ebpf map observed by an explicit diagnostic
// request. It is intentionally not collected by any runtime worker.
type MapOccupancy struct {
	ID                CiliumEBPF.MapID `json:"id"`
	Name              string           `json:"name"`
	Category          MapCategory      `json:"category"`
	Type              string           `json:"type"`
	MaxEntries        uint32           `json:"max_entries"`
	KeySize           uint32           `json:"key_size"`
	ValueSize         uint32           `json:"value_size"`
	Flags             uint32           `json:"flags"`
	Entries           uint32           `json:"entries,omitempty"`
	Pressure          string           `json:"pressure"`
	OccupancyMode     string           `json:"occupancy_mode"`
	OccupancyReason   string           `json:"occupancy_reason,omitempty"`
	AllocationMode    string           `json:"allocation_mode"`
	EvictionMode      string           `json:"eviction_mode"`
	AdmissionCritical bool             `json:"admission_critical"`
	EntryBreakdown    []MapEntryCount  `json:"entry_breakdown,omitempty"`
	Supported         bool             `json:"supported"`
	Error             string           `json:"error,omitempty"`
}

// MapEntryCount is an exclusive semantic group observed while a deep
// diagnostic request enumerates a map. Groups are supplied by owner metadata;
// kernel names are never used to interpret values.
type MapEntryCount struct {
	Kind    string `json:"kind"`
	Entries uint32 `json:"entries"`
}

// MapCategory identifies the semantic role used when interpreting map
// occupancy diagnostics.
type MapCategory string

const (
	// MapCategoryUnknown identifies maps whose owner did not publish semantic
	// metadata. Unknown maps are still reported, but their capacity is never
	// interpreted as runtime pressure.
	MapCategoryUnknown MapCategory = "unknown"
	// MapCategoryRuntime identifies maps that hold live runtime state.
	MapCategoryRuntime MapCategory = "runtime"
	// MapCategoryConfiguredPolicy identifies maps whose capacity is derived
	// from the currently compiled policy.
	MapCategoryConfiguredPolicy MapCategory = "configured_policy"
)

// mapMetadata is attached by the resource owner when a map is created. Kernel
// names are diagnostic labels only and are deliberately not classification
// keys: names may be shortened or changed without altering health semantics.
type mapMetadata struct {
	category          MapCategory
	evictionMode      string
	admissionCritical bool
	valueKind         mapValueKind
}

func (m mapMetadata) normalized() mapMetadata {
	if m.category == "" {
		m.category = MapCategoryUnknown
	}
	if m.evictionMode == "" {
		m.evictionMode = mapEvictionNone
	}
	return m
}

const (
	mapEvictionNone         = "none"
	mapEvictionLRUSafeCache = "lru_safe_cache"
)

type mapValueKind uint8

const (
	mapValueUnknown mapValueKind = iota
	mapValueSocketMetadata
)

type MapOccupancyReport struct {
	Status string         `json:"status"`
	Maps   []MapOccupancy `json:"maps"`
	Error  string         `json:"error,omitempty"`
}

// InspectMapOccupancy enumerates visible maps with the sing-ebpf name prefix.
// Without a runtime owner it intentionally leaves semantic classification
// unknown; map names are never used to infer health.
// It is deliberately an on-demand operation: callers should invoke it from a
// user-facing diagnostic command, never from a watchdog or data-plane path.
func InspectMapOccupancy() MapOccupancyReport {
	report := MapOccupancyReport{Status: "pass", Maps: make([]MapOccupancy, 0)}
	var id CiliumEBPF.MapID
	for {
		next, err := CiliumEBPF.MapGetNextID(id)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			report.Error = err.Error()
			report.Status = "unknown"
			break
		}
		id = next
		m, err := CiliumEBPF.NewMapFromID(id)
		if err != nil {
			continue
		}
		info, infoErr := m.Info()
		if infoErr != nil || info == nil || !strings.HasPrefix(info.Name, "sb_") {
			_ = m.Close()
			continue
		}
		report.Maps = append(report.Maps, inspectMapOccupancy(m, id, info, mapMetadata{}))
		_ = m.Close()
	}
	sort.Slice(report.Maps, func(i, j int) bool { return report.Maps[i].Name < report.Maps[j].Name })
	if report.Error == "" {
		report.Status = mapOccupancyStatus(report.Maps)
	}
	return report
}

func inspectMapOccupancy(m *CiliumEBPF.Map, id CiliumEBPF.MapID, info *CiliumEBPF.MapInfo, metadata mapMetadata) MapOccupancy {
	metadata = metadata.normalized()
	item := MapOccupancy{ID: id, Name: info.Name, Category: metadata.category, Type: info.Type.String(),
		MaxEntries: info.MaxEntries, KeySize: info.KeySize, ValueSize: info.ValueSize, Flags: info.Flags,
		OccupancyMode: "not_applicable", AllocationMode: mapAllocationMode(info),
		EvictionMode: metadata.evictionMode, AdmissionCritical: metadata.admissionCritical}
	if !occupancySupported(info.Type) {
		item.Pressure = "not_applicable"
		item.OccupancyReason = mapOccupancyReason(info.Type)
		return item
	}
	item.OccupancyMode = "exact_scan"
	item.Supported = true
	var err error
	item.Entries, item.EntryBreakdown, err = inspectMapEntries(m, info.KeySize, info.MaxEntries, metadata.valueKind)
	if err != nil {
		item.Error = err.Error()
	}
	item.Pressure = mapPressure(metadata, item.Entries, item.MaxEntries, item.Error != "")
	return item
}

func mapOccupancyStatus(maps []MapOccupancy) string {
	status := "pass"
	for _, item := range maps {
		if item.Pressure == "degraded" || item.Pressure == "recovery_failed" {
			return "degraded"
		} else if item.Pressure == "unavailable" || item.Pressure == "unknown" {
			if status == "pass" {
				status = "unknown"
			}
		} else if item.Pressure == "warning" {
			status = "warning"
		}
	}
	return status
}

func mapPressure(metadata mapMetadata, entries, maxEntries uint32, failed bool) string {
	if failed {
		return "unavailable"
	}
	if metadata.category == MapCategoryUnknown {
		return "unknown"
	}
	if metadata.category == MapCategoryConfiguredPolicy {
		return "configured"
	}
	if metadata.evictionMode == mapEvictionLRUSafeCache {
		return "managed"
	}
	if maxEntries == 0 {
		return "unknown"
	}
	ratio := float64(entries) / float64(maxEntries)
	switch {
	case ratio >= 0.95:
		return "degraded"
	case ratio >= 0.85:
		return "warning"
	default:
		return "healthy"
	}
}

var errMapKeyIterationAborted = errors.New("map key iteration aborted")

func countMapKeys(m *CiliumEBPF.Map, keySize uint32, maxEntries uint32) (uint32, error) {
	entries, _, err := inspectMapEntries(m, keySize, maxEntries, mapValueUnknown)
	return entries, err
}

func inspectMapEntries(
	m *CiliumEBPF.Map,
	keySize uint32,
	maxEntries uint32,
	valueKind mapValueKind,
) (uint32, []MapEntryCount, error) {
	key := make([]byte, keySize)
	next := make([]byte, keySize)
	err := m.NextKey(nil, &next)
	var entries uint32
	var value uint32
	breakdown := make(map[string]uint32)
	for err == nil {
		if entries >= maxEntries {
			return entries, mapEntryCounts(breakdown), errMapKeyIterationAborted
		}
		entries++
		if valueKind == mapValueSocketMetadata {
			lookupErr := m.Lookup(next, &value)
			if lookupErr == nil {
				breakdown[socketMetadataEntryKind(value)]++
			} else if lookupErr != nil && !errors.Is(lookupErr, CiliumEBPF.ErrKeyNotExist) {
				return entries, mapEntryCounts(breakdown), lookupErr
			}
		}
		copy(key, next)
		err = m.NextKey(key, &next)
	}
	if errors.Is(err, CiliumEBPF.ErrKeyNotExist) {
		return entries, mapEntryCounts(breakdown), nil
	}
	return entries, mapEntryCounts(breakdown), err
}

func socketMetadataEntryKind(value uint32) string {
	known := uint32(SocketMetadataSelfBypass | SocketMetadataPolicyBypass | SocketMetadataPolicyIntercept)
	if value&^known != 0 {
		return "unknown_flags"
	}
	switch value {
	case 0:
		return "zero_value"
	case SocketMetadataSelfBypass:
		return "self_bypass"
	case SocketMetadataPolicyBypass:
		return "policy_bypass"
	case SocketMetadataPolicyIntercept:
		return "policy_intercept"
	default:
		return "combined"
	}
}

func mapEntryCounts(counts map[string]uint32) []MapEntryCount {
	if len(counts) == 0 {
		return nil
	}
	result := make([]MapEntryCount, 0, len(counts))
	for kind, entries := range counts {
		result = append(result, MapEntryCount{Kind: kind, Entries: entries})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Kind < result[j].Kind })
	return result
}

func mapAllocationMode(info *CiliumEBPF.MapInfo) string {
	switch info.Type {
	case CiliumEBPF.Hash, CiliumEBPF.LRUHash, CiliumEBPF.LPMTrie:
		if info.Flags&bpfFlagNoPrealloc != 0 {
			return "dynamic"
		}
		return "preallocated"
	case CiliumEBPF.Array, CiliumEBPF.PerCPUArray:
		return "preallocated"
	case CiliumEBPF.SkStorage:
		return "kernel_managed"
	default:
		return "not_applicable"
	}
}

func mapOccupancyReason(mapType CiliumEBPF.MapType) string {
	switch mapType {
	case CiliumEBPF.SkStorage:
		return "socket_lifetime_managed"
	case CiliumEBPF.SockMap, CiliumEBPF.SockHash:
		return "socket_registry_not_enumerable"
	case CiliumEBPF.Array, CiliumEBPF.PerCPUArray:
		return "fixed_index_map"
	default:
		return "map_type_not_enumerable"
	}
}

func occupancySupported(typ CiliumEBPF.MapType) bool {
	switch typ {
	case CiliumEBPF.Hash, CiliumEBPF.LRUHash, CiliumEBPF.LPMTrie:
		return true
	default:
		return false
	}
}
