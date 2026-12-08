//go:build with_ebpf && (linux || android)

package core

import (
	"context"
	"errors"
	"os"
	"sort"
	"strings"
	"time"

	CiliumEBPF "github.com/cilium/ebpf"
)

// MapOccupancy describes one sing-ebpf map observed by an explicit diagnostic
// request. It is intentionally not collected by any runtime worker.
type MapOccupancy struct {
	Metadata            MapSemantics     `json:"metadata"`
	ID                  CiliumEBPF.MapID `json:"id"`
	Name                string           `json:"name"`
	Category            MapCategory      `json:"category"`
	Type                string           `json:"type"`
	MaxEntries          uint32           `json:"max_entries"`
	KeySize             uint32           `json:"key_size"`
	ValueSize           uint32           `json:"value_size"`
	Flags               uint32           `json:"flags"`
	Entries             uint32           `json:"entries,omitempty"`
	Pressure            string           `json:"pressure"`
	OccupancyMode       string           `json:"occupancy_mode"`
	OccupancyReason     string           `json:"occupancy_reason,omitempty"`
	ObservationFallback string           `json:"observation_fallback,omitempty"`
	AllocationMode      string           `json:"allocation_mode"`
	EvictionMode        string           `json:"eviction_mode"`
	AdmissionCritical   bool             `json:"admission_critical"`
	EntryBreakdown      []MapEntryCount  `json:"entry_breakdown,omitempty"`
	Supported           bool             `json:"supported"`
	Error               string           `json:"error,omitempty"`
}

// MapSemantics is supplied by the owning loader and map ABI. Consumers must
// not infer lifecycle, observability or health thresholds from a map name.
type MapSemantics struct {
	Purpose         string `json:"purpose"`
	Lifecycle       string `json:"lifecycle"`
	Observable      bool   `json:"observable"`
	Observation     string `json:"observation"`
	WarningPercent  uint32 `json:"warning_percent,omitempty"`
	CriticalPercent uint32 `json:"critical_percent,omitempty"`
}

const (
	mapWarningPercent  uint32 = 85
	mapCriticalPercent uint32 = 95
)

func (m mapMetadata) semantics(info *CiliumEBPF.MapInfo) MapSemantics {
	m = m.normalized()
	result := MapSemantics{Purpose: string(m.category), Lifecycle: "owner", Observable: occupancySupported(info.Type), Observation: "non_observable"}
	if result.Observable {
		result.Observation = "bounded_scan"
	}
	switch {
	case m.category == MapCategoryConfiguredPolicy:
		result.Lifecycle = "configuration"
	case m.valueKind == mapValueSocketMetadata:
		result.Purpose, result.Lifecycle = "socket_metadata", "socket"
	case info.Type == CiliumEBPF.SkStorage:
		result.Purpose, result.Lifecycle = "socket_storage", "socket"
	case info.Type == CiliumEBPF.RingBuf:
		result.Purpose, result.Lifecycle = "event_buffer", "kernel"
	case info.Type == CiliumEBPF.Array || info.Type == CiliumEBPF.PerCPUArray:
		result.Purpose = "control_or_counters"
	case m.evictionMode == mapEvictionLRUSafeCache:
		result.Purpose, result.Lifecycle = "cache", "eviction"
	case m.category == MapCategoryRuntime:
		result.Purpose, result.Lifecycle = "runtime_state", "flow"
	}
	if m.category == MapCategoryRuntime && result.Observable && m.evictionMode != mapEvictionLRUSafeCache {
		result.WarningPercent, result.CriticalPercent = mapWarningPercent, mapCriticalPercent
	}
	return result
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

// selfBypassMapMetadata is shared by every owner that exposes the common
// socket-metadata map. Publishing one semantic value prevents diagnostics
// from reporting a false metadata conflict when the map is referenced by
// SelfBypass, ProcessTracker, cgroup, and TC runtimes at the same time.
var selfBypassMapMetadata = mapMetadata{
	category:          MapCategoryRuntime,
	admissionCritical: true,
	valueKind:         mapValueSocketMetadata,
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
	ctx, cancel := context.WithTimeout(context.Background(), mapInspectionTimeout)
	defer cancel()
	budget := newMapInspectionBudget(ctx)
	report := MapOccupancyReport{Status: "pass", Maps: make([]MapOccupancy, 0)}
	type observedMap struct {
		id   CiliumEBPF.MapID
		info *CiliumEBPF.MapInfo
	}
	var observed []observedMap
	var countIDs []CiliumEBPF.MapID
	var id CiliumEBPF.MapID
	for {
		if err := ctx.Err(); err != nil {
			report.Error = err.Error()
			report.Status = "unknown"
			break
		}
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
		_ = m.Close()
		observed = append(observed, observedMap{id: id, info: info})
		if kernelCountSupported(info.Type) {
			countIDs = append(countIDs, id)
		}
	}
	if report.Error == "" {
		var err error
		budget.kernelCounts, err = readKernelMapCounts(ctx, countIDs)
		if err != nil {
			budget.counterFallback = "kernel_count_unavailable"
		}
	}
	for _, item := range observed {
		m, err := CiliumEBPF.NewMapFromID(item.id)
		if err != nil {
			continue
		}
		report.Maps = append(report.Maps, inspectMapOccupancyBudget(m, item.id, item.info, mapMetadata{}, budget))
		_ = m.Close()
	}
	sort.Slice(report.Maps, func(i, j int) bool { return report.Maps[i].Name < report.Maps[j].Name })
	if report.Error == "" {
		report.Status = mapOccupancyStatus(report.Maps)
	}
	return report
}

func inspectMapOccupancy(m *CiliumEBPF.Map, id CiliumEBPF.MapID, info *CiliumEBPF.MapInfo, metadata mapMetadata) MapOccupancy {
	ctx, cancel := context.WithTimeout(context.Background(), mapInspectionTimeout)
	defer cancel()
	return inspectMapOccupancyBudget(m, id, info, metadata, newMapInspectionBudget(ctx))
}

func inspectMapOccupancyBudget(m *CiliumEBPF.Map, id CiliumEBPF.MapID, info *CiliumEBPF.MapInfo, metadata mapMetadata, budget *mapInspectionBudget) MapOccupancy {
	metadata = metadata.normalized()
	item := MapOccupancy{ID: id, Name: info.Name, Category: metadata.category, Type: info.Type.String(),
		Metadata:   metadata.semantics(info),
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
	if count, ok := budget.kernelCounts[id]; ok && metadata.valueKind != mapValueSocketMetadata {
		item.Entries = min(count, info.MaxEntries)
		item.OccupancyMode = "kernel_count"
		item.Metadata.Observation = "kernel_count"
		item.Pressure = mapPressure(metadata, item.Entries, item.MaxEntries, false)
		return item
	}
	if kernelCountSupported(info.Type) && metadata.valueKind != mapValueSocketMetadata {
		item.ObservationFallback = budget.counterFallback
		if kernelCountSupported(info.Type) && budget.counterFallback == "" && id != 0 {
			item.ObservationFallback = "kernel_count_missing"
		}
	}
	var err error
	item.Entries, item.EntryBreakdown, err = inspectMapEntriesBudget(m, info.KeySize, info.MaxEntries, metadata.valueKind, budget)
	if err != nil {
		item.Error = err.Error()
		item.OccupancyMode = "partial_scan"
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
		} else if item.Pressure == "warning" && status == "pass" {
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
	switch {
	case uint64(entries)*100 >= uint64(maxEntries)*uint64(mapCriticalPercent):
		return "degraded"
	case uint64(entries)*100 >= uint64(maxEntries)*uint64(mapWarningPercent):
		return "warning"
	default:
		return "healthy"
	}
}

var (
	errMapKeyIterationAborted = errors.New("map key iteration aborted")
	errMapInspectionBudget    = errors.New("map inspection work budget exhausted")
)

const (
	mapInspectionTimeout = 2 * time.Second
	mapInspectionEntries = 262144
)

// One budget is shared by the entire request, including restarts after a
// failed batch probe. No worker or packet path performs these scans.
type mapInspectionBudget struct {
	ctx             context.Context
	remaining       uint32
	kernelCounts    map[CiliumEBPF.MapID]uint32
	counterFallback string
}

func newMapInspectionBudget(ctx context.Context) *mapInspectionBudget {
	return &mapInspectionBudget{ctx: ctx, remaining: mapInspectionEntries}
}

func (b *mapInspectionBudget) check() error {
	if err := b.ctx.Err(); err != nil {
		return err
	}
	if b.remaining == 0 {
		return errMapInspectionBudget
	}
	return nil
}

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
	ctx, cancel := context.WithTimeout(context.Background(), mapInspectionTimeout)
	defer cancel()
	return inspectMapEntriesBudget(m, keySize, maxEntries, valueKind, newMapInspectionBudget(ctx))
}

func inspectMapEntriesBudget(m *CiliumEBPF.Map, keySize, maxEntries uint32, valueKind mapValueKind, budget *mapInspectionBudget) (uint32, []MapEntryCount, error) {
	if err := budget.check(); err != nil {
		return 0, nil, err
	}
	if valueKind == mapValueSocketMetadata {
		if keySize != 8 || m.ValueSize() != 4 {
			return 0, nil, errors.New("socket metadata map ABI mismatch")
		}
		return inspectSocketMetadata(m, maxEntries, budget)
	}
	key := make([]byte, keySize)
	next := make([]byte, keySize)
	err := m.NextKey(nil, &next)
	var entries uint32
	for err == nil {
		if budgetErr := budget.check(); budgetErr != nil {
			return entries, nil, budgetErr
		}
		budget.remaining--
		if entries >= maxEntries {
			return entries, nil, errMapKeyIterationAborted
		}
		entries++
		copy(key, next)
		err = m.NextKey(key, &next)
	}
	if errors.Is(err, CiliumEBPF.ErrKeyNotExist) {
		return entries, nil, nil
	}
	return entries, nil, err
}

func inspectSocketMetadata(m *CiliumEBPF.Map, capacity uint32, budget *mapInspectionBudget) (uint32, []MapEntryCount, error) {
	var scratch mapScanScratch[uint64, uint32]
	return inspectSocketMetadataScan(m, capacity, budget, &scratch)
}

func inspectSocketMetadataScan(m *CiliumEBPF.Map, capacity uint32, budget *mapInspectionBudget, scratch *mapScanScratch[uint64, uint32]) (uint32, []MapEntryCount, error) {
	var entries uint32
	breakdown := make(map[string]uint32)
	for {
		if err := budget.check(); err != nil {
			return entries, mapEntryCounts(breakdown), err
		}
		if scratch.restartPending {
			entries = 0
			clear(breakdown)
		}
		// Reaching capacity is not proof of completion on a changing map.
		// Require the scanner to observe terminal ENOENT, with one extra slot.
		scanCapacity := capacity
		if scanCapacity < ^uint32(0) {
			scanCapacity++
		}
		allowance := min(uint32(mapBatchMaxEntries), budget.remaining)
		result, err := scratch.scan(m, scanCapacity, allowance, func(_ uint64, value uint32) {
			breakdown[socketMetadataEntryKind(value)]++
		})
		// Reserve work even when churn makes the fallback revisit seen keys.
		// Otherwise a no-progress chunk could spend almost no entry budget.
		budget.remaining -= allowance
		entries += result.Scanned
		if err != nil {
			return entries, mapEntryCounts(breakdown), err
		}
		if entries > capacity {
			return entries, mapEntryCounts(breakdown), errMapKeyIterationAborted
		}
		if result.Complete {
			return result.Entries, mapEntryCounts(breakdown), nil
		}
	}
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
