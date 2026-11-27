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
	EvictionMode      string           `json:"eviction_mode"`
	AdmissionCritical bool             `json:"admission_critical"`
	Supported         bool             `json:"supported"`
	Error             string           `json:"error,omitempty"`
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

// legacyMapMetadataRegistry classifies maps found by the host-wide enumerator.
// Instance diagnostics instead carry loader-owned metadata in RuntimeResources;
// this table cannot affect their health result.
var legacyMapMetadataRegistry = map[string]mapMetadata{
	// Compiled policy maps are sized from the active policy and are not runtime
	// pressure evidence.
	"sb_cg_force4":    {category: MapCategoryConfiguredPolicy},
	"sb_cg_force6":    {category: MapCategoryConfiguredPolicy},
	"sb_tc_lforce4":   {category: MapCategoryConfiguredPolicy},
	"sb_tc_lforce6":   {category: MapCategoryConfiguredPolicy},
	"sb_tc_sforce4":   {category: MapCategoryConfiguredPolicy},
	"sb_tc_sforce6":   {category: MapCategoryConfiguredPolicy},
	"sb_sh_force4":    {category: MapCategoryConfiguredPolicy},
	"sb_sh_force6":    {category: MapCategoryConfiguredPolicy},
	"sb_icmp_lforce4": {category: MapCategoryConfiguredPolicy},
	"sb_icmp_lforce6": {category: MapCategoryConfiguredPolicy},
	"sb_icmp_sforce4": {category: MapCategoryConfiguredPolicy},
	"sb_icmp_sforce6": {category: MapCategoryConfiguredPolicy},
	"sb_cg_byp_port":  {category: MapCategoryConfiguredPolicy},
	"sb_cg_uid":       {category: MapCategoryConfiguredPolicy},
	"sb_proc_uid":     {category: MapCategoryConfiguredPolicy},
	"sb_tc_uid":       {category: MapCategoryConfiguredPolicy},
	"sb_tc_insrc4":    {category: MapCategoryConfiguredPolicy},
	"sb_tc_insrc6":    {category: MapCategoryConfiguredPolicy},
	"sb_tc_exsrc4":    {category: MapCategoryConfiguredPolicy},
	"sb_tc_exsrc6":    {category: MapCategoryConfiguredPolicy},
	"sb_tc_insmac":    {category: MapCategoryConfiguredPolicy},
	"sb_tc_exsmac":    {category: MapCategoryConfiguredPolicy},
	"sb_tc_lport":     {category: MapCategoryConfiguredPolicy},
	"sb_tc_sport":     {category: MapCategoryConfiguredPolicy},
	"sb_sh_inmac":     {category: MapCategoryConfiguredPolicy},
	"sb_sh_exmac":     {category: MapCategoryConfiguredPolicy},
	"sb_sh_port":      {category: MapCategoryConfiguredPolicy},

	// Disposable LRU state may be reclaimed without invalidating an established
	// flow. Core runtime state is non-evicting and admission-critical.
	"sb_tc_rfrag":     {category: MapCategoryRuntime, evictionMode: mapEvictionLRUSafeCache},
	"sb_cg_recover":   {category: MapCategoryRuntime, evictionMode: mapEvictionLRUSafeCache},
	"sb_cg_tcp":       {category: MapCategoryRuntime, evictionMode: mapEvictionLRUSafeCache, admissionCritical: true},
	"sb_cg_tcp_peer":  {category: MapCategoryRuntime, evictionMode: mapEvictionLRUSafeCache, admissionCritical: true},
	"sb_cg_flow":      {category: MapCategoryRuntime, evictionMode: mapEvictionLRUSafeCache},
	"sb_sh_bypass":    {category: MapCategoryRuntime, evictionMode: mapEvictionLRUSafeCache},
	"sb_self_sockets": {category: MapCategoryRuntime, admissionCritical: true},
	// Socket-local storage is kernel-owned lifetime state. It has no global
	// max_entries occupancy and must not make diagnostics report degraded.
	"sb_self_store":   {category: MapCategoryRuntime},
	"sb_cg_sock_byp":  {category: MapCategoryRuntime, admissionCritical: true},
	"sb_cg_sk_peer":   {category: MapCategoryRuntime, admissionCritical: true},
	"sb_cg_udp":       {category: MapCategoryRuntime, admissionCritical: true},
	"sb_cg_token":     {category: MapCategoryRuntime, admissionCritical: true},
	"sb_cg_token_rev": {category: MapCategoryRuntime, admissionCritical: true},
	"sb_cg_peer":      {category: MapCategoryRuntime, admissionCritical: true},
	"sb_tc_assign":    {category: MapCategoryRuntime, admissionCritical: true},
	"sb_tc_return":    {category: MapCategoryRuntime, admissionCritical: true},
	"sb_sh_orig":      {category: MapCategoryRuntime, admissionCritical: true},
	"sb_sh_token":     {category: MapCategoryRuntime, admissionCritical: true},
}

// legacyMetadataForMapName is used only by the host-wide best-effort
// InspectMapOccupancy enumerator, which has no resource owner to supply
// metadata. Instance diagnostics use RuntimeResources and never call it.
func legacyMetadataForMapName(name string) mapMetadata {
	metadata, ok := legacyMapMetadataRegistry[name]
	if !ok {
		metadata = mapMetadata{category: MapCategoryUnknown}
	}
	if metadata.evictionMode == "" {
		metadata.evictionMode = mapEvictionNone
	}
	return metadata
}

type MapOccupancyReport struct {
	Status string         `json:"status"`
	Maps   []MapOccupancy `json:"maps"`
	Error  string         `json:"error,omitempty"`
}

// InspectMapOccupancy enumerates only maps owned by sing-ebpf (sb_ prefix).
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
		report.Maps = append(report.Maps, inspectMapOccupancy(m, id, info, legacyMetadataForMapName(info.Name)))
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
		OccupancyMode: "not_applicable", EvictionMode: metadata.evictionMode, AdmissionCritical: metadata.admissionCritical}
	if !occupancySupported(info.Type) {
		item.Pressure = "not_applicable"
		return item
	}
	item.OccupancyMode = "exact_scan"
	item.Supported = true
	var err error
	item.Entries, err = countMapKeys(m, info.KeySize, info.MaxEntries)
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
	key := make([]byte, keySize)
	next := make([]byte, keySize)
	err := m.NextKey(nil, &next)
	var entries uint32
	for err == nil {
		if entries >= maxEntries {
			return entries, errMapKeyIterationAborted
		}
		entries++
		copy(key, next)
		err = m.NextKey(key, &next)
	}
	if errors.Is(err, CiliumEBPF.ErrKeyNotExist) {
		return entries, nil
	}
	return entries, err
}

func occupancySupported(typ CiliumEBPF.MapType) bool {
	switch typ {
	case CiliumEBPF.Hash, CiliumEBPF.LRUHash, CiliumEBPF.LPMTrie:
		return true
	default:
		return false
	}
}
