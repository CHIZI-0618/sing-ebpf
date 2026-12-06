//go:build with_ebpf && (linux || android)

package core

import (
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
)

func TestMapSemanticsMatchHealthModel(t *testing.T) {
	for _, test := range []struct {
		name               string
		kind               CiliumEBPF.MapType
		metadata           mapMetadata
		purpose, lifecycle string
		observable         bool
		warning            uint32
	}{
		{"storage", CiliumEBPF.SkStorage, mapMetadata{category: MapCategoryRuntime}, "socket_storage", "socket", false, 0},
		{"ring", CiliumEBPF.RingBuf, mapMetadata{category: MapCategoryRuntime}, "event_buffer", "kernel", false, 0},
		{"policy", CiliumEBPF.Hash, mapMetadata{category: MapCategoryConfiguredPolicy}, "configured_policy", "configuration", true, 0},
		{"socket", CiliumEBPF.Hash, mapMetadata{category: MapCategoryRuntime, valueKind: mapValueSocketMetadata}, "socket_metadata", "socket", true, 85},
		{"cache", CiliumEBPF.LRUHash, mapMetadata{category: MapCategoryRuntime, evictionMode: mapEvictionLRUSafeCache}, "cache", "eviction", true, 0},
		{"assignment", CiliumEBPF.Hash, mapMetadata{category: MapCategoryRuntime}, "runtime_state", "flow", true, 85},
	} {
		t.Run(test.name, func(t *testing.T) {
			info := &CiliumEBPF.MapInfo{Type: test.kind, Name: "arbitrary_name"}
			s := test.metadata.semantics(info)
			if s.Purpose != test.purpose || s.Lifecycle != test.lifecycle || s.Observable != test.observable || s.WarningPercent != test.warning {
				t.Fatalf("wrong semantic metadata: %+v", s)
			}
			info.Name = "another_name"
			if s != test.metadata.semantics(info) {
				t.Fatal("kernel name changes semantics")
			}
			if !s.Observable && s.Observation != "non_observable" {
				t.Fatal("unobservable map advertised a scan")
			}
		})
	}
}
