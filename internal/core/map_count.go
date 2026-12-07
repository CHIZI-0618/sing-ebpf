//go:build with_ebpf && (linux || android)

package core

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"

	BPFGen "github.com/CHIZI-0618/sing-ebpf/internal/bpfgen"
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// A reader exists only for one explicit diagnostic request. It reads existing
// kernel counters, never installs packet-path accounting or retains map FDs.
// Missing BTF/kfunc/iterator permission leaves bounded enumeration available.
func readKernelMapCounts(ctx context.Context, ids []CiliumEBPF.MapID) (map[CiliumEBPF.MapID]uint32, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, nil
	}
	if len(ids) > 256 {
		return nil, fmt.Errorf("too many maps for kernel counter request: %d", len(ids))
	}
	spec, err := BPFGen.LoadMapCount()
	if err != nil {
		return nil, err
	}
	spec.Maps["count_requests"].Name = "sb_count_req"
	spec.Programs["sing_ebpf_map_count"].Name = "sb_map_count"
	objects, err := CiliumEBPF.NewCollection(spec)
	if err != nil {
		return nil, err
	}
	defer objects.Close()
	requested := make(map[CiliumEBPF.MapID]bool, len(ids))
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err = objects.Maps["count_requests"].Put(uint32(id), uint32(1)); err != nil {
			return nil, err
		}
		requested[id] = true
	}
	iterator, err := link.AttachIter(link.IterOptions{Program: objects.Programs["sing_ebpf_map_count"]})
	if err != nil {
		return nil, err
	}
	defer iterator.Close()
	stream, err := iterator.Open()
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	data, err := io.ReadAll(io.LimitReader(stream, int64(len(requested)*16+1)))
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return decodeKernelMapCounts(data, requested)
}

func kernelCountSupported(typ CiliumEBPF.MapType) bool {
	return typ == CiliumEBPF.Hash || typ == CiliumEBPF.LRUHash
}

func decodeKernelMapCounts(data []byte, requested map[CiliumEBPF.MapID]bool) (map[CiliumEBPF.MapID]uint32, error) {
	if len(data)%16 != 0 || len(data)/16 > len(requested) {
		return nil, fmt.Errorf("invalid kernel map counter record length: %d", len(data))
	}
	counts := make(map[CiliumEBPF.MapID]uint32, len(data)/16)
	for len(data) != 0 {
		id := CiliumEBPF.MapID(binary.NativeEndian.Uint32(data))
		capacity := binary.NativeEndian.Uint32(data[4:])
		used := int64(binary.NativeEndian.Uint64(data[8:]))
		if _, duplicate := counts[id]; !requested[id] || duplicate {
			return nil, fmt.Errorf("unexpected kernel map counter id: %d", id)
		}
		// Per-CPU counter sums can transiently cross the bounds during churn.
		counts[id] = uint32(max(0, min(used, int64(capacity))))
		data = data[16:]
	}
	return counts, nil
}
