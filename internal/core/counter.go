//go:build with_ebpf && (linux || android)

package core

import (
	"errors"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func sumPerCPU(values []uint64) uint64 {
	var total uint64
	for _, value := range values {
		total += value
	}
	return total
}

func readPerCPUCounter(m *CiliumEBPF.Map, index uint32) (uint64, error) {
	var values []uint64
	if err := m.Lookup(&index, &values); err != nil {
		return 0, err
	}
	return sumPerCPU(values), nil
}

// A per-CPU array has one row per counter, with one value per possible CPU.
// Accept only a complete array in key order. Some vendor kernels implement
// batch lookup for hash maps but reject it or return short batches for arrays.
func (b *TCBackend) readStats(m *CiliumEBPF.Map) ([tcStatCount]uint64, error) {
	var totals [tcStatCount]uint64
	if b.statsBatch.mode.Load() != mapBatchUnsupported {
		cpus, err := CiliumEBPF.PossibleCPU()
		if err != nil {
			return totals, err
		}
		var keys [tcStatCount]uint32
		values := make([]uint64, len(keys)*cpus)
		var cursor CiliumEBPF.MapBatchCursor
		n, err := m.BatchLookup(&cursor, keys[:], values, nil)
		if err == nil || errors.Is(err, CiliumEBPF.ErrKeyNotExist) {
			if n == len(keys) && orderedTCStats(keys[:]) {
				for i := range totals {
					totals[i] = sumPerCPU(values[i*cpus : (i+1)*cpus])
				}
				b.statsBatch.mode.CompareAndSwap(mapBatchUnknown, mapBatchSupported)
				return totals, nil
			}
		} else if !mapBatchUnsupportedError(err) && !errors.Is(err, unix.ENOSPC) && !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EACCES) {
			return totals, err
		}
		b.statsBatch.mode.Store(mapBatchUnsupported)
	}
	for i := range totals {
		value, err := readPerCPUCounter(m, uint32(i))
		if err != nil {
			return totals, err
		}
		totals[i] = value
	}
	return totals, nil
}

func orderedTCStats(keys []uint32) bool {
	for i, key := range keys {
		if key != uint32(i) {
			return false
		}
	}
	return true
}
