//go:build with_ebpf && (linux || android)

package core

import (
	selectionModel "github.com/CHIZI-0618/sing-ebpf/internal/selection"
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	E "github.com/sagernet/sing/common/exceptions"
)

// selfBypassStorageKeyType and selfBypassStorageValueType describe the local
// storage ABI required by the kernel. The key is a socket FD for userspace
// operations; BPF programs address the same entry through the socket pointer.
func selfBypassStorageKeyType() btf.Type {
	return &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
}

func selfBypassStorageValueType() btf.Type {
	return &btf.Int{Name: "__u32", Size: 4, Encoding: btf.Unsigned}
}

func selfBypassStorageMapSpec() *CiliumEBPF.MapSpec {
	return &CiliumEBPF.MapSpec{
		Name:       "sb_self_store",
		Type:       CiliumEBPF.SkStorage,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 0,
		Flags:      bpfFlagNoPrealloc,
		Key:        selfBypassStorageKeyType(),
		Value:      selfBypassStorageValueType(),
	}
}

func (b *SelfBypass) prepareStorageLocked() (*CiliumEBPF.Map, error) {
	if b.closed {
		return nil, errSelfBypassClosed
	}
	if b.storage != nil {
		return b.storage, nil
	}
	memlockErr := raiseMemlockLimit()
	storage, err := CiliumEBPF.NewMap(selfBypassStorageMapSpec())
	if err != nil {
		return nil, E.Cause(explainBPFPermissionError(err, memlockErr), "create eBPF self-bypass socket storage map")
	}
	b.storage = storage
	return storage, nil
}

// beginStorageSelection returns the optional socket-local map requested for a
// local TC data path. Each representative object load must select the active
// reader again: a previous TC runtime may have used storage while its
// replacement falls back to the cookie object on the same vendor kernel.
func (b *SelfBypass) beginStorageSelection() *CiliumEBPF.Map {
	if b == nil {
		return nil
	}
	b.access.Lock()
	defer b.access.Unlock()
	if !b.storageRequested || b.closed {
		return nil
	}
	b.storageActive = false
	return b.storage
}

// ActivateStorage records that the representative TC storage object actually
// loaded. Preliminary map or cgroup helper success alone must not advertise
// the fast path. The cookie hash remains a per-socket fallback and transition
// bridge for sockets created before activation.
func (b *SelfBypass) ActivateStorage() {
	if b == nil {
		return
	}
	b.access.Lock()
	defer b.access.Unlock()
	if b.closed || b.storage == nil || b.mode.Load() == uint32(SelfBypassDirectTGID) {
		return
	}
	b.storageActive = true
	if b.storageProducer {
		switch SelfBypassMode(b.mode.Load()) {
		case SelfBypassCgroupSocketAddr:
			// Address hooks own publication, while userspace still removes the
			// cookie shadow when sock_release is unavailable.
			path := selfBypassCgroupAddressPath
			path.visibility = selfBypassVisibilitySKStorage
			path.cleanup = selfBypassCleanupSKStorage
			b.applySelfBypassPathLocked(path)
		case SelfBypassCgroupSocketAddrRelease:
			path := selfBypassCgroupAddressReleasePath
			path.visibility = selfBypassVisibilitySKStorage
			path.cleanup = selfBypassCleanupSKStorage
			b.applySelfBypassPathLocked(path)
		default:
			path := selfBypassCgroupSocketPath
			path.visibility = selfBypassVisibilitySKStorage
			path.cleanup = selfBypassCleanupSKStorage
			b.applySelfBypassPathLocked(path)
		}
		return
	}
	// A non-exclusive cgroup cannot safely publish metadata for only this
	// process. Userspace writes storage through the live socket FD instead.
	path := selfBypassUserspacePath
	path.visibility = selfBypassVisibilitySKStorage
	path.cleanup = selfBypassCleanupSKStorage
	b.applySelfBypassPathLocked(path)
}

func (b *SelfBypass) setStorageFallback(reason string) {
	if b == nil || reason == "" {
		return
	}
	b.access.Lock()
	defer b.access.Unlock()
	if b.storageRequested && !b.storageActive {
		mode := SelfBypassMode(b.mode.Load())
		if b.storageProducer {
			if err := b.rollbackStorageProducerLocked(); err != nil {
				b.mode.Store(uint32(SelfBypassUserspace))
				b.applySelfBypassPathLocked(selfBypassUserspacePath)
				reason = "tc_storage_writer_rollback_failed"
				mode = SelfBypassUserspace
			}
		}
		b.setCookiePathDiagnosticsLocked(mode)
		b.storageRequested = false
		_ = b.closeStorageLocked()
		b.fallbackReason = reason
		b.recordFallbackAttemptLocked("sk_storage", "representative_object_load", reason, nil)
	}
}

func (b *SelfBypass) recordFallbackAttemptLocked(candidate, stage, reason string, err error) {
	if len(b.fallbackAttempts) >= maxSelfBypassFallbackAttempts {
		return
	}
	if stage == "helper_probe" || stage == "ownership" || stage == "owner" || stage == "path_detect" {
		return
	}
	b.fallbackAttempts = append(b.fallbackAttempts, selectionModel.NewFallbackAttempt(candidate, stage, reason, err))
}

func (b *SelfBypass) setCookiePathDiagnosticsLocked(mode SelfBypassMode) {
	switch mode {
	case SelfBypassCgroupSocket:
		b.applySelfBypassPathLocked(selfBypassCgroupSocketPath)
	case SelfBypassCgroupSocketAddrRelease:
		b.applySelfBypassPathLocked(selfBypassCgroupAddressReleasePath)
	case SelfBypassCgroupSocketAddr:
		b.applySelfBypassPathLocked(selfBypassCgroupAddressPath)
	default:
		b.applySelfBypassPathLocked(selfBypassUserspacePath)
	}
}

func (b *SelfBypass) rollbackStorageProducerLocked() error {
	mode := SelfBypassMode(b.mode.Load())
	if err := b.closeHooks(); err != nil {
		return err
	}
	var err error
	switch mode {
	case SelfBypassCgroupSocket:
		err = b.attachCgroupSocket(b.cgroupPath, b.cgroupOwnerTGID, -1)
		if err == nil {
			err = b.verifyOwnerMetadata(false, b.cgroupConfig, false)
		}
		if err == nil {
			b.applySelfBypassPathLocked(selfBypassCgroupSocketPath)
		}
	case SelfBypassCgroupSocketAddr, SelfBypassCgroupSocketAddrRelease:
		err = b.attachCgroupSocketAddr(b.cgroupPath, b.cgroupConfig, b.cgroupOwnerTGID, -1)
		if err == nil {
			err = b.verifyOwnerMetadata(true, b.cgroupConfig, false)
		}
		if err == nil && mode == SelfBypassCgroupSocketAddrRelease {
			err = b.attachCgroupRelease(b.cgroupPath, false)
		}
		if err == nil {
			if mode == SelfBypassCgroupSocketAddr {
				b.applySelfBypassPathLocked(selfBypassCgroupAddressPath)
			} else {
				b.applySelfBypassPathLocked(selfBypassCgroupAddressReleasePath)
			}
		}
	default:
		return nil
	}
	if err != nil {
		return E.Errors(err, b.closeHooks())
	}
	b.mode.Store(uint32(mode))
	b.storageProducer = false
	return nil
}

func (b *SelfBypass) closeStorageLocked() error {
	if b.storage == nil {
		return nil
	}
	err := b.storage.Close()
	if err == nil {
		b.storage = nil
	}
	return err
}
