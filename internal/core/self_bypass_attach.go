//go:build with_ebpf && (linux || android)

package core

import (
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	E "github.com/sagernet/sing/common/exceptions"
)

// AttachCgroup enables automatic socket-cookie registration when the current
// cgroup is exclusive to this process. It first tries socket create/release
// hooks, then connect/sendmsg hooks for kernels that expose only the latter.
// The metadata hooks only record sockets of this process's own thread group:
// child processes started later inherit the cgroup (an embedded SSH server's
// sessions, for example) and must stay subject to interception. After
// attaching, a probe socket must be recorded; otherwise the hooks are removed.
// When those hooks cannot be used, it still attempts a release-only hook so
// userspace registration does not leave entries behind on pure TC systems.
// A failure leaves the map usable by the userspace registration fallback.
func (b *SelfBypass) AttachCgroup(config SelfBypassCgroupConfig) error {
	if b == nil {
		return E.New("eBPF self-bypass map is unavailable")
	}
	b.access.Lock()
	defer b.access.Unlock()
	if _, err := b.prepareMapLocked(); err != nil {
		return err
	}
	if b.mode.Load() != uint32(SelfBypassUserspace) {
		return nil
	}
	b.fallbackReason = ""
	b.fallbackAttempts = nil
	if b.requestedDecision == "" {
		b.requestedDecision = "cgroup_tgid"
		if config.Direct {
			b.requestedDecision = "direct_tgid"
		}
	}
	if config.Direct {
		ownerTGID, ownerErr := selfBypassOwner()
		if ownerErr == nil && features.HaveProgramHelper(CiliumEBPF.CGroupSockAddr, asm.FnGetCurrentPidTgid) == nil {
			config.Direct = false
			b.directTGID = ownerTGID
			b.directVerified = false
			b.decisionProbe = "pass"
			b.directFallback = config
			b.applySelfBypassPathLocked(selfBypassDirectTGIDPath)
			b.mode.Store(uint32(SelfBypassDirectTGID))
			return nil
		}
		if ownerErr != nil {
			b.decisionProbe = "unknown"
			b.fallbackReason = "direct_tgid_owner_unavailable"
			b.recordFallbackAttemptLocked("direct_tgid", "owner", b.fallbackReason, ownerErr)
		} else {
			b.decisionProbe = "fail"
			b.fallbackReason = "direct_tgid_helper_unavailable"
			b.recordFallbackAttemptLocked("direct_tgid", "helper_probe", b.fallbackReason, nil)
		}
	}
	b.storageRequested = config.EnableSocketStorage
	b.storagePreferred = config.EnableSocketStorage
	storageFD := -1
	if b.storageRequested {
		if storage, storageErr := b.prepareStorageLocked(); storageErr == nil {
			storageFD = storage.FD()
		} else {
			b.fallbackReason = "sk_storage_map_unavailable"
			b.recordFallbackAttemptLocked("sk_storage", "map_create", b.fallbackReason, storageErr)
		}
	}
	if lenOpenCgroupProgramLinks(b.links) > 0 {
		if err := b.closeHooks(); err != nil {
			return E.Cause(err, "finish previous eBPF self-bypass cleanup")
		}
	}
	cgroupPath, err := DetectProcessCgroup2Path()
	if err != nil {
		b.fallbackReason = "cgroup_path_unavailable"
		b.recordFallbackAttemptLocked("cgroup", "path_detect", b.fallbackReason, err)
		return E.Cause(err, "detect process cgroup v2")
	}
	exclusive, exclusiveErr := processCgroupExclusive(cgroupPath)
	var attachErrors []error
	if exclusiveErr != nil {
		attachErrors = append(attachErrors, exclusiveErr)
	}
	var ownerTGID uint32
	if exclusive {
		var ownerErr error
		ownerTGID, ownerErr = selfBypassOwner()
		if ownerErr != nil {
			attachErrors = append(attachErrors, ownerErr)
			exclusive = false
		}
	} else if exclusiveErr == nil {
		attachErrors = append(attachErrors, E.New("process cgroup contains other processes"))
	}
	if !exclusive {
		b.recordFallbackAttemptLocked("cgroup_tgid", "ownership", "exclusive_cgroup_unavailable", E.Errors(attachErrors...))
	}
	if exclusive {
		b.cgroupPath = cgroupPath
		b.cgroupConfig = config
		b.cgroupOwnerTGID = ownerTGID
		createStorageFD := storageFD
		createReleaseErr := b.attachCgroupSocket(cgroupPath, ownerTGID, createStorageFD)
		if createReleaseErr == nil {
			createReleaseErr = b.verifyOwnerMetadata(false, config, createStorageFD >= 0)
			if createReleaseErr == nil {
				b.storageProducer = createStorageFD >= 0
				b.applySelfBypassPathLocked(selfBypassCgroupSocketPath)
				b.mode.Store(uint32(SelfBypassCgroupSocket))
				return nil
			}
			if closeErr := b.closeHooks(); closeErr != nil {
				return E.Errors(createReleaseErr, closeErr)
			}
		}
		attachErrors = append(attachErrors, createReleaseErr)
		b.recordFallbackAttemptLocked("cgroup_sock_create", "attach_and_verify", "cgroup_socket_create_unavailable", createReleaseErr)
		if lenOpenCgroupProgramLinks(b.links) > 0 {
			return E.Errors(attachErrors...)
		}
		if createStorageFD >= 0 {
			// The storage writer is optional. Retry the same strongest ownership
			// hook with the cookie-only program before falling back to later hooks.
			createReleaseErr = b.attachCgroupSocket(cgroupPath, ownerTGID, -1)
			if createReleaseErr == nil {
				createReleaseErr = b.verifyOwnerMetadata(false, config, false)
				if createReleaseErr == nil {
					b.fallbackReason = "sk_storage_cgroup_writer_unavailable"
					b.applySelfBypassPathLocked(selfBypassCgroupSocketPath)
					b.mode.Store(uint32(SelfBypassCgroupSocket))
					return nil
				}
				if closeErr := b.closeHooks(); closeErr != nil {
					return E.Errors(createReleaseErr, closeErr)
				}
			}
			attachErrors = append(attachErrors, createReleaseErr)
			b.recordFallbackAttemptLocked("cgroup_sock_create", "cookie_retry", "sk_storage_cgroup_writer_unavailable", createReleaseErr)
			if lenOpenCgroupProgramLinks(b.links) > 0 {
				return E.Errors(attachErrors...)
			}
		}
		socketAddrStorageFD := storageFD
		socketAddrErr := b.attachCgroupSocketAddr(cgroupPath, config, ownerTGID, socketAddrStorageFD)
		if socketAddrErr == nil {
			socketAddrErr = b.verifyOwnerMetadata(true, config, socketAddrStorageFD >= 0)
			if socketAddrErr == nil {
				if releaseErr := b.attachCgroupRelease(cgroupPath, false); releaseErr == nil {
					b.storageProducer = socketAddrStorageFD >= 0
					b.applySelfBypassPathLocked(selfBypassCgroupAddressReleasePath)
					b.mode.Store(uint32(SelfBypassCgroupSocketAddrRelease))
					return nil
				} else {
					b.recordFallbackAttemptLocked("cgroup_addr_release", "release_attach", "socket_release_unavailable", releaseErr)
				}
				// Keep the address hooks active and pair them with userspace cookie
				// registration. The registration wrapper provides exact cleanup;
				// closed-entry reclamation remains the last-resort safety net.
				b.fallbackReason = "socket_release_unavailable"
				b.storageProducer = socketAddrStorageFD >= 0
				b.applySelfBypassPathLocked(selfBypassCgroupAddressPath)
				b.mode.Store(uint32(SelfBypassCgroupSocketAddr))
				return nil
			}
			if closeErr := b.closeHooks(); closeErr != nil {
				return E.Errors(socketAddrErr, closeErr)
			}
		}
		attachErrors = append(attachErrors, socketAddrErr)
		b.recordFallbackAttemptLocked("cgroup_addr", "attach_and_verify", "cgroup_addr_unavailable", socketAddrErr)
		if lenOpenCgroupProgramLinks(b.links) > 0 {
			return E.Errors(attachErrors...)
		}
		if socketAddrStorageFD >= 0 {
			socketAddrErr = b.attachCgroupSocketAddr(cgroupPath, config, ownerTGID, -1)
			if socketAddrErr == nil {
				socketAddrErr = b.verifyOwnerMetadata(true, config, false)
				if socketAddrErr == nil {
					if releaseErr := b.attachCgroupRelease(cgroupPath, false); releaseErr == nil {
						b.fallbackReason = "sk_storage_cgroup_writer_unavailable"
						b.applySelfBypassPathLocked(selfBypassCgroupAddressReleasePath)
						b.mode.Store(uint32(SelfBypassCgroupSocketAddrRelease))
						return nil
					} else {
						b.recordFallbackAttemptLocked("cgroup_addr_release", "release_attach", "socket_release_unavailable", releaseErr)
					}
					b.fallbackReason = "socket_release_unavailable"
					b.applySelfBypassPathLocked(selfBypassCgroupAddressPath)
					b.mode.Store(uint32(SelfBypassCgroupSocketAddr))
					return nil
				}
				if closeErr := b.closeHooks(); closeErr != nil {
					return E.Errors(socketAddrErr, closeErr)
				}
			}
			attachErrors = append(attachErrors, socketAddrErr)
			b.recordFallbackAttemptLocked("cgroup_addr", "cookie_retry", "sk_storage_cgroup_writer_unavailable", socketAddrErr)
			if lenOpenCgroupProgramLinks(b.links) > 0 {
				return E.Errors(attachErrors...)
			}
		}
	}

	// A release-only hook is safe on a shared cgroup: it only deletes entries
	// whose cookies are already present in our map, and never marks sockets.
	// The process cgroup is shared in this branch.  A release-only helper is
	// optional and must never turn a shared hook into legacy single-program
	// mode, otherwise the interception backend cannot attach its own
	// multi-program/link hook afterwards.
	if releaseErr := b.attachCgroupRelease(cgroupPath, true); releaseErr == nil {
		b.applySelfBypassPathLocked(selfBypassUserspaceReleasePath)
		b.mode.Store(uint32(SelfBypassUserspaceRelease))
		b.fallbackReason = "cgroup_socket_hooks_unavailable"
		return nil
	} else {
		b.fallbackReason = "cgroup_hooks_unavailable"
		b.recordFallbackAttemptLocked("userspace_release", "attach", b.fallbackReason, releaseErr)
		attachErrors = append(attachErrors, releaseErr)
	}
	return E.Errors(attachErrors...)
}

func (b *SelfBypass) applySelfBypassPathLocked(path selfBypassPath) {
	b.decisionBackend = path.decision
	b.producerBackend = path.producer
	b.visibilityBackend = path.visibility
	b.cleanupBackend = path.cleanup
	b.reclaimBackend = path.reclaim
	b.attachmentBackend = b.currentAttachmentBackend()
	b.setLifecycleNeeds(path.register, path.unregister)
}

func (b *SelfBypass) setLifecycleNeeds(registration, unregister bool) {
	state := uint32(selfBypassLifecycleConfigured)
	if registration {
		state |= selfBypassLifecycleRegistration
	}
	if unregister {
		state |= selfBypassLifecycleUnregister
	}
	b.lifecycle.Store(state)
}
