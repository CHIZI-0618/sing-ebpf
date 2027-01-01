//go:build with_ebpf && (linux || android)

package singebpf

import (
	"errors"
	"syscall"

	core "github.com/CHIZI-0618/sing-ebpf/internal/core"
)

type SelfBypass struct {
	core.SelfBypassHandle
}

// NewSelfBypass creates a lazy socket registry. The owner must keep it alive
// until all callers have released their registrations, then close it.
func NewSelfBypass() (*SelfBypass, error) {
	backend, err := core.NewSelfBypass()
	if err != nil {
		return nil, err
	}
	return &SelfBypass{SelfBypassHandle: core.NewSelfBypassHandle(backend)}, nil
}

// NewSelfBypassWithCapacity selects the socket capacity for a lazy registry.
func NewSelfBypassWithCapacity(capacity uint32) (*SelfBypass, error) {
	backend, err := core.NewSelfBypassWithCapacity(capacity)
	if err != nil {
		return nil, err
	}
	return &SelfBypass{SelfBypassHandle: core.NewSelfBypassHandle(backend)}, nil
}

func (b *SelfBypass) AttachCgroup(config SelfBypassCgroupConfig) error {
	return core.UnwrapSelfBypass(b).AttachCgroup(config)
}

func (b *SelfBypass) CgroupAttached() bool {
	return b != nil && core.UnwrapSelfBypass(b).CgroupAttached()
}

func (b *SelfBypass) Mode() SelfBypassMode {
	if b == nil {
		return SelfBypassUserspace
	}
	return core.UnwrapSelfBypass(b).Mode()
}

func (b *SelfBypass) CleanupMode() string {
	if b == nil {
		return SelfBypassUserspace.CleanupMode()
	}
	return core.UnwrapSelfBypass(b).Mode().CleanupMode()
}

func (b *SelfBypass) NeedsUserspaceRegistration() bool {
	return b != nil && core.UnwrapSelfBypass(b).NeedsUserspaceRegistration()
}

func (b *SelfBypass) NeedsUserspaceUnregister() bool {
	return b != nil && core.UnwrapSelfBypass(b).NeedsUserspaceUnregister()
}

// Diagnostics reports the actual ownership, metadata, cleanup and attachment
// backends selected after capability probing and verifier fallback.
func (b *SelfBypass) Diagnostics() SelfBypassDiagnostics {
	if b == nil {
		return core.SelfBypassDiagnostics{}
	}
	return core.UnwrapSelfBypass(b).Diagnostics()
}

func (b *SelfBypass) CleanupBackend() string {
	if b == nil {
		return "userspace_unregister"
	}
	return core.UnwrapSelfBypass(b).CleanupBackend()
}

func (b *SelfBypass) FallbackReason() string {
	if b == nil {
		return ""
	}
	return core.UnwrapSelfBypass(b).FallbackReason()
}

// RegisterSocket publishes a live socket. Retain the returned registration
// for rollback if binding or connecting subsequently fails.
func (b *SelfBypass) RegisterSocket(rawConn syscall.RawConn) (SocketRegistration, error) {
	if b == nil {
		return core.UnwrapSelfBypass(nil).RegisterSocket(rawConn)
	}
	return core.UnwrapSelfBypass(b).RegisterSocket(rawConn)
}

func (b *SelfBypass) SocketCookie(rawConn syscall.RawConn) (uint64, error) {
	if b == nil {
		return 0, errors.New("eBPF self-bypass map is unavailable")
	}
	return core.UnwrapSelfBypass(b).SocketCookie(rawConn)
}

// UnregisterSocket removes the exact registration returned by RegisterSocket.
func (b *SelfBypass) UnregisterSocket(registration SocketRegistration) error {
	if b == nil {
		return nil
	}
	return core.UnwrapSelfBypass(b).UnregisterSocket(registration)
}

func (b *SelfBypass) IsClosed() bool {
	return b == nil || core.UnwrapSelfBypass(b).IsClosed()
}

func (b *SelfBypass) Close() error {
	if b == nil {
		return nil
	}
	return core.UnwrapSelfBypass(b).Close()
}
