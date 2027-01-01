//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

const (
	tcListenerUnregistered = iota
	tcListenerInSockmap
	tcListenerByPort
)

// RegisterTCPListener places a plain TCP listener in the SOCKMAP. A SOCKMAP
// rejects MPTCP sockets, which Go listeners use by default since Go 1.24, so
// an MPTCP listener is left out of it and the programs find its TCP subflow
// listener by port instead; that requires a wildcard bind. Registration must
// precede exposing/attaching any program. Any other listener rejection can
// still select direct lookup even when a synthetic probe or SOCKMAP creation
// succeeded (socket protocol and namespace both matter).
func (b *TCBackend) RegisterTCPListener(ipv6 bool, fd int) error {
	b.access.Lock()
	defer b.access.Unlock()
	if !b.tcpListenerMap {
		return nil
	}
	if fd < 0 {
		return E.New("invalid TC eBPF listener socket")
	}
	key := uint32(tcListenerTCP4)
	if ipv6 {
		key = tcListenerTCP6
	}
	value := uint32(fd)
	if err := b.requireUsableLocked(); err != nil {
		return err
	}
	listenerMapFD := b.runtime.maps["tc_listener_sockets"].FD()
	if protocol, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL); err == nil && protocol == unix.IPPROTO_MPTCP {
		// Deleting an empty SOCKMAP slot reports EINVAL rather than ENOENT.
		if err = deleteMap(listenerMapFD, unsafe.Pointer(&key)); err != nil &&
			!errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.EINVAL) {
			return E.Cause(err, "unregister previous TC eBPF TCP listener")
		}
		b.tcpListenerModes[key] = tcListenerByPort
		rejectBackend(b.selections, "tcp_listener", "sockmap", "socket_protocol", "mptcp_listener", nil)
		return nil
	}
	if err := updateMap(listenerMapFD, unsafe.Pointer(&key), unsafe.Pointer(&value)); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) && !b.programsExposed && b.control.Enabled == 0 {
			if fallbackErr := b.useDirectTCPListenersLocked(); fallbackErr == nil {
				rejectBackend(b.selections, "tcp_listener", "sockmap", "registration", "tcp_sockmap_registration_failed", err)
				return nil
			} else {
				return E.Errors(E.Cause(err, "register TC eBPF TCP listener"), fallbackErr)
			}
		}
		return E.Cause(err, "register TC eBPF TCP listener")
	}
	b.tcpListenerModes[key] = tcListenerInSockmap
	return nil
}

// RegisterUDPListener places a UDP listener in the optional SOCKMAP fast
// path. A failed update is deliberately non-fatal: the delivery program keeps
// its sk_lookup_udp fallback, which is required for vendor kernels that accept
// TCP listeners in SOCKMAP but reject UDP listeners or sockets from this
// namespace.
func (b *TCBackend) RegisterUDPListener(ipv6 bool, fd int) error {
	b.access.Lock()
	defer b.access.Unlock()
	if !b.udpListenerMap {
		return nil
	}
	if fd < 0 {
		return E.New("invalid TC eBPF UDP listener socket")
	}
	key := uint32(tcListenerUDP4)
	mode := 0
	if ipv6 {
		key = tcListenerUDP6
		mode = 1
	}
	if err := b.requireUsableLocked(); err != nil {
		return err
	}
	listenerMap, loaded := b.runtime.maps["tc_listener_sockets"]
	if !loaded || listenerMap == nil {
		b.udpListenerMap = false
		b.udpListenerModes[mode] = tcListenerByPort
		rejectBackend(b.selections, "udp_listener", "sockmap", "registration", "udp_listener_map_unavailable", nil)
		return nil
	}
	listenerMapFD := listenerMap.FD()
	value := uint32(fd)
	if err := updateMap(listenerMapFD, unsafe.Pointer(&key), unsafe.Pointer(&value)); err != nil {
		// This path is an optimization only. Clear the slot if a previous
		// registration existed, then let the BPF program use sk_lookup_udp.
		_ = deleteMap(listenerMapFD, unsafe.Pointer(&key))
		b.udpListenerModes[mode] = tcListenerByPort
		rejectBackend(b.selections, "udp_listener", "sockmap", "registration", "udp_sockmap_registration_failed", err)
		return nil
	}
	b.udpListenerModes[mode] = tcListenerInSockmap
	return nil
}

// UDPListenerLookupMode reports the effective UDP listener lookup path. It
// uses the same sockmap/direct/mixed vocabulary as TCP, but is tracked
// independently because UDP registration can fail while TCP succeeds.
func (b *TCBackend) UDPListenerLookupMode() string {
	b.access.RLock()
	defer b.access.RUnlock()
	return b.udpListenerLookupModeLocked()
}

func (b *TCBackend) udpListenerLookupModeLocked() string {
	if b.control.Flags&tcFlagUDP == 0 {
		return ""
	}
	if !b.udpListenerMap {
		return "direct"
	}
	var inSockmap, byPort, unregistered bool
	for family, mode := range b.udpListenerModes {
		if !b.udpListenerEnabled[family] {
			continue
		}
		switch mode {
		case tcListenerInSockmap:
			inSockmap = true
		case tcListenerByPort:
			byPort = true
		case tcListenerUnregistered:
			unregistered = true
		}
	}
	switch {
	case byPort && inSockmap:
		return "mixed"
	case byPort:
		return "direct"
	case unregistered:
		return "direct"
	default:
		return "sockmap"
	}
}

// UDPSKLookupReady reports whether the optional private-netns SK_LOOKUP path
// has both a loaded program and every enabled UDP listener in its SOCKMAP.
// Runtime attachment is still authoritative: a vendor kernel may load the
// program but reject BPF_LINK_CREATE for the target namespace.
func (b *TCBackend) UDPSKLookupReady() bool {
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil || b.runtime.programs[tcProgramUDPSKLookup] == nil {
		return false
	}
	for family, enabled := range b.udpListenerEnabled {
		if enabled && b.udpListenerModes[family] != tcListenerInSockmap {
			return false
		}
	}
	return b.udpListenerEnabled[0] || b.udpListenerEnabled[1]
}

// UDPEnabled reports whether this backend owns a UDP listener path. It keeps
// optional SK_LOOKUP diagnostics quiet for TCP-only runtimes. A direct UDP
// lookup path is still enabled without the SOCKMAP fast path.
func (b *TCBackend) UDPEnabled() bool {
	if b == nil {
		return false
	}
	b.access.RLock()
	defer b.access.RUnlock()
	return b.udpEnabled
}

func (b *TCBackend) useDirectTCPListenersLocked() error {
	if b.programsExposed || b.control.Enabled != 0 {
		return E.New("cannot replace exposed TC listener programs")
	}
	var selections []programSelection
	var indexes []int
	add := func(index int, section, name string) {
		if b.runtime.programs[index] != nil {
			indexes = append(indexes, index)
			selections = append(selections, programSelection{section: section, kernelProgramName: name})
		}
	}
	add(tcProgramDeliveryIngress, "classifier/isolated_delivery_legacy", kernelProgramNameTCDelivery)
	programs, err := loadObjectPrograms(loadTC, b.runtime.maps, selections)
	if err != nil {
		return err
	}
	var closeErr error
	for n, index := range indexes {
		closeErr = E.Errors(closeErr, b.runtime.programs[index].Close())
		b.runtime.programs[index] = programs[n]
	}
	b.tcpListenerMap = false
	return closeErr
}

// TCPListenerLookupMode reports "sockmap" or "direct", or "mixed" when one
// registered listener family is in the SOCKMAP and the other is found by port.
func (b *TCBackend) TCPListenerLookupMode() string {
	b.access.RLock()
	defer b.access.RUnlock()
	return b.tcpListenerLookupModeLocked()
}

func (b *TCBackend) tcpListenerLookupModeLocked() string {
	if !b.tcpListenerMap {
		return "direct"
	}
	var inSockmap, byPort bool
	for _, mode := range b.tcpListenerModes {
		switch mode {
		case tcListenerInSockmap:
			inSockmap = true
		case tcListenerByPort:
			byPort = true
		}
	}
	switch {
	case byPort && inSockmap:
		return "mixed"
	case byPort:
		return "direct"
	default:
		return "sockmap"
	}
}
