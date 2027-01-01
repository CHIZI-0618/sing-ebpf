//go:build with_ebpf && (linux || android)

package core

import (
	E "github.com/sagernet/sing/common/exceptions"

	BPFGen "github.com/CHIZI-0618/sing-ebpf/internal/bpfgen"
	CiliumEBPF "github.com/cilium/ebpf"
)

func (b *TCBackend) LocalEgressProgramFD(framing TCLinkFraming) int {
	switch framing {
	case TCLinkFramingEthernet:
		return b.programFD(tcProgramLocalEgressEthernet)
	case TCLinkFramingRawIP:
		return b.programFD(tcProgramLocalEgressRawIP)
	default:
		return -1
	}
}

func (b *TCBackend) LocalEgressProgram(framing TCLinkFraming) *CiliumEBPF.Program {
	switch framing {
	case TCLinkFramingEthernet:
		return b.program(tcProgramLocalEgressEthernet)
	case TCLinkFramingRawIP:
		return b.program(tcProgramLocalEgressRawIP)
	default:
		return nil
	}
}

func (b *TCBackend) SharedIngressProgramFD(framing TCLinkFraming) int {
	switch framing {
	case TCLinkFramingEthernet:
		return b.programFD(tcProgramSharedIngressEthernet)
	case TCLinkFramingRawIP:
		return b.programFD(tcProgramSharedIngressRawIP)
	default:
		return -1
	}
}

func (b *TCBackend) SharedIngressProgram(framing TCLinkFraming) *CiliumEBPF.Program {
	switch framing {
	case TCLinkFramingEthernet:
		return b.program(tcProgramSharedIngressEthernet)
	case TCLinkFramingRawIP:
		return b.program(tcProgramSharedIngressRawIP)
	default:
		return nil
	}
}

func (b *TCBackend) DeliveryIngressProgramFD() int { return b.programFD(tcProgramDeliveryIngress) }
func (b *TCBackend) DeliveryIngressSKLookupProgramFD() int {
	return b.programFD(tcProgramDeliveryIngressSKLookup)
}
func (b *TCBackend) UDPSKLookupProgram() *CiliumEBPF.Program {
	return b.program(tcProgramUDPSKLookup)
}
func (b *TCBackend) IsolatedReturnProgramFD() int { return b.programFD(tcProgramIsolatedReturn) }

// LoadNetkitDeliveryPrograms borrows the runtime maps and returns caller-owned
// programs. Native hooks run on transmit: primary delivers to the private peer,
// peer returns to the host. They share the TC packet logic and action ABI.
func (b *TCBackend) LoadNetkitDeliveryPrograms(privateIngress, reservedHeadroom bool) ([]*CiliumEBPF.Program, error) {
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.requireUsableLocked(); err != nil {
		return nil, err
	}
	load := loadTC
	if b.selfStorageActive {
		load = loadTCStorage
	}
	deliveryAttach := CiliumEBPF.AttachNetkitPrimary
	if privateIngress {
		deliveryAttach = CiliumEBPF.AttachTCXIngress
	}
	reply := "classifier/isolated_return"
	if reservedHeadroom {
		reply = "classifier/netkit_reserved_return"
	}
	return loadObjectPrograms(load, b.runtime.maps, []programSelection{
		{section: "classifier/isolated_netkit_delivery", kernelProgramName: "sb_nk_deliver", attachType: deliveryAttach},
		{section: reply, kernelProgramName: "sb_nk_return", attachType: CiliumEBPF.AttachNetkitPeer},
	})
}

// PrivateLookupReady requires every enabled listener to be registered in the
// SOCKMAP. Native transmit hooks cannot assign sockets in the peer namespace.
func (b *TCBackend) PrivateLookupReady() bool {
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil {
		return false
	}
	for family := range 2 {
		if b.tcpListenerEnabled[family] && (!b.tcpListenerMap || b.tcpListenerModes[family] != tcListenerInSockmap) {
			return false
		}
		if b.udpListenerEnabled[family] && (!b.udpListenerMap || b.udpListenerModes[family] != tcListenerInSockmap) {
			return false
		}
	}
	return b.control.Flags&(tcFlagTCP|tcFlagUDP) != 0
}

func (b *TCBackend) NetworkGeneration() uint32 {
	b.access.RLock()
	defer b.access.RUnlock()
	return b.control.NetworkGeneration
}

// LoadPrivateLookup creates a caller-owned, frozen entry gate. Retiring a
// generation revokes it; callers must create a fresh delivery pair and gate.
func (b *TCBackend) LoadPrivateLookup(ifindex, generation uint32) (*CiliumEBPF.Collection, error) {
	b.access.RLock()
	defer b.access.RUnlock()
	if err := b.requireUsableLocked(); err != nil {
		return nil, err
	}
	if ifindex == 0 || generation != b.control.NetworkGeneration {
		return nil, E.New("stale private delivery entry")
	}
	spec, err := BPFGen.LoadPrivateLookup()
	if err != nil {
		return nil, err
	}
	spec.Maps["private_control_map"].Name = "sb_private_ctl"
	spec.Maps["private_listeners"].Name = "sb_private_sock"
	spec.Maps["private_entry_map"].Name = "sb_private_gate"
	spec.Programs["sing_ebpf_private_lookup"].Name = "sb_private_lkup"
	objects, err := CiliumEBPF.NewCollectionWithOptions(spec, CiliumEBPF.CollectionOptions{
		MapReplacements: map[string]*CiliumEBPF.Map{
			"private_control_map": b.runtime.maps["tc_control"],
			"private_listeners":   b.runtime.maps["tc_listener_sockets"],
		},
	})
	if err != nil {
		return nil, err
	}
	gate := objects.Maps["private_entry_map"]
	if err = gate.Put(uint32(0), [2]uint32{ifindex, generation}); err == nil {
		err = gate.Freeze()
	}
	if err != nil {
		objects.Close()
		return nil, err
	}
	return objects, nil
}

func (b *TCBackend) DeliveryIngressProgram(skLookup bool) *CiliumEBPF.Program {
	if skLookup {
		return b.program(tcProgramDeliveryIngressSKLookup)
	}
	return b.program(tcProgramDeliveryIngress)
}

func (b *TCBackend) IsolatedReturnProgram() *CiliumEBPF.Program {
	return b.program(tcProgramIsolatedReturn)
}

func (b *TCBackend) programFD(index int) int {
	if b == nil {
		return -1
	}
	b.access.Lock()
	defer b.access.Unlock()
	if b.runtime == nil || index < 0 || index >= len(b.runtime.programs) || b.runtime.programs[index] == nil {
		return -1
	}
	b.programsExposed = true
	return b.runtime.programs[index].FD()
}

func (b *TCBackend) program(index int) *CiliumEBPF.Program {
	if b == nil {
		return nil
	}
	b.access.Lock()
	defer b.access.Unlock()
	if b.runtime == nil || index < 0 || index >= len(b.runtime.programs) {
		return nil
	}
	b.programsExposed = true
	return b.runtime.programs[index]
}
