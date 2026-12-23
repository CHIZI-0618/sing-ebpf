//go:build with_ebpf && linux && ebpf_integration

package core

import "errors"

// SetTransportTestClassifier keeps the verified peer-capable delivery pair
// unchanged while varying the classifier before any program is exposed.
// Only the integration binary can select these two controls.
func (b *TCBackend) SetTransportTestClassifier(udpPeer bool) error {
	b.access.Lock()
	defer b.access.Unlock()
	if b.runtime == nil || b.programsExposed || b.control.Enabled != 0 || !peerProgramLoaded(b.sharedRedirect) {
		return errors.New("need an unexposed peer-capable TC test backend")
	}
	section := "classifier/shared_ingress_ethernet_isolated"
	if udpPeer {
		section = "classifier/shared_ingress_ethernet_udp_peer"
	}
	programs, err := loadObjectPrograms(loadTC, b.runtime.maps, []programSelection{{
		section: section, kernelProgramName: kernelProgramNameTCSharedEthernet,
	}})
	if err != nil {
		return err
	}
	previous := b.runtime.programs[tcProgramSharedIngressEthernet]
	b.runtime.programs[tcProgramSharedIngressEthernet] = programs[0]
	return previous.Close()
}
