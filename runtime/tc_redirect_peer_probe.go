//go:build with_ebpf && (linux || android)

package runtime

import (
	"errors"
	"os"
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

// tcPeerProbeProtocol is deliberately outside the protocols used by the data
// plane. The probe is sent only through a newly-created, private delivery pair.
const tcPeerProbeProtocol uint16 = 0x88b5

// probeSharedPeer performs a real packet transfer through the newly-created
// veth. It is intentionally limited to the private pair, so a failed probe
// can only disable the optimization and cannot affect user traffic.
func probeSharedPeer(owner *tcDeliveryLink, backend *commonEBPF.TCBackend) error {
	if os.Getenv("SING_EBPF_TEST_SHARED_REDIRECT") == "ordinary" {
		return errors.New("peer probe disabled for comparison")
	}
	if owner == nil || owner.redirect == nil || owner.delivery == nil {
		return errors.New("TC peer probe has no delivery pair")
	}
	_, ready := rawTCBackend(backend).SharedRedirectCandidate()
	if !ready {
		return errors.New("TC peer redirect program was not loaded")
	}
	program, err := CiliumEBPF.NewProgram(&CiliumEBPF.ProgramSpec{
		Name:    "sing_ebpf_peer_probe",
		Type:    CiliumEBPF.SchedCLS,
		License: "GPL",
		Instructions: asm.Instructions{
			asm.LoadImm(asm.R1, int64(owner.redirect.Attrs().Index), asm.DWord),
			asm.LoadImm(asm.R2, 0, asm.DWord),
			asm.FnRedirectPeer.Call(),
			asm.Return(),
		},
	})
	if err != nil {
		return E.Cause(err, "load bpf_redirect_peer probe")
	}
	defer program.Close()

	hook, err := link.AttachTCX(link.TCXOptions{
		Interface: owner.redirect.Attrs().Index,
		Program:   program,
		Attach:    CiliumEBPF.AttachTCXIngress,
	})
	if err != nil {
		return E.Cause(err, "attach bpf_redirect_peer probe")
	}
	defer hook.Close()

	return owner.namespace.with(func() error {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(packetProtocol(tcPeerProbeProtocol)))
		if err != nil {
			return E.Cause(err, "open TC peer probe socket")
		}
		defer unix.Close(fd)
		if err = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1); err != nil {
			return E.Cause(err, "configure TC peer probe socket")
		}
		peer := owner.delivery.Attrs()
		bind := &unix.SockaddrLinklayer{Protocol: packetProtocol(tcPeerProbeProtocol), Ifindex: peer.Index}
		if err = unix.Bind(fd, bind); err != nil {
			return E.Cause(err, "bind TC peer probe socket")
		}
		host := owner.redirect.Attrs()
		frame := make([]byte, 60)
		copy(frame[:6], peer.HardwareAddr)
		copy(frame[6:12], host.HardwareAddr)
		frame[12] = byte(tcPeerProbeProtocol >> 8)
		frame[13] = byte(tcPeerProbeProtocol & 0xff)
		for index := 14; index < len(frame); index++ {
			frame[index] = byte(index ^ 0xa5)
		}
		deadline := time.Now().Add(100 * time.Millisecond)
		if err = unix.Sendto(fd, frame, 0, bind); err != nil {
			return E.Cause(err, "send TC peer probe frame")
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		for time.Now().Before(deadline) {
			remaining := int(time.Until(deadline) / time.Millisecond)
			if remaining < 1 {
				remaining = 1
			}
			if _, err = unix.Poll(poll, remaining); err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				return E.Cause(err, "wait TC peer probe frame")
			}
			if poll[0].Revents&unix.POLLIN == 0 {
				continue
			}
			received := make([]byte, 2048)
			n, _, recvErr := unix.Recvfrom(fd, received, unix.MSG_DONTWAIT)
			if recvErr != nil {
				if errors.Is(recvErr, unix.EAGAIN) {
					continue
				}
				return E.Cause(recvErr, "receive TC peer probe frame")
			}
			if n >= len(frame) && string(received[:len(frame)]) == string(frame) {
				return nil
			}
		}
		return errors.New("bpf_redirect_peer probe frame was not received")
	})
}

func packetProtocol(protocol uint16) uint16 {
	return protocol<<8 | protocol>>8
}
