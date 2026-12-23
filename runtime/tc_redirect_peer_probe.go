//go:build with_ebpf && (linux || android)

package runtime

import (
	"bytes"
	"encoding/binary"
	"errors"
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

var probeSharedPeer = (*tcDeliveryLink).probePeer

func ordinaryRedirect(stage string) commonEBPF.BackendSelection {
	return commonEBPF.BackendSelection{Requested: "bpf_redirect", Probed: "unknown", Selected: "bpf_redirect", Stage: stage, Verified: true}
}

func (d *tcDeliveryLink) selectSharedRedirect(backend *commonEBPF.TCBackend, priority uint16) error {
	if d.redirect.Type() == "veth" && d.delivery.Type() == "veth" {
		return d.probeSharedRedirect(backend, priority)
	}
	// Native delivery requires the netkit primary unless the experiment
	// moves its gate to private ingress during attachment.
	if state, _ := rawTCBackend(backend).SharedRedirectCandidate(); state.Requested != "" {
		d.sharedRedirect = ordinaryRedirect("delivery_link")
	}
	return nil
}

func (d *tcDeliveryLink) probeSharedRedirect(backend *commonEBPF.TCBackend, priority uint16) error {
	state, ready := rawTCBackend(backend).SharedRedirectCandidate()
	if state.Requested == "" {
		return nil
	}
	if ready {
		probeErr := probeSharedPeer(d, priority)
		// Never publish the pair or install the return hook over a live probe.
		// The candidate owns both handles until cleanup succeeds.
		if err := E.Errors(closeOwned(&d.returnHook), detachTCFilterOwned(&d.returnFilter)); err != nil {
			return E.Cause(err, "detach TC peer probe")
		}
		if probeErr == nil {
			state.Verify("bpf_redirect_peer", "runtime_probe")
			d.sharedRedirect = state
			return nil
		}
		state.Reject("bpf_redirect_peer", "runtime_probe", "redirect_peer_delivery_failed", probeErr)
	}
	state.Verify("bpf_redirect", "fallback")
	d.sharedRedirect = state
	return nil
}

// TC_ACT_REDIRECT is returned before the kernel checks the peer. Reflect one
// experimental Ethernet frame from the private end through host ingress and
// require it back on private ingress before exposing the pair to traffic.
func (d *tcDeliveryLink) probePeer(priority uint16) error {
	protocol := binary.NativeEndian.Uint16([]byte{0x88, 0xb5})
	index := d.redirect.Attrs().Index
	program, err := CiliumEBPF.NewProgram(&CiliumEBPF.ProgramSpec{
		Name: "sb_peer_probe", Type: CiliumEBPF.SchedCLS, License: "GPL",
		Instructions: asm.Instructions{
			asm.LoadMem(asm.R0, asm.R1, 16, asm.Word), // __sk_buff.protocol
			asm.JNE.Imm(asm.R0, int32(protocol), "drop"),
			asm.Mov.Imm(asm.R1, int32(index)),
			asm.Mov.Imm(asm.R2, 0),
			asm.FnRedirectPeer.Call(),
			asm.Return(),
			asm.Mov.Imm(asm.R0, 2).WithSymbol("drop"), // TC_ACT_SHOT
			asm.Return(),
		},
	})
	if err != nil {
		return E.Cause(err, "load TC peer probe")
	}
	defer program.Close()
	d.returnHook, err = link.AttachTCX(link.TCXOptions{Interface: index, Program: program, Attach: CiliumEBPF.AttachTCXIngress})
	if err != nil {
		if err = ensureTCClsact(d.redirect); err != nil {
			return err
		}
		d.returnFilter, err = attachTCFilter(d.redirect, netlink.HANDLE_MIN_INGRESS, program.FD(), "sb_peer_probe", tcReturnFilterHandle, priority)
		if err != nil {
			return E.Cause(err, "attach TC peer probe")
		}
	}
	return d.namespace.with(func() error {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
		if err != nil {
			return E.Cause(err, "open TC peer probe socket")
		}
		defer unix.Close(fd)
		peer := d.delivery.Attrs()
		bind := &unix.SockaddrLinklayer{Protocol: protocol, Ifindex: peer.Index}
		if err = unix.Bind(fd, bind); err != nil {
			return E.Cause(err, "bind TC peer probe socket")
		}
		frame := make([]byte, 60)
		copy(frame[:6], peer.HardwareAddr)
		copy(frame[6:12], d.redirect.Attrs().HardwareAddr)
		binary.NativeEndian.PutUint16(frame[12:14], protocol)
		copy(frame[14:], d.deliveryName)
		if err = unix.Sendto(fd, frame, 0, bind); err != nil {
			return E.Cause(err, "send TC peer probe frame")
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		received := make([]byte, len(frame)+1)
		deadline := time.Now().Add(100 * time.Millisecond)
		for time.Now().Before(deadline) {
			n, err := unix.Poll(poll, max(1, int(time.Until(deadline)/time.Millisecond)))
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				return err
			}
			if n == 0 {
				break
			}
			n, source, err := unix.Recvfrom(fd, received, 0)
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				return err
			}
			from, ok := source.(*unix.SockaddrLinklayer)
			if ok && from.Ifindex == peer.Index && from.Pkttype != unix.PACKET_OUTGOING && bytes.Equal(received[:n], frame) {
				return nil
			}
		}
		return errors.New("TC peer probe frame was not received")
	})
}
