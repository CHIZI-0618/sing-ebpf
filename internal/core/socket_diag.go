//go:build with_ebpf && (linux || android)

package core

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

const (
	socketDiagReceiveBufferSize = 64 << 10
	inetDiagRequestSize         = 56
	inetDiagMessageMinimumSize  = 72
	inetDiagMessageCookieOffset = 44
	inetDiagAllStates           = 0xffffffff
	socketDiagDumpTimeout       = 2 * time.Second
)

func collectLiveUDPSocketCookies(live map[uint64]struct{}) (string, error) {
	return collectLiveUDPSocketCookiesMeasured(live, &UDPSocketLivenessWork{})
}

// UDPSocketLivenessWork reports maintenance work, never packet-path activity.
type UDPSocketLivenessWork struct {
	NamespaceChecks uint32
	Dumps           uint32
	Cookies         uint32
	NamespaceTime   time.Duration
	DumpTime        time.Duration
}

func collectLiveUDPSocketCookiesMeasured(live map[uint64]struct{}, work *UDPSocketLivenessWork) (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	started := time.Now()
	var reference unix.Stat_t
	if err := unix.Stat("/proc/self/task/"+strconv.Itoa(unix.Gettid())+"/ns/net", &reference); err != nil {
		return "", E.Cause(err, "inspect current network namespace")
	}
	foreign, err := inspectNetworkNamespaces("/proc", reference, &work.NamespaceChecks)
	work.NamespaceTime = time.Since(started)
	if err != nil {
		return "", err
	}
	if foreign {
		return UDPSocketReclaimForeignNamespace, nil
	}
	clear(live)
	started = time.Now()
	work.Dumps++
	err = dumpLiveUDPSocketCookies(live)
	work.DumpTime = time.Since(started)
	work.Cookies = uint32(len(live))
	if udpSocketDiagUnavailable(err) {
		return UDPSocketReclaimDiagUnavailable, nil
	}
	return "", err
}

func udpSocketDiagUnavailable(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EPROTONOSUPPORT)
}

func foreignNetworkNamespaceInUse(procRoot string, reference unix.Stat_t) (bool, error) {
	var checks uint32
	return inspectNetworkNamespaces(procRoot, reference, &checks)
}

func inspectNetworkNamespaces(procRoot string, reference unix.Stat_t, checks *uint32) (bool, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return false, E.Cause(err, "enumerate processes")
	}
	for _, entry := range entries {
		if _, parseErr := strconv.ParseUint(entry.Name(), 10, 32); parseErr != nil {
			continue
		}
		var namespace unix.Stat_t
		*checks += 1
		err = unix.Stat(filepath.Join(procRoot, entry.Name(), "ns", "net"), &namespace)
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
			continue
		}
		if err != nil {
			return false, E.Cause(err, "inspect network namespace of process ", entry.Name())
		}
		if namespace.Dev != reference.Dev || namespace.Ino != reference.Ino {
			return true, nil
		}
	}
	return false, nil
}

func dumpLiveUDPSocketCookies(live map[uint64]struct{}) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return E.Cause(err, "open socket diagnostics")
	}
	defer unix.Close(fd)
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return E.Cause(err, "bind socket diagnostics")
	}
	buffer := make([]byte, socketDiagReceiveBufferSize)
	deadline := time.Now().Add(socketDiagDumpTimeout)
	var sequence uint32
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		for _, protocol := range []uint8{unix.IPPROTO_UDP, unix.IPPROTO_UDPLITE} {
			sequence++
			err = dumpSocketDiag(fd, buffer, sequence, family, protocol, live, deadline)
			if protocol == unix.IPPROTO_UDPLITE && errors.Is(err, unix.ENOENT) {
				continue
			}
			if err != nil {
				return E.Cause(err, "dump UDP sockets")
			}
		}
	}
	return nil
}

func dumpSocketDiag(fd int, buffer []byte, sequence uint32, family, protocol uint8, live map[uint64]struct{}, deadline time.Time) error {
	if err := unix.Sendto(fd, encodeInetDiagDumpRequest(sequence, family, protocol), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return unix.ETIMEDOUT
		}
		timeout := unix.NsecToTimeval(remaining.Nanoseconds())
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
			return err
		}
		n, _, flags, sender, err := unix.Recvmsg(fd, buffer, nil, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if address, ok := sender.(*unix.SockaddrNetlink); !ok || address.Pid != 0 {
			return unix.EBADMSG
		}
		if flags&unix.MSG_TRUNC != 0 {
			return unix.EMSGSIZE
		}
		if n == 0 {
			return unix.EIO
		}
		done, err := parseInetDiagMessages(buffer[:n], sequence, live)
		if err != nil || done {
			return err
		}
	}
}

func encodeInetDiagDumpRequest(sequence uint32, family, protocol uint8) []byte {
	message := make([]byte, unix.NLMSG_HDRLEN+inetDiagRequestSize)
	binary.NativeEndian.PutUint32(message[0:4], uint32(len(message)))
	binary.NativeEndian.PutUint16(message[4:6], unix.SOCK_DIAG_BY_FAMILY)
	binary.NativeEndian.PutUint16(message[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(message[8:12], sequence)
	request := message[unix.NLMSG_HDRLEN:]
	request[0] = family
	request[1] = protocol
	binary.NativeEndian.PutUint32(request[4:8], inetDiagAllStates)
	return message
}

func parseInetDiagMessages(data []byte, sequence uint32, live map[uint64]struct{}) (bool, error) {
	for len(data) >= unix.NLMSG_HDRLEN {
		length := binary.NativeEndian.Uint32(data[0:4])
		if length < unix.NLMSG_HDRLEN || uint64(length) > uint64(len(data)) {
			return false, unix.EBADMSG
		}
		messageType := binary.NativeEndian.Uint16(data[4:6])
		messageFlags := binary.NativeEndian.Uint16(data[6:8])
		messageSequence := binary.NativeEndian.Uint32(data[8:12])
		payload := data[unix.NLMSG_HDRLEN:length]
		aligned := min((int(length)+unix.NLMSG_ALIGNTO-1)&^(unix.NLMSG_ALIGNTO-1), len(data))
		data = data[aligned:]
		// OVERRUN can have no request sequence. A partial dump is never
		// sufficient evidence that a candidate socket no longer exists.
		if messageType == unix.NLMSG_OVERRUN {
			return false, unix.ENOBUFS
		}
		if messageSequence != sequence {
			continue
		}
		if messageFlags&unix.NLM_F_DUMP_INTR != 0 {
			return false, unix.EINTR
		}
		switch messageType {
		case unix.NLMSG_DONE:
			if len(payload) >= 4 {
				if status := int32(binary.NativeEndian.Uint32(payload[0:4])); status < 0 {
					return true, unix.Errno(-status)
				}
			}
			return true, nil
		case unix.NLMSG_ERROR:
			if len(payload) < 4 {
				return true, unix.EBADMSG
			}
			if status := int32(binary.NativeEndian.Uint32(payload[0:4])); status < 0 {
				return true, unix.Errno(-status)
			}
		case unix.SOCK_DIAG_BY_FAMILY:
			if len(payload) < inetDiagMessageMinimumSize {
				return false, unix.EBADMSG
			}
			cookie := uint64(binary.NativeEndian.Uint32(payload[inetDiagMessageCookieOffset:])) |
				uint64(binary.NativeEndian.Uint32(payload[inetDiagMessageCookieOffset+4:]))<<32
			live[cookie] = struct{}{}
		}
	}
	if len(data) != 0 {
		return false, unix.EBADMSG
	}
	return false, nil
}
