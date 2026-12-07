//go:build with_ebpf && (linux || android)

package core

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"runtime"
	"syscall"
	"time"

	"github.com/sagernet/sing/common/control"

	"golang.org/x/sys/unix"
)

const (
	socketDiagUDPDestroyGroup  = 2
	socketDiagUDP6DestroyGroup = 4
	inetDiagProtocol           = 10
)

// UDPDestroyReader reports cookies whose UDP sockets have been destroyed in
// the subscribed network namespace. Close interrupts Read. Notifications are
// lossy: even a verified reader cannot replace the reconciliation watchdog.
type UDPDestroyReader interface {
	Read() (uint64, error)
	Close() error
}

type udpDestroyReader struct {
	file    *os.File
	raw     syscall.RawConn
	buffer  [socketDiagReceiveBufferSize]byte
	pending []byte
}

// OpenUDPDestroyReader subscribes to namespace-wide UDP destruction events and
// verifies delivery with real IPv4 and, when enabled, IPv6 sockets. The caller
// owns the reader. This experimental acceleration adds kernel work for every
// UDP close in the namespace, including sockets not tracked by this backend.
func (b *CgroupBackend) OpenUDPDestroyReader() (UDPDestroyReader, error) {
	if b == nil {
		return nil, errBackendClosed
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil {
		return nil, errBackendClosed
	}
	if cgroupUDPCleanupModeLocked(b.runtime) != cgroupUDPCleanupLRUFallback {
		return nil, unix.EOPNOTSUPP
	}
	return newUDPDestroyReader(b.enableIPv6)
}

func newUDPDestroyReader(ipv6 bool) (*udpDestroyReader, error) {
	// Both subscription and the probe sockets must belong to the same netns.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "udp-destroy")
	fail := func(err error) (*udpDestroyReader, error) {
		_ = file.Close()
		return nil, err
	}
	groups := uint32(1 << (socketDiagUDPDestroyGroup - 1))
	if ipv6 {
		groups |= 1 << (socketDiagUDP6DestroyGroup - 1)
	}
	if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 256<<10); err != nil {
		return fail(err)
	}
	// Keep ENOBUFS notifications enabled. Subscription alone is not evidence
	// that a vendor kernel actually publishes UDP destroy messages.
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		return fail(err)
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return fail(err)
	}
	reader := &udpDestroyReader{file: file, raw: raw}
	if err = file.SetReadDeadline(time.Now().Add(socketDiagDumpTimeout)); err != nil {
		return fail(err)
	}
	for _, network := range []string{"udp4", "udp6"} {
		if network == "udp6" && !ipv6 {
			continue
		}
		address := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
		if network == "udp6" {
			address.IP = net.IPv6loopback
		}
		socket, openErr := net.ListenUDP(network, address)
		if openErr != nil {
			return fail(openErr)
		}
		cookie, cookieErr := control.Conn0(socket, func(fd uintptr) (uint64, error) {
			return unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
		})
		closeErr := socket.Close()
		if cookieErr != nil {
			return fail(cookieErr)
		}
		if closeErr != nil {
			return fail(closeErr)
		}
		for {
			got, readErr := reader.Read()
			if readErr != nil {
				return fail(readErr)
			}
			if got == cookie {
				break
			}
		}
	}
	if err = file.SetReadDeadline(time.Time{}); err != nil {
		return fail(err)
	}
	return reader, nil
}

func (r *udpDestroyReader) Close() error { return r.file.Close() }

func (r *udpDestroyReader) Read() (uint64, error) {
	for {
		if len(r.pending) != 0 {
			cookie, rest, err := parseUDPDestroyMessage(r.pending)
			r.pending = rest
			if err != nil || cookie != 0 {
				return cookie, err
			}
			continue
		}
		var n, flags int
		var sender unix.Sockaddr
		var recvErr error
		err := r.raw.Read(func(fd uintptr) bool {
			for {
				n, _, flags, sender, recvErr = unix.Recvmsg(int(fd), r.buffer[:], nil, unix.MSG_DONTWAIT)
				if !errors.Is(recvErr, unix.EINTR) {
					return !errors.Is(recvErr, unix.EAGAIN)
				}
			}
		})
		if err != nil {
			return 0, err
		}
		if recvErr != nil {
			return 0, recvErr
		}
		from, ok := sender.(*unix.SockaddrNetlink)
		if !ok || from.Pid != 0 || from.Groups == 0 || n == 0 {
			return 0, unix.EBADMSG
		}
		if flags&unix.MSG_TRUNC != 0 {
			return 0, unix.EMSGSIZE
		}
		r.pending = r.buffer[:n]
	}
}

func parseUDPDestroyMessage(data []byte) (uint64, []byte, error) {
	if len(data) < unix.NLMSG_HDRLEN {
		return 0, nil, unix.EBADMSG
	}
	length := int(binary.NativeEndian.Uint32(data[:4]))
	if length < unix.NLMSG_HDRLEN || length > len(data) {
		return 0, nil, unix.EBADMSG
	}
	rest := data[min((length+3)&^3, len(data)):]
	kind := binary.NativeEndian.Uint16(data[4:6])
	if kind == unix.NLMSG_OVERRUN {
		return 0, nil, unix.ENOBUFS
	}
	if kind != unix.SOCK_DIAG_BY_FAMILY || binary.NativeEndian.Uint32(data[8:12]) != 0 ||
		binary.NativeEndian.Uint16(data[6:8]) != 0 || binary.NativeEndian.Uint32(data[12:16]) != 0 {
		return 0, nil, unix.EBADMSG
	}
	payload := data[unix.NLMSG_HDRLEN:length]
	if len(payload) < inetDiagMessageMinimumSize || (payload[0] != unix.AF_INET && payload[0] != unix.AF_INET6) {
		return 0, nil, unix.EBADMSG
	}
	var udp bool
	for attrs := payload[inetDiagMessageMinimumSize:]; len(attrs) != 0; {
		if len(attrs) < unix.NLA_HDRLEN {
			return 0, nil, unix.EBADMSG
		}
		size := int(binary.NativeEndian.Uint16(attrs[:2]))
		if size < unix.NLA_HDRLEN || size > len(attrs) {
			return 0, nil, unix.EBADMSG
		}
		if binary.NativeEndian.Uint16(attrs[2:4]) == inetDiagProtocol {
			if size != unix.NLA_HDRLEN+1 || attrs[4] != unix.IPPROTO_UDP {
				return 0, nil, unix.EBADMSG
			}
			udp = true
		}
		attrs = attrs[min((size+3)&^3, len(attrs)):]
	}
	if !udp {
		return 0, nil, unix.EBADMSG
	}
	cookie := uint64(binary.NativeEndian.Uint32(payload[inetDiagMessageCookieOffset:])) |
		uint64(binary.NativeEndian.Uint32(payload[inetDiagMessageCookieOffset+4:]))<<32
	if cookie == 0 || cookie == ^uint64(0) {
		return 0, nil, unix.EBADMSG
	}
	return cookie, rest, nil
}
