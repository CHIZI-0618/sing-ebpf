//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"os"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

// SocketCookie returns the stable kernel cookie of a live socket.
func (b *SelfBypass) SocketCookie(rawConn syscall.RawConn) (uint64, error) {
	var cookie uint64
	err := control.Raw(rawConn, func(fd uintptr) error {
		var err error
		cookie, err = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
		return err
	})
	if err != nil {
		return 0, err
	}
	if cookie == 0 {
		return 0, E.New("socket returned an empty eBPF self-bypass cookie")
	}
	return cookie, nil
}

// registerSocket records a socket and returns a lifecycle token. The token can
// be retained by a dial attempt and released after a failed connect, when the
// original file descriptor has already been closed by net.Dialer.
func (b *SelfBypass) registerSocket(rawConn syscall.RawConn) (SocketRegistration, error) {
	if b == nil {
		return SocketRegistration{}, nil
	}
	b.access.RLock()
	if b.sockets == nil && !b.closed {
		// First registration before any data plane prepared the map. Create
		// it now so the socket is still excluded once interception starts;
		// a failure fails the socket rather than leaving it unregistered.
		b.access.RUnlock()
		if _, err := b.PreparedMap(); err != nil && !errors.Is(err, errSelfBypassClosed) {
			return SocketRegistration{}, err
		}
		b.access.RLock()
	}
	defer b.access.RUnlock()
	if b.sockets == nil {
		return SocketRegistration{}, nil
	}
	value := uint32(SocketMetadataSelfBypass)
	if b.storageActive && b.storage != nil {
		storageErr := control.Raw(rawConn, func(fd uintptr) error {
			key := int32(fd)
			return updateMap(b.storage.FD(), unsafe.Pointer(&key), unsafe.Pointer(&value))
		})
		if storageErr == nil {
			// Address-hook mode without sock_release still owns a cookie shadow.
			// Return its token so failed dial attempts can remove that shadow even
			// though the primary socket-local publication succeeded.
			if b.storageProducer && b.NeedsUserspaceUnregister() {
				cookie, cookieErr := b.SocketCookie(rawConn)
				if cookieErr != nil {
					return SocketRegistration{}, E.Cause(cookieErr, "read socket cookie for eBPF self-bypass cleanup")
				}
				return SocketRegistration{Cookie: cookie}, nil
			}
			return SocketRegistration{}, nil
		}
		b.storageWriteFails.Add(1)
		b.cookieFallbacks.Add(1)
	}
	cookie, err := b.SocketCookie(rawConn)
	if err != nil {
		return SocketRegistration{}, E.Cause(err, "read socket cookie for eBPF self-bypass")
	}
	err = updateMap(b.sockets.FD(), unsafe.Pointer(&cookie), unsafe.Pointer(&value))
	if errors.Is(err, unix.E2BIG) {
		b.reclaimAttempts.Add(1)
		b.reclaimLastAt.Store(time.Now().UnixNano())
		reclaimed, reclaimErr := b.reclaimClosedSockets()
		b.reclaimedSockets.Add(uint64(reclaimed))
		if reclaimErr != nil {
			b.reclaimFailures.Add(1)
		}
		if reclaimed > 0 {
			err = updateMap(b.sockets.FD(), unsafe.Pointer(&cookie), unsafe.Pointer(&value))
		}
	}
	if err != nil {
		return SocketRegistration{}, E.Cause(err, "register eBPF self-bypass socket")
	}
	return SocketRegistration{Cookie: cookie}, nil
}

// reclaimClosedSockets removes self-bypass entries whose socket is no longer
// open in this process. It runs only after a map-full update failure, so the
// normal registration path remains one cookie read and one map update.
// Process-tracker policy entries are deliberately left untouched.
func (b *SelfBypass) reclaimClosedSockets() (int, error) {
	var (
		cookie    uint64
		metadata  uint32
		candidate []uint64
	)
	entries := b.sockets.Iterate()
	for entries.Next(&cookie, &metadata) {
		if metadata&SocketMetadataSelfBypass != 0 {
			candidate = append(candidate, cookie)
		}
	}
	if entries.Err() != nil || len(candidate) == 0 {
		return 0, entries.Err()
	}
	open, err := openSocketCookies()
	if err != nil {
		return 0, err
	}
	var (
		reclaimed int
		deleteErr error
	)
	for _, cookie := range candidate {
		if _, loaded := open[cookie]; loaded {
			continue
		}
		if err = b.sockets.Delete(&cookie); err == nil || errors.Is(err, CiliumEBPF.ErrKeyNotExist) {
			if err == nil {
				reclaimed++
			}
		} else {
			deleteErr = errors.Join(deleteErr, err)
		}
	}
	return reclaimed, deleteErr
}

// openSocketCookies returns cookies for all sockets currently open in this
// process. A descriptor reused during the scan can only add a live cookie,
// which is safe to retain.
func openSocketCookies() (map[uint64]struct{}, error) {
	descriptors, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return nil, err
	}
	open := make(map[uint64]struct{}, len(descriptors))
	for _, descriptor := range descriptors {
		fd, err := strconv.Atoi(descriptor.Name())
		if err != nil {
			continue
		}
		if cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE); err == nil && cookie != 0 {
			open[cookie] = struct{}{}
		}
	}
	return open, nil
}

// RegisterSocket publishes a socket only when the selected producer requires
// userspace control. The returned token owns any required userspace cleanup.
func (b *SelfBypass) RegisterSocket(rawConn syscall.RawConn) (SocketRegistration, error) {
	if b == nil || !b.NeedsUserspaceRegistration() {
		return SocketRegistration{}, nil
	}
	return b.registerSocket(rawConn)
}

// UnregisterSocket releases a token returned by RegisterSocket. Deletion is
// idempotent because a kernel release hook may already have removed the same
// cookie on a fallback path.
func (b *SelfBypass) UnregisterSocket(registration SocketRegistration) error {
	if b == nil || !registration.Active() || !b.NeedsUserspaceUnregister() {
		return nil
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.sockets == nil {
		return nil
	}
	if err := deleteMap(b.sockets.FD(), unsafe.Pointer(&registration.Cookie)); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return E.Cause(err, "unregister eBPF self-bypass socket")
	}
	return nil
}
