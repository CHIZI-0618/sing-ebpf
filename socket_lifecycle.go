//go:build with_ebpf && (linux || android)

package singebpf

import (
	"net"
	"sync"
	"syscall"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// SocketRegistry is the socket owner's wire contract. It exposes no maps,
// program handles, backend names or application routing policy.
type SocketRegistry interface {
	NeedsUserspaceRegistration() bool
	NeedsUserspaceUnregister() bool
	RegisterSocket(syscall.RawConn) (SocketRegistration, error)
	SocketCookie(syscall.RawConn) (uint64, error)
	UnregisterCookie(uint64) error
}

func (b *SelfBypass) UnregisterCookie(cookie uint64) error {
	return b.UnregisterSocket(SocketRegistration{Cookie: cookie})
}

// RegisterPacketConn publishes a successfully bound packet socket. Registering
// in a ListenConfig control alone cannot roll back a subsequent bind failure.
func RegisterPacketConn(registry SocketRegistry, conn net.PacketConn) (SocketRegistration, error) {
	if registry == nil {
		return SocketRegistration{}, nil
	}
	socket, ok := conn.(syscall.Conn)
	if !ok {
		return SocketRegistration{}, nil
	}
	return RegisterListener(registry, socket)
}

// RegisterPacketConnCleanup registers a bound socket and returns an idempotent
// cleanup for the exact cookie published. Call it before closing the socket.
// A nil cleanup means the caller has no userspace cleanup to perform.
func RegisterPacketConnCleanup(registry SocketRegistry, conn net.PacketConn) (func(), error) {
	reg, err := RegisterPacketConn(registry, conn)
	if err != nil || !reg.Active() || !registry.NeedsUserspaceUnregister() {
		return nil, err
	}
	return cookieCleanup(registry, reg.Cookie), nil
}

// RegisterListener publishes an already-created listener; ownership of the
// listener and its registration remains with the caller.
func RegisterListener(registry SocketRegistry, socket syscall.Conn) (SocketRegistration, error) {
	if registry == nil || !registry.NeedsUserspaceRegistration() || socket == nil {
		return SocketRegistration{}, nil
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return SocketRegistration{}, err
	}
	return registry.RegisterSocket(raw)
}

// SocketCleanup captures the cookie while the FD is live. Invoke the callback
// before closing the socket. It never closes the shared registry.
func SocketCleanup(registry SocketRegistry, raw syscall.RawConn) func() {
	if registry == nil || !registry.NeedsUserspaceUnregister() {
		return nil
	}
	cookie, err := registry.SocketCookie(raw)
	if err != nil || cookie == 0 {
		return nil
	}
	return cookieCleanup(registry, cookie)
}

func cookieCleanup(registry SocketRegistry, cookie uint64) func() {
	return sync.OnceFunc(func() { _ = registry.UnregisterCookie(cookie) })
}

// BindSocketConn retains close ownership while exposing the underlying I/O
// capabilities (including half-close) through sing's Upstream convention.
// Lazy application dialers must bind their eventual socket instead.
func BindSocketConn(registry SocketRegistry, conn net.Conn) net.Conn {
	if registry == nil || !registry.NeedsUserspaceUnregister() {
		return conn
	}
	socket, ok := conn.(syscall.Conn)
	if !ok {
		return conn
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return conn
	}
	return &registeredConn{Conn: conn, raw: raw, cleanup: SocketCleanup(registry, raw)}
}

// BindSocketPacketConn couples cleanup for an already registered packet socket
// to Close. Use RegisterPacketConnCleanup after binding a new socket.
func BindSocketPacketConn(registry SocketRegistry, conn net.PacketConn) net.PacketConn {
	if registry == nil || !registry.NeedsUserspaceUnregister() {
		return conn
	}
	socket, ok := conn.(syscall.Conn)
	if !ok {
		return conn
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return conn
	}
	return wrapPacketConn(conn, SocketCleanup(registry, raw), raw)
}

// WrapPacketConnCleanup couples cleanup to the final owner, which may be a
// transport wrapper around the socket passed to RegisterPacketConnCleanup.
// Only expose raw socket access when that owner exposes it.
func WrapPacketConnCleanup(conn net.PacketConn, cleanup func()) net.PacketConn {
	if cleanup == nil || conn == nil {
		return conn
	}
	var raw syscall.RawConn
	if socket, ok := conn.(syscall.Conn); ok {
		if r, err := socket.SyscallConn(); err == nil {
			raw = r
		}
	}
	return wrapPacketConn(conn, cleanup, raw)
}

func wrapPacketConn(conn net.PacketConn, cleanup func(), raw syscall.RawConn) net.PacketConn {
	wrapped := &registeredPacketConn{PacketConn: conn, packet: bufio.NewPacketConn(conn), cleanup: cleanup}
	if raw == nil {
		return wrapped
	}
	return &registeredRawPacketConn{registeredPacketConn: wrapped, raw: raw}
}

type registeredConn struct {
	net.Conn
	raw     syscall.RawConn
	cleanup func()
	once    sync.Once
	err     error
}

func (c *registeredConn) Close() error {
	c.once.Do(func() {
		if c.cleanup != nil {
			c.cleanup()
		}
		c.err = c.Conn.Close()
	})
	return c.err
}

func (c *registeredConn) SyscallConn() (syscall.RawConn, error) { return c.raw, nil }
func (c *registeredConn) Upstream() any                         { return c.Conn }
func (c *registeredConn) ReaderReplaceable() bool               { return true }
func (c *registeredConn) WriterReplaceable() bool               { return true }

// registeredPacketConn is a sing NetPacketConn itself. Left a plain
// net.PacketConn, sing wraps it in a generic packet conn that hides SyscallConn,
// and the relay then falls back to one sendto/recvfrom per datagram in both
// directions instead of batched sendmmsg/recvmmsg with UDP GSO.
type registeredPacketConn struct {
	net.PacketConn
	packet  N.NetPacketConn
	cleanup func()
	once    sync.Once
	err     error
}

func (c *registeredPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	return c.packet.ReadPacket(buffer)
}

func (c *registeredPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	return c.packet.WritePacket(buffer, destination)
}

func (c *registeredPacketConn) Close() error {
	c.once.Do(func() {
		if c.cleanup != nil {
			c.cleanup()
		}
		c.err = c.PacketConn.Close()
	})
	return c.err
}

type registeredRawPacketConn struct {
	*registeredPacketConn
	raw syscall.RawConn
}

func (c *registeredRawPacketConn) SyscallConn() (syscall.RawConn, error) { return c.raw, nil }
func (c *registeredPacketConn) Upstream() any                            { return c.PacketConn }
func (c *registeredPacketConn) ReaderReplaceable() bool                  { return true }
func (c *registeredPacketConn) WriterReplaceable() bool                  { return true }

var (
	_ SocketRegistry  = (*SelfBypass)(nil)
	_ N.NetPacketConn = (*registeredPacketConn)(nil)
	_ syscall.Conn    = (*registeredRawPacketConn)(nil)
)
