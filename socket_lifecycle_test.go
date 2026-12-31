//go:build with_ebpf && (linux || android)

package singebpf

import (
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type lifecycleTestRegistry struct {
	cleanup    bool
	closed     int
	registered bool
}

func (r *lifecycleTestRegistry) NeedsUserspaceRegistration() bool { return r.cleanup }
func (r *lifecycleTestRegistry) NeedsUserspaceUnregister() bool   { return r.cleanup }
func (r *lifecycleTestRegistry) RegisterSocket(syscall.RawConn) (SocketRegistration, error) {
	r.registered = true
	return SocketRegistration{Cookie: 7}, nil
}
func (r *lifecycleTestRegistry) SocketCookie(syscall.RawConn) (uint64, error) { return 7, nil }
func (r *lifecycleTestRegistry) UnregisterCookie(cookie uint64) error {
	if cookie != 7 {
		panic("wrong cookie")
	}
	r.closed++
	return nil
}

type lifecycleTestConn struct {
	net.Conn
	closes                  int
	readClosed, writeClosed bool
	registry                *lifecycleTestRegistry
}

func (c *lifecycleTestConn) SyscallConn() (syscall.RawConn, error) { return nil, nil }
func (c *lifecycleTestConn) CloseRead() error                      { c.readClosed = true; return nil }
func (c *lifecycleTestConn) CloseWrite() error                     { c.writeClosed = true; return nil }
func (c *lifecycleTestConn) Close() error {
	if c.registry.closed != 1 {
		panic("closed before unregister")
	}
	c.closes++
	return nil
}

func TestSocketLifecyclePreservesOwnershipAndHalfClose(t *testing.T) {
	r := &lifecycleTestRegistry{cleanup: true}
	socket := &lifecycleTestConn{registry: r}
	conn := BindSocketConn(r, socket)
	if err := N.CloseRead(conn); err != nil {
		t.Fatal(err)
	}
	if err := N.CloseWrite(conn); err != nil {
		t.Fatal(err)
	}
	if !socket.readClosed || !socket.writeClosed || r.closed != 0 {
		t.Fatal("half-close released registration")
	}
	if N.UnwrapReader(conn) != socket || N.UnwrapWriter(conn) != socket {
		t.Fatal("lost underlying I/O capabilities")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { _ = conn.Close() })
	}
	wg.Wait()
	if r.closed != 1 || socket.closes != 1 {
		t.Fatal("full close is not idempotent")
	}
}

func TestKernelOwnedSocketLifecycleIsInert(t *testing.T) {
	r := new(lifecycleTestRegistry)
	socket := &lifecycleTestConn{}
	if BindSocketConn(r, socket) != socket || SocketCleanup(r, nil) != nil {
		t.Fatal("kernel-owned socket received userspace wrapper")
	}
	if _, err := RegisterListener(r, inaccessibleLifecycleSocket{}); err != nil || r.registered {
		t.Fatal("kernel-owned listener required userspace registration")
	}
}

type inaccessibleLifecycleSocket struct{}

func (inaccessibleLifecycleSocket) SyscallConn() (syscall.RawConn, error) {
	panic("kernel-owned listener must not access the FD")
}

func TestRegisterPacketConnAfterSuccessfulBind(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	r := &lifecycleTestRegistry{cleanup: true}
	registration, err := RegisterPacketConn(r, socket)
	if err != nil || !registration.Active() || !r.registered {
		t.Fatalf("registration failed: %+v %v", registration, err)
	}
	conn := BindSocketPacketConn(r, socket)
	_ = conn.Close()
	_ = conn.Close()
	if r.closed != 1 {
		t.Fatal("packet socket unregister is not idempotent")
	}
}

// A registered packet socket must keep sing's batched datagram I/O. Wrapped
// as a plain net.PacketConn it hid SyscallConn, and the relay sent and
// received one datagram per syscall in both directions.
func TestRegisteredPacketConnKeepsBatchedIO(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	r := &lifecycleTestRegistry{cleanup: true}
	conn := BindSocketPacketConn(r, socket)
	defer conn.Close()
	packetConn := bufio.NewPacketConn(conn)
	if packetConn != conn {
		t.Fatalf("sing re-wrapped the registered socket as %T", packetConn)
	}
	writer, created := bufio.CreatePacketBatchWriter(packetConn)
	if !created {
		t.Fatal("registered socket has no batch writer")
	}
	if _, created = bufio.CreatePacketBatchReadWaiter(packetConn); !created {
		t.Fatal("registered socket has no batch read waiter")
	}
	destination := M.SocksaddrFromNet(peer.LocalAddr())
	if err = writer.WritePacketBatch(
		[]*buf.Buffer{buf.As([]byte("a")).ToOwned(), buf.As([]byte("b")).ToOwned()},
		[]M.Socksaddr{destination, destination},
	); err != nil {
		t.Fatal(err)
	}
	if err = peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 16)
	for range 2 {
		if _, _, err = peer.ReadFrom(packet); err != nil {
			t.Fatal(err)
		}
	}
	response := buf.As([]byte("reply")).ToOwned()
	if _, err = peer.WriteTo(response.Bytes(), conn.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	response.Release()
	if err = conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	received := buf.NewPacket()
	defer received.Release()
	if _, err = packetConn.ReadPacket(received); err != nil || string(received.Bytes()) != "reply" {
		t.Fatalf("ReadPacket = %q, %v", received.Bytes(), err)
	}
	_ = conn.Close()
	if r.closed != 1 {
		t.Fatal("closing the registered socket did not unregister it")
	}
}

type tokenRegistry struct{ lifecycleTestRegistry }

func (*tokenRegistry) SocketCookie(syscall.RawConn) (uint64, error) {
	panic("registration already returned the cookie")
}

func TestPacketCleanupUsesRegistrationToken(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	r := new(tokenRegistry)
	if cleanup, err := RegisterPacketConnCleanup(r, socket); err != nil || cleanup != nil || WrapPacketConnCleanup(socket, cleanup) != socket {
		t.Fatal("kernel-owned socket changed")
	}
	r.cleanup = true
	cleanup, err := RegisterPacketConnCleanup(r, socket)
	if err != nil || cleanup == nil {
		t.Fatalf("missing cleanup: %v", err)
	}
	owner := WrapPacketConnCleanup(socket, cleanup)
	if _, ok := owner.(syscall.Conn); !ok {
		t.Fatal("lost raw I/O")
	}
	if _, ok := bufio.CreatePacketBatchReadWaiter(bufio.NewPacketConn(owner)); !ok {
		t.Fatal("lost batch reads")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(cleanup)
	}
	wg.Wait()
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if err := owner.Close(); err != nil || r.closed != 1 {
		t.Fatalf("cleanup count=%d err=%v", r.closed, err)
	}
}

func TestWrappedPacketOwnerHidesRawSocket(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	hidden := struct{ net.PacketConn }{socket}
	calls := 0
	owner := WrapPacketConnCleanup(hidden, func() {
		calls++
		if err := socket.SetDeadline(time.Time{}); err != nil {
			t.Errorf("socket already closed: %v", err)
		}
	})
	if _, exposed := owner.(syscall.Conn); exposed {
		t.Fatal("exposed a hidden raw socket")
	}
	_ = owner.Close()
	_ = owner.Close()
	if calls != 1 {
		t.Fatalf("cleanup count=%d", calls)
	}
}
