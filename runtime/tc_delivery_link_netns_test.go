//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/sagernet/netlink"

	"golang.org/x/sys/unix"
)

func TestTCNetkitHookFallbackIntegration(t *testing.T) {
	enterTestNetworkNamespace(t)
	n, err := NewTCNamespace()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	policy, err := commonEBPF.CompileActionPolicy(commonEBPF.ActionPolicy{
		Local: commonEBPF.ActionScope{Default: commonEBPF.DecisionIntercept},
	})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := commonEBPF.PrepareTC(commonEBPF.TCConfig{
		ListenerPort: 65530, EnableLocal: true, EnableIPv4: true, EnableTCP: true,
		EnableUDP: true, Policy: policy, AssignmentCapacity: 32,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	var listener net.Listener
	var packet net.PacketConn
	err = n.with(func() error {
		var err error
		config := isolatedTestListenConfig(false)
		config.SetMultipathTCP(false)
		listener, err = config.Listen(context.Background(), "tcp4", "0.0.0.0:65530")
		if err != nil {
			return err
		}
		packet, err = config.ListenPacket(context.Background(), "udp4", "127.0.0.1:65530")
		return err
	})
	if listener != nil {
		defer listener.Close()
	}
	if packet != nil {
		defer packet.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, socket := range []struct {
		raw      func() (syscall.RawConn, error)
		register func(bool, int) error
	}{
		{listener.(*net.TCPListener).SyscallConn, backend.RegisterTCPListener},
		{packet.(*net.UDPConn).SyscallConn, backend.RegisterUDPListener},
	} {
		raw, err := socket.raw()
		if err != nil {
			t.Fatal(err)
		}
		var registerErr error
		if err = raw.Control(func(fd uintptr) { registerErr = socket.register(false, int(fd)) }); err != nil {
			t.Fatal(err)
		}
		if registerErr != nil {
			t.Fatal(registerErr)
		}
	}
	original := attachDeliveryNetkit
	defer func() { attachDeliveryNetkit = original }()
	calls := 0
	attachDeliveryNetkit = func(options link.NetkitOptions) (link.Link, error) {
		calls++
		if calls == 2 {
			return nil, unix.EOPNOTSUPP
		}
		return original(options)
	}
	d := &tcDataPlane{namespace: n, backend: backend, priority: defaultTCPriority, replyMTU: 1500}
	owner, err := d.createIsolatedTCDeliveryCandidate("netkit")
	if owner != nil {
		defer owner.Close()
	}
	if err != nil {
		if os.Getenv("SING_EBPF_TEST_DELIVERY_LINK") == "netkit" {
			t.Fatal(err)
		}
		t.Skipf("netkit unavailable: %v", err)
	}
	if calls != 2 || owner.hookSelection.Selected != "tcx" || len(owner.hookSelection.FallbackAttempts) != 1 || len(owner.netkitPrograms) != 0 {
		t.Fatalf("calls=%d selection=%+v programs=%d", calls, owner.hookSelection, len(owner.netkitPrograms))
	}
	if healthy, err := owner.healthyIsolated(defaultTCPriority); err != nil || !healthy {
		t.Fatalf("fallback health=%v err=%v", healthy, err)
	}
	if err = owner.Close(); err != nil || !owner.IsClosed() {
		t.Fatalf("close=%v closed=%v", err, owner.IsClosed())
	}
	if left := deliveryPairLeftBehind(t); len(left) != 0 {
		t.Fatalf("fallback leaked links: %v", left)
	}
}

func TestTCNetkitPrivateLookupAttachFailureFallbackIntegration(t *testing.T) {
	enterTestNetworkNamespace(t)
	n, err := NewTCNamespace()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	policy, err := commonEBPF.CompileActionPolicy(commonEBPF.ActionPolicy{
		Local: commonEBPF.ActionScope{Default: commonEBPF.DecisionIntercept},
	})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := commonEBPF.PrepareTC(commonEBPF.TCConfig{
		ListenerPort: 65530, EnableLocal: true, EnableIPv4: true, EnableTCP: true,
		EnableUDP: true, Policy: policy, AssignmentCapacity: 32,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	var listener net.Listener
	var packet net.PacketConn
	err = n.with(func() error {
		var err error
		config := isolatedTestListenConfig(false)
		config.SetMultipathTCP(false)
		listener, err = config.Listen(context.Background(), "tcp4", "0.0.0.0:65530")
		if err != nil {
			return err
		}
		packet, err = config.ListenPacket(context.Background(), "udp4", "127.0.0.1:65530")
		return err
	})
	if listener != nil {
		defer listener.Close()
	}
	if packet != nil {
		defer packet.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, socket := range []struct {
		raw      func() (syscall.RawConn, error)
		register func(bool, int) error
	}{
		{listener.(*net.TCPListener).SyscallConn, backend.RegisterTCPListener},
		{packet.(*net.UDPConn).SyscallConn, backend.RegisterUDPListener},
	} {
		raw, err := socket.raw()
		if err != nil {
			t.Fatal(err)
		}
		var registerErr error
		if err = raw.Control(func(fd uintptr) { registerErr = socket.register(false, int(fd)) }); err != nil {
			t.Fatal(err)
		}
		if registerErr != nil {
			t.Fatal(registerErr)
		}
	}
	original := attachPrivateLookup
	defer func() { attachPrivateLookup = original }()
	calls := 0
	attachPrivateLookup = func(int, *CiliumEBPF.Program) (*link.NetNsLink, error) {
		calls++
		return nil, unix.EOPNOTSUPP
	}
	d := &tcDataPlane{namespace: n, backend: backend, priority: defaultTCPriority, replyMTU: 1500}
	owner, err := d.createIsolatedTCDeliveryCandidate("netkit")
	if owner != nil {
		defer owner.Close()
	}
	if err != nil {
		if os.Getenv("SING_EBPF_TEST_DELIVERY_LINK") == "netkit" {
			t.Fatal(err)
		}
		t.Skipf("netkit unavailable: %v", err)
	}
	if calls != 1 || owner.hookSelection.Selected != "tcx" || len(owner.hookSelection.FallbackAttempts) != 1 ||
		owner.privateLookupLink != nil || owner.privateLookup != nil || len(owner.netkitPrograms) != 0 {
		t.Fatalf("calls=%d selection=%+v privateLink=%v privateLookup=%v programs=%d",
			calls, owner.hookSelection, owner.privateLookupLink, owner.privateLookup, len(owner.netkitPrograms))
	}
	if healthy, err := owner.healthyIsolated(defaultTCPriority); err != nil || !healthy {
		t.Fatalf("fallback health=%v err=%v", healthy, err)
	}
	if err = owner.Close(); err != nil || !owner.IsClosed() {
		t.Fatalf("close=%v closed=%v", err, owner.IsClosed())
	}
	if left := deliveryPairLeftBehind(t); len(left) != 0 {
		t.Fatalf("fallback leaked links: %v", left)
	}
}

// The NETKIT-enabled CI profiles require a real candidate to finish setup,
// then inject failure before publication. Its filters, SK_LOOKUP link and pair
// must be released before veth is created in the same namespace.
func TestTCNetkitSetupFallbackIntegration(t *testing.T) {
	enterTestNetworkNamespace(t)
	n, err := NewTCNamespace()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	policy, err := commonEBPF.CompileActionPolicy(commonEBPF.ActionPolicy{
		Local: commonEBPF.ActionScope{Default: commonEBPF.DecisionIntercept},
	})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := commonEBPF.PrepareTC(commonEBPF.TCConfig{
		ListenerPort: 65530, EnableLocal: true, EnableIPv4: true, EnableTCP: true,
		EnableUDP: true, Policy: policy, AssignmentCapacity: 32,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	d := &tcDataPlane{namespace: n, backend: backend, priority: defaultTCPriority, replyMTU: 1500}
	var candidate *tcDeliveryLink
	injected := errors.New("injected netkit setup failure")
	selected, err := selectTCDeliveryLink(func(kind string) (*tcDeliveryLink, error) {
		owner, createErr := d.createIsolatedTCDeliveryCandidate(kind)
		if kind == "netkit" {
			if createErr != nil {
				closeErr := owner.Close()
				if os.Getenv("SING_EBPF_TEST_DELIVERY_LINK") == "netkit" || closeErr != nil {
					t.Fatalf("required netkit candidate failed: %v; cleanup: %v", createErr, closeErr)
				}
				t.Skipf("netkit unavailable: %v", createErr)
			}
			candidate = owner
			return owner, injected
		}
		if !candidate.IsClosed() {
			t.Fatal("veth created before the netkit candidate was closed")
		}
		return owner, createErr
	})
	if selected != nil {
		defer selected.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	if selected.redirect.Type() != "veth" || selected.deliverySelection.Selected != "veth" ||
		len(selected.deliverySelection.FallbackAttempts) != 1 {
		t.Fatalf("fallback=%+v", selected.deliverySelection)
	}
	if healthy, err := selected.healthyIsolated(defaultTCPriority); err != nil || !healthy {
		t.Fatalf("fallback health=%v err=%v", healthy, err)
	}
	if err = selected.Close(); err != nil {
		t.Fatal(err)
	}
	if left := deliveryPairLeftBehind(t); len(left) != 0 {
		t.Fatalf("failed netkit candidate leaked links: %v", left)
	}
}

// deliveryPairLeftBehind names delivery-link ends still present, using the
// prefixes nextTCDeliveryNames allocates from.
func deliveryPairLeftBehind(t *testing.T) []string {
	t.Helper()
	links, err := netlink.LinkList()
	if err != nil {
		t.Fatalf("list the links in the namespace: %v", err)
	}
	var leftBehind []string
	for _, device := range links {
		name := device.Attrs().Name
		if strings.HasPrefix(name, "sbt") || strings.HasPrefix(name, "sbd") {
			leftBehind = append(leftBehind, name)
		}
	}
	return leftBehind
}

// TestCreateTCDeliveryLinkRemovesThePairWhenTheLookupFails covers the step
// between creating the delivery pair and having a handle on it.
//
// LinkAdd has already put the pair in the kernel by then. If the lookup that
// follows fails, the cleanup is the only thing that can remove it, and it can
// only remove what the delivery link holds — so the pair has to belong to the
// delivery link from the moment it exists rather than from the moment the
// lookup returns.
//
// The lookup is substituted; everything else is the real thing in a private
// network namespace.
func TestCreateTCDeliveryLinkRemovesThePairWhenTheLookupFails(t *testing.T) {
	enterTestNetworkNamespace(t)
	n, err := NewTCNamespace()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if leftBehind := deliveryPairLeftBehind(t); len(leftBehind) != 0 {
		t.Fatalf("a fresh namespace already carries delivery links %v", leftBehind)
	}
	dataPlane := &tcDataPlane{
		backend:   &commonEBPF.TCBackend{},
		namespace: n,
		priority:  defaultTCPriority,
		hooks: &tcDataPlaneHooks{
			// Not a "not found" error: the pair was just created, so a lookup
			// failing here is the kernel refusing to answer, not the link
			// being absent.
			linkByName: func(string) (netlink.Link, error) { return nil, unix.ENOBUFS },
		},
	}

	delivery, err := dataPlane.createIsolatedTCDeliveryLink()
	if err == nil {
		t.Fatalf("a failed lookup was reported as success: %+v", delivery)
	}
	if !strings.Contains(err.Error(), "find TC eBPF redirect link") {
		t.Fatalf("error = %v, want the redirect lookup failure", err)
	}
	if leftBehind := deliveryPairLeftBehind(t); len(leftBehind) != 0 {
		t.Fatalf("the delivery pair %v was left behind with nothing owning it", leftBehind)
	}
}

// TestCreateTCDeliveryLinkRemovesThePairWhenAttachingFails covers the same
// property at return-filter attachment. An empty backend has no return program,
// so attaching fails before namespace configuration and must still remove the pair.
func TestCreateTCDeliveryLinkRemovesThePairWhenAttachingFails(t *testing.T) {
	enterTestNetworkNamespace(t)
	n, err := NewTCNamespace()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	dataPlane := &tcDataPlane{namespace: n, backend: &commonEBPF.TCBackend{}, priority: defaultTCPriority}

	delivery, err := dataPlane.createIsolatedTCDeliveryLink()
	if err == nil {
		t.Fatalf("attaching with no program loaded was reported as success: %+v", delivery)
	}
	if !strings.Contains(err.Error(), "TC eBPF program is unavailable") {
		t.Fatalf("error = %v, want the filter attach to be what failed", err)
	}
	if leftBehind := deliveryPairLeftBehind(t); len(leftBehind) != 0 {
		t.Fatalf("the delivery pair %v was left behind with nothing owning it", leftBehind)
	}
}
