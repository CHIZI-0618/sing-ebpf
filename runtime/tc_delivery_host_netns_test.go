//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"net"
	"os"
	"testing"
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/netlink"
	"github.com/sagernet/netlink/nl"

	"golang.org/x/sys/unix"
)

func startTestDeliveryLink(t *testing.T) (*tcDeliveryLink, *commonEBPF.TCBackend) {
	t.Helper()
	namespace, err := NewTCNamespace()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = namespace.Close() })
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
	t.Cleanup(func() { _ = backend.Close() })
	dataPlane := &tcDataPlane{namespace: namespace, backend: backend, priority: defaultTCPriority, replyMTU: 1500}
	delivery, err := dataPlane.createIsolatedTCDeliveryLink()
	if delivery != nil {
		t.Cleanup(func() { _ = delivery.Close() })
	}
	if err != nil {
		t.Fatalf("create the delivery link: %v", err)
	}
	return delivery, backend
}

func hostAddressesAndRoutes(t *testing.T, delivery *tcDeliveryLink) []string {
	t.Helper()
	var state []string
	err := eachTCDeliveryHostLinkState(delivery.redirect.Attrs().Index, func(address *netlink.Addr, route *netlink.Route) error {
		if address != nil {
			state = append(state, "address "+address.String())
		} else {
			state = append(state, "route "+route.String())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// The host end used to come up as an ordinary running Ethernet port, which is
// what makes the kernel give it an IPv6 link-local address with fe80::/64 and
// ff00::/8 routes, and network managers configure it.
func TestTCDeliveryHostLinkTakesNoPartInRouting(t *testing.T) {
	enterTestNetworkNamespace(t)
	setLoopbackUp(t)
	delivery, _ := startTestDeliveryLink(t)
	// The kernel reports link state changes, and configures IPv6 upon them,
	// from a worker that runs at most once a second.
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		host, err := netlink.LinkByName(delivery.redirectName)
		if err != nil {
			t.Fatal(err)
		}
		if host.Attrs().Flags&net.FlagUp == 0 {
			t.Fatal("the host end is not up")
		}
		if tcDeliveryHostLinkRunning(host) {
			t.Fatal("the host end reports it is ready to pass traffic")
		}
		if state := hostAddressesAndRoutes(t, delivery); len(state) != 0 {
			t.Fatalf("the host end got configured: %v", state)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if healthy, err := delivery.healthyIsolated(defaultTCPriority); err != nil || !healthy {
		t.Fatalf("healthy = %v, %v", healthy, err)
	}
}

// What a DHCP client without a server does to a link, with the default route
// ahead of the host's own.
func TestTCDeliveryHostLinkConfigurationIsRemoved(t *testing.T) {
	enterTestNetworkNamespace(t)
	setLoopbackUp(t)
	uplink := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "uplink"}, PeerName: "gateway"}
	if err := netlink.LinkAdd(uplink); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"uplink", "gateway"} {
		if err := setLinkUpByName(name); err != nil {
			t.Fatal(err)
		}
	}
	addTestAddress(t, uplink, "192.0.2.2/24")
	defaultRoute := &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: uplink.Attrs().Index, Dst: defaultRoute, Gw: net.ParseIP("192.0.2.1"), Priority: 1024}); err != nil {
		t.Fatal(err)
	}
	delivery, backend := startTestDeliveryLink(t)
	before := listAllRoutes(t)

	addTestAddress(t, delivery.redirect, "169.254.77.7/16")
	for _, table := range []int{unix.RT_TABLE_MAIN, 1204} {
		if err := netlink.RouteAdd(&netlink.Route{
			LinkIndex: delivery.redirect.Attrs().Index, Dst: defaultRoute, Table: table,
			Scope: netlink.Scope(unix.RT_SCOPE_LINK), Priority: 204,
		}); err != nil {
			t.Fatal(err)
		}
	}
	routed, err := netlink.RouteGet(net.IPv4(198, 51, 100, 1))
	if err != nil || routed[0].LinkIndex != delivery.redirect.Attrs().Index {
		t.Fatalf("the test did not take over the default route: %+v, %v", routed, err)
	}
	if healthy, healthErr := delivery.healthyIsolated(defaultTCPriority); healthErr != nil || healthy {
		t.Fatalf("healthy = %v, %v with a default route on the host end", healthy, healthErr)
	}

	changed, replace, err := delivery.repairIsolated(backend, defaultTCPriority)
	if err != nil || replace || !changed {
		t.Fatalf("repair = changed %v, replace %v, %v", changed, replace, err)
	}
	if state := hostAddressesAndRoutes(t, delivery); len(state) != 0 {
		t.Fatalf("left on the host end: %v", state)
	}
	if after := listAllRoutes(t); len(after) != len(before) {
		t.Fatalf("routes after the repair:\n%v\nbefore:\n%v", after, before)
	}
	routed, err = netlink.RouteGet(net.IPv4(198, 51, 100, 1))
	if err != nil || routed[0].LinkIndex != uplink.Attrs().Index {
		t.Fatalf("the default route did not return to the uplink: %+v, %v", routed, err)
	}
	if healthy, healthErr := delivery.healthyIsolated(defaultTCPriority); healthErr != nil || !healthy {
		t.Fatalf("healthy = %v, %v after the repair", healthy, healthErr)
	}
	if changed, _, err = delivery.repairIsolated(backend, defaultTCPriority); err != nil || changed {
		t.Fatalf("a second repair = changed %v, %v", changed, err)
	}
}

// A link something declared ready again is made dormant, and what the kernel
// configured on it meanwhile is removed.
func TestTCDeliveryHostLinkReturnsToDormant(t *testing.T) {
	enterTestNetworkNamespace(t)
	setLoopbackUp(t)
	delivery, backend := startTestDeliveryLink(t)
	setTestLinkOperational(t, delivery.redirect)
	host, err := netlink.LinkByName(delivery.redirectName)
	if err != nil {
		t.Fatal(err)
	}
	if !tcDeliveryHostLinkRunning(host) {
		t.Fatal("the test did not get the link to run")
	}
	if _, statErr := os.Stat("/proc/sys/net/ipv6"); statErr == nil {
		time.Sleep(time.Second)
	}
	if healthy, healthErr := delivery.healthyIsolated(defaultTCPriority); healthErr != nil || healthy {
		t.Fatalf("healthy = %v, %v with a running host end", healthy, healthErr)
	}
	if changed, replace, repairErr := delivery.repairIsolated(backend, defaultTCPriority); repairErr != nil || replace || !changed {
		t.Fatalf("repair = changed %v, replace %v, %v", changed, replace, repairErr)
	}
	if healthy, healthErr := delivery.healthyIsolated(defaultTCPriority); healthErr != nil || !healthy {
		t.Fatalf("healthy = %v, %v after the repair; on the host end: %v", healthy, healthErr, hostAddressesAndRoutes(t, delivery))
	}
}

func setTestLinkOperational(t *testing.T, link netlink.Link) {
	t.Helper()
	const operationalStateUp = 6
	request := nl.NewNetlinkRequest(unix.RTM_SETLINK, unix.NLM_F_ACK)
	message := nl.NewIfInfomsg(unix.AF_UNSPEC)
	message.Index = int32(link.Attrs().Index)
	request.AddData(message)
	request.AddData(nl.NewRtAttr(unix.IFLA_LINKMODE, []byte{0}))
	request.AddData(nl.NewRtAttr(unix.IFLA_OPERSTATE, []byte{operationalStateUp}))
	if _, err := request.Execute(unix.NETLINK_ROUTE, 0); err != nil {
		t.Fatal(err)
	}
}

func listAllRoutes(t *testing.T) []netlink.Route {
	t.Helper()
	routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatal(err)
	}
	return routes
}
