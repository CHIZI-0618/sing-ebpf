//go:build with_ebpf && (linux || android)

package runtime

import (
	"errors"
	"net"
	"os"
	"slices"
	"testing"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

func TestTCRuntimeNetworkInfoIsValueOnlySnapshot(t *testing.T) {
	runtime := &tcDataPlane{
		delivery: &tcDeliveryLink{deliveryName: "sb-delivery0"},
		routing: &tcPolicyRouting{
			mark:     0x10000,
			table:    2022,
			priority: 10000,
		},
	}
	info := runtime.TCDiagnostics().NetworkInfo
	if info.DeliveryInterface != "sb-delivery0" || info.RoutingMark != 0x10000 || info.RoutingTable != 2022 || info.RoutingPriority != 10000 {
		t.Fatalf("unexpected TC network snapshot: %+v", info)
	}

	runtime.delivery.deliveryName = "changed"
	runtime.routing.table = 3033
	if info.DeliveryInterface != "sb-delivery0" || info.RoutingTable != 2022 {
		t.Fatalf("TC network snapshot aliases runtime state: %+v", info)
	}
}

func TestTCDiagnosticsReportsEffectiveAttachmentState(t *testing.T) {
	runtime := &tcDataPlane{
		backend:  &commonEBPF.TCBackend{},
		priority: 7,
		routing:  &tcPolicyRouting{mark: 0x10000, table: 2022, priority: 10000},
		attachments: []*tcInterfaceAttachment{
			{interfaceName: "wlan0", interfaceIndex: 4, attachmentType: "tcx"},
			{interfaceName: "rmnet0", interfaceIndex: 5, attachmentType: "clsact"},
		},
		retiredAttachments: []*tcInterfaceAttachment{{interfaceName: "old0"}},
		retiredDeliveries:  []*tcDeliveryLink{{deliveryName: "old-delivery"}},
	}
	diagnostics := runtime.TCDiagnostics()
	if diagnostics.AttachmentMode != "mixed" || diagnostics.AttachmentCount != 2 ||
		diagnostics.RetiredAttachmentCount != 1 || diagnostics.RetiredDeliveryCount != 1 ||
		diagnostics.Priority != 7 || diagnostics.ListenerLookupMode != "" {
		t.Fatalf("unexpected TC diagnostics: %+v", diagnostics)
	}
	if diagnostics.NetworkInfo.RoutingTable != 2022 || diagnostics.NetworkInfo.RoutingPriority != 10000 {
		t.Fatalf("unexpected TC network diagnostics: %+v", diagnostics.NetworkInfo)
	}
}

func TestRetiredTCCleanupQueuesAreBounded(t *testing.T) {
	runtime := &tcDataPlane{}
	for index := 0; index < maxRetiredTCResources*4; index++ {
		runtime.retainRetiredAttachment(&tcInterfaceAttachment{
			lock:      &retryCloser{},
			lockOwned: true,
		})
		runtime.retainRetiredDelivery(&tcDeliveryLink{
			filter: &netlink.BpfFilter{},
		})
	}
	if len(runtime.retiredAttachments) != maxRetiredTCResources {
		t.Fatalf("retired attachment queue length = %d, want %d", len(runtime.retiredAttachments), maxRetiredTCResources)
	}
	if len(runtime.retiredDeliveries) != maxRetiredTCResources {
		t.Fatalf("retired delivery queue length = %d, want %d", len(runtime.retiredDeliveries), maxRetiredTCResources)
	}
}

func TestDesiredTCAttachmentState(t *testing.T) {
	links := map[string]int{"wlan2": 12, "rndis0": 27}
	interfaces, err := desiredTCAttachmentState("wlan2", []string{"wlan2", "missing0", "rndis0"}, func(name string) (netlink.Link, error) {
		index, loaded := links[name]
		if !loaded {
			return nil, unix.ENODEV
		}
		return testEthernetLink(name, index), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(interfaces) != 2 || interfaces["wlan2"].role != (tcInterfaceRole{local: true, shared: true}) ||
		interfaces["rndis0"].role != (tcInterfaceRole{shared: true}) {
		t.Fatalf("unexpected desired interfaces: %+v", interfaces)
	}
	if interfaces["wlan2"].framing != commonEBPF.TCLinkFramingEthernet {
		t.Fatalf("unexpected wlan2 framing: %v", interfaces["wlan2"].framing)
	}
	expectedErr := errors.New("lookup failed")
	_, err = desiredTCAttachmentState("", []string{"wlan2"}, func(string) (netlink.Link, error) { return nil, expectedErr })
	if !errors.Is(err, expectedErr) {
		t.Fatalf("unexpected lookup error: %v", err)
	}
}

func TestTCAttachmentTopologyChanged(t *testing.T) {
	attachment := func(name string, index int, role tcInterfaceRole) *tcInterfaceAttachment {
		return &tcInterfaceAttachment{interfaceName: name, interfaceIndex: index, framing: commonEBPF.TCLinkFramingEthernet, role: role}
	}
	state := func(index int, role tcInterfaceRole) tcAttachmentState {
		return tcAttachmentState{index: index, framing: commonEBPF.TCLinkFramingEthernet, role: role}
	}
	testCases := []struct {
		name        string
		attachments []*tcInterfaceAttachment
		desired     map[string]tcAttachmentState
		changed     bool
	}{
		{"empty", nil, map[string]tcAttachmentState{}, false},
		{"appeared", nil, map[string]tcAttachmentState{"wlan2": state(12, tcInterfaceRole{shared: true})}, true},
		{"unchanged", []*tcInterfaceAttachment{attachment("wlan2", 12, tcInterfaceRole{shared: true})}, map[string]tcAttachmentState{"wlan2": state(12, tcInterfaceRole{shared: true})}, false},
		{"deleted", []*tcInterfaceAttachment{attachment("wlan2", 12, tcInterfaceRole{shared: true})}, map[string]tcAttachmentState{}, true},
		{"recreated", []*tcInterfaceAttachment{attachment("wlan2", 12, tcInterfaceRole{shared: true})}, map[string]tcAttachmentState{"wlan2": state(31, tcInterfaceRole{shared: true})}, true},
		{"role changed", []*tcInterfaceAttachment{attachment("wlan0", 8, tcInterfaceRole{local: true, shared: true})}, map[string]tcAttachmentState{"wlan0": state(8, tcInterfaceRole{local: true})}, true},
		{"framing changed", []*tcInterfaceAttachment{attachment("rmnet_data2", 21, tcInterfaceRole{local: true})}, map[string]tcAttachmentState{"rmnet_data2": {index: 21, framing: commonEBPF.TCLinkFramingRawIP, role: tcInterfaceRole{local: true}}}, true},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			if changed := tcAttachmentTopologyChanged(testCase.attachments, testCase.desired); changed != testCase.changed {
				t.Fatalf("unexpected topology result: %v", changed)
			}
		})
	}
}

func testEthernetLink(name string, index int) netlink.Link {
	return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: index, EncapType: "ether", HardwareAddr: net.HardwareAddr{0, 1, 2, 3, 4, 5}}}
}

func TestTCXUnsupportedError(t *testing.T) {
	if !tcxUnsupportedError(CiliumEBPF.ErrNotSupported) ||
		!tcxUnsupportedError(errors.Join(errors.New("attach"), unix.EOPNOTSUPP)) ||
		!tcxUnsupportedError(unix.ENOSYS) ||
		!tcxUnsupportedError(unix.EINVAL) {
		t.Fatal("expected unsupported TCX errors to be classified")
	}
	if tcxUnsupportedError(unix.EPERM) {
		t.Fatal("permission errors must not disable TCX globally")
	}
}

func TestTCDeliveryNamesFitLinuxLimit(t *testing.T) {
	redirectName, deliveryName, err := nextTCDeliveryNames()
	if err != nil {
		t.Fatal(err)
	}
	if len(redirectName) > 15 || len(deliveryName) > 15 {
		t.Fatalf("delivery link names exceed Linux limit: %q %q", redirectName, deliveryName)
	}
	if redirectName == deliveryName {
		t.Fatal("delivery link names are identical")
	}
}

func TestTCDeliverySelectionFallsBackToVeth(t *testing.T) {
	preferredErr := errors.New("netkit is unavailable")
	preferred := &tcDeliveryLink{}
	fallback := &tcDeliveryLink{}
	selected, err := selectTCDeliveryLink(func(kind string) (*tcDeliveryLink, error) {
		if kind == "netkit" {
			return preferred, preferredErr
		}
		return fallback, nil
	})
	if err != nil || selected != fallback {
		t.Fatalf("selected=%p err=%v, want veth fallback", selected, err)
	}
	selection := selected.deliverySelection
	if selection.Selected != "veth" || len(selection.FallbackAttempts) != 1 ||
		selection.FallbackAttempts[0].Reason != "netkit_unavailable" {
		t.Fatalf("unexpected netkit fallback selection: %+v", selection)
	}
}

func TestTCDeliverySelectionRetainsFailedCleanupOwner(t *testing.T) {
	// A closed namespace makes filter removal fail without a privileged syscall.
	owner := &tcDeliveryLink{namespace: &TCNamespace{}, filter: &netlink.BpfFilter{}}
	wantErr := errors.New("netkit attach failed")
	attempts := 0
	selected, err := selectTCDeliveryLink(func(kind string) (*tcDeliveryLink, error) {
		attempts++
		if kind != "netkit" {
			t.Fatal("fallback attempted before candidate cleanup succeeded")
		}
		return owner, wantErr
	})
	if selected != owner || !errors.Is(err, wantErr) || !errors.Is(err, os.ErrClosed) || attempts != 1 {
		t.Fatalf("owner=%p err=%v attempts=%d", selected, err, attempts)
	}
}

func TestTCDeliverySelectionRetainsFailedFallbackOwner(t *testing.T) {
	owner := &tcDeliveryLink{namespace: &TCNamespace{}, filter: &netlink.BpfFilter{}}
	selected, err := selectTCDeliveryLink(func(kind string) (*tcDeliveryLink, error) {
		if kind == "netkit" {
			return nil, unix.EOPNOTSUPP
		}
		return owner, unix.EINVAL
	})
	if selected != owner || !errors.Is(err, unix.EINVAL) || !errors.Is(err, unix.EOPNOTSUPP) || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("lost fallback resource owner: owner=%p err=%v", selected, err)
	}
}

func TestTCDeliverySelectionPrefersNetkit(t *testing.T) {
	owner := &tcDeliveryLink{}
	selected, err := selectTCDeliveryLink(func(kind string) (*tcDeliveryLink, error) {
		if kind != "netkit" {
			t.Fatal("veth attempted after successful netkit setup")
		}
		return owner, nil
	})
	if err != nil || selected != owner || !owner.deliverySelection.Verified ||
		owner.deliverySelection.Selected != "netkit" || len(owner.deliverySelection.FallbackAttempts) != 0 {
		t.Fatalf("selection=%+v err=%v", owner.deliverySelection, err)
	}
}

func TestRetainLocalAttachmentStatesDuringHandoff(t *testing.T) {
	desired := map[string]tcAttachmentState{
		"wlan2": {
			index:   2,
			framing: commonEBPF.TCLinkFramingEthernet,
			role:    tcInterfaceRole{shared: true},
		},
	}
	attachments := []*tcInterfaceAttachment{
		{
			interfaceName:  "rmnet_data1",
			interfaceIndex: 19,
			framing:        commonEBPF.TCLinkFramingRawIP,
			role:           tcInterfaceRole{local: true},
		},
	}

	retainLocalAttachmentStates("", desired, attachments)

	state, loaded := desired["rmnet_data1"]
	if !loaded {
		t.Fatal("local attachment was not retained while default interface was unavailable")
	}
	if state.index != 19 || state.framing != commonEBPF.TCLinkFramingRawIP || !state.role.local {
		t.Fatalf("unexpected retained local state: %+v", state)
	}
	if _, loaded = desired["wlan2"]; !loaded {
		t.Fatal("shared attachment was dropped while retaining local attachment")
	}
}

func TestRetainLocalAttachmentStatesDoesNotOverrideNewDefault(t *testing.T) {
	desired := map[string]tcAttachmentState{
		"rmnet_data2": {
			index:   20,
			framing: commonEBPF.TCLinkFramingRawIP,
			role:    tcInterfaceRole{local: true},
		},
	}
	attachments := []*tcInterfaceAttachment{
		{
			interfaceName:  "rmnet_data1",
			interfaceIndex: 19,
			framing:        commonEBPF.TCLinkFramingRawIP,
			role:           tcInterfaceRole{local: true},
		},
	}

	retainLocalAttachmentStates("rmnet_data2", desired, attachments)

	if _, loaded := desired["rmnet_data1"]; loaded {
		t.Fatal("stale local attachment was retained after a new default interface appeared")
	}
}

func TestTransitionTCXInterfaceRoleAttachesBeforeDetach(t *testing.T) {
	var events []string
	err := transitionTCXInterfaceRole(
		tcInterfaceRole{local: true},
		tcInterfaceRole{shared: true},
		true,
		false,
		func(local bool) error {
			if local {
				events = append(events, "attach-local")
			} else {
				events = append(events, "attach-shared")
			}
			return nil
		},
		func(local bool) error {
			if local {
				events = append(events, "detach-local")
			} else {
				events = append(events, "detach-shared")
			}
			return nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"attach-shared", "detach-local"}
	if !slices.Equal(events, want) {
		t.Fatalf("unexpected TCX transition order: got %v, want %v", events, want)
	}
}

func TestTransitionTCXInterfaceRoleRollsBackNewLinks(t *testing.T) {
	var events []string
	err := transitionTCXInterfaceRole(
		tcInterfaceRole{},
		tcInterfaceRole{local: true, shared: true},
		false,
		false,
		func(local bool) error {
			if local {
				events = append(events, "attach-local")
				return nil
			}
			events = append(events, "attach-shared")
			return errors.New("shared attach failed")
		},
		func(local bool) error {
			if local {
				events = append(events, "detach-local")
			} else {
				events = append(events, "detach-shared")
			}
			return nil
		},
	)
	if err == nil {
		t.Fatal("expected TCX transition failure")
	}
	want := []string{"attach-local", "attach-shared", "detach-local"}
	if !slices.Equal(events, want) {
		t.Fatalf("unexpected TCX rollback order: got %v, want %v", events, want)
	}
}

func TestDetachICMPEchoReplyFilterFailureRetainsOwnership(t *testing.T) {
	filter := &netlink.BpfFilter{}
	attempts := 0
	detach := func(*netlink.BpfFilter) error {
		attempts++
		if attempts == 1 {
			return errors.New("injected ICMP filter detach failure")
		}
		return nil
	}
	if err := detachTCFilterOwnedWith(&filter, detach); err == nil {
		t.Fatal("expected injected ICMP filter detach failure")
	}
	if filter == nil {
		t.Fatal("failed ICMP filter detach lost the retry handle")
	}
	if err := detachTCFilterOwnedWith(&filter, detach); err != nil {
		t.Fatalf("retry ICMP filter detach: %v", err)
	}
	if filter != nil {
		t.Fatal("successful ICMP filter detach retained a stale handle")
	}
}

func TestUpdateTCInterfaceAttachmentRetriesICMPEchoReplyDetach(t *testing.T) {
	attributes := netlink.NewLinkAttrs()
	attributes.Name = "test0"
	attributes.Index = 42
	device := &netlink.Dummy{LinkAttrs: attributes}
	normalFilter := &netlink.BpfFilter{}
	icmpFilter := &netlink.BpfFilter{}
	attachment := &tcInterfaceAttachment{
		interfaceName:    attributes.Name,
		interfaceIndex:   attributes.Index,
		role:             tcInterfaceRole{shared: true},
		attachmentType:   "clsact",
		sharedFilter:     normalFilter,
		sharedICMPFilter: icmpFilter,
	}
	icmpAttempts := 0
	ops := tcInterfaceAttachmentOps{
		ensureClsact: func(netlink.Link) error { return nil },
		attachFilter: func(netlink.Link, uint32, int, string, uint16, uint16) (*netlink.BpfFilter, error) {
			t.Fatal("unexpected attach during detach-only update")
			return nil, nil
		},
		detachFilter: func(filter *netlink.BpfFilter) error {
			if filter == icmpFilter {
				icmpAttempts++
				if icmpAttempts == 1 {
					return errors.New("injected update ICMP detach failure")
				}
			}
			return nil
		},
	}
	update := func() error {
		return updateTCInterfaceAttachmentWithOps(
			func(string) (netlink.Link, error) { return device, nil },
			&commonEBPF.TCBackend{},
			attachment,
			tcInterfaceRole{},
			false,
			1,
			ops,
		)
	}
	if err := update(); err == nil {
		t.Fatal("expected injected update ICMP detach failure")
	}
	if attachment.sharedICMPFilter != icmpFilter || attachment.sharedFilter != normalFilter {
		t.Fatal("failed update lost an ICMP or primary filter needed for retry")
	}
	if attachment.role != (tcInterfaceRole{shared: true}) {
		t.Fatalf("failed update changed role to %+v", attachment.role)
	}
	if err := update(); err != nil {
		t.Fatalf("retry update: %v", err)
	}
	if attachment.sharedICMPFilter != nil || attachment.sharedFilter != nil {
		t.Fatal("successful retry retained detached filters")
	}
	if attachment.role != (tcInterfaceRole{}) {
		t.Fatalf("successful retry retained role %+v", attachment.role)
	}
}

type retryCloser struct {
	attempts int
}

func (c *retryCloser) Close() error {
	c.attempts++
	if c.attempts == 1 {
		return errors.New("injected ICMP link close failure")
	}
	return nil
}

// Info satisfies tcxAttachedLink; the close-retention tests using
// retryCloser never call filtersAttached, so its content does not matter.
func (c *retryCloser) Info() (*link.Info, error) {
	return nil, errors.New("retryCloser has no real TCX link info")
}

func TestCloseICMPEchoReplyTCXLinkFailureRetainsOwnership(t *testing.T) {
	closer := &retryCloser{}
	attachment := &tcInterfaceAttachment{localICMPLink: closer}
	if err := attachment.closeLinks(); err == nil {
		t.Fatal("expected injected ICMP TCX link close failure")
	}
	if attachment.localICMPLink == nil {
		t.Fatal("failed ICMP TCX close lost the retry link")
	}
	if err := attachment.closeLinks(); err != nil {
		t.Fatalf("retry ICMP TCX close: %v", err)
	}
	if attachment.localICMPLink != nil {
		t.Fatal("successful ICMP TCX close retained a stale link")
	}
}

func TestTransitionTCXInterfaceRoleReportsRollbackDetachFailure(t *testing.T) {
	attachErr := errors.New("injected shared attach failure")
	rollbackErr := errors.New("injected ICMP rollback detach failure")
	err := transitionTCXInterfaceRole(
		tcInterfaceRole{},
		tcInterfaceRole{local: true, shared: true},
		false,
		false,
		func(local bool) error {
			if local {
				return nil
			}
			return attachErr
		},
		func(bool) error { return rollbackErr },
	)
	if !errors.Is(err, attachErr) || !errors.Is(err, rollbackErr) {
		t.Fatalf("transition error %v does not preserve attach and rollback failures", err)
	}
}

func TestTCDiagnosticsTCPOnlyOmitsUDPDeliverySelection(t *testing.T) {
	d := &tcDataPlane{
		delivery: &tcDeliveryLink{
			udpLookupMode: "",
		},
	}
	diagnostics := d.TCDiagnostics()
	if diagnostics.UDPListenerLookupMode != "" {
		t.Fatalf("TCP-only TCDiagnostics UDPListenerLookupMode = %q, want empty", diagnostics.UDPListenerLookupMode)
	}
	if selection, ok := diagnostics.Selections["udp_delivery"]; ok {
		t.Fatalf("TCP-only TCDiagnostics unexpectedly reported udp_delivery: %+v", selection)
	}
}
