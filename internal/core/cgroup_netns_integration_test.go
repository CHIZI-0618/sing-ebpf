//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"errors"
	"net/netip"
	"os"
	"runtime"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"golang.org/x/sys/unix"
)

func TestCgroupNetnsCookieSocketLifecycleIntegration(t *testing.T) {
	requireEBPFIntegration(t, "verify network namespace cookies")
	if err := probeCgroupNetnsCookie(); errors.Is(err, CiliumEBPF.ErrNotSupported) {
		t.Skip("kernel lacks bpf_get_netns_cookie for socket-address programs")
	} else if err != nil {
		t.Fatal(err)
	}
	runtime.LockOSThread()
	original, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	defer func() {
		defer original.Close()
		if err := unix.Setns(int(original.Fd()), unix.CLONE_NEWNET); err != nil {
			t.Errorf("restore original netns: %v", err)
			return // keep this thread locked so the Go runtime discards it
		}
		runtime.UnlockOSThread()
	}()
	parent, err := currentNetnsCookie()
	if errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EOPNOTSUPP) {
		t.Skip("kernel lacks SO_NETNS_COOKIE")
	}
	if err != nil || parent == 0 {
		t.Fatalf("parent cookie %d: %v", parent, err)
	}
	if err = unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	child, err := currentNetnsCookie()
	if err != nil || child == 0 || child == parent {
		t.Fatalf("child cookie %d, parent %d: %v", child, parent, err)
	}
	before, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for range 100 {
		cookie, err := currentNetnsCookie()
		if err != nil || cookie != child {
			t.Fatalf("cookie %d, want %d: %v", cookie, child, err)
		}
	}
	after, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("cookie reads leaked descriptors: before=%d after=%d", len(before), len(after))
	}
}

func TestCgroupNetnsFilterUnsupportedIntegration(t *testing.T) {
	requireEBPFIntegration(t, "verify unsupported cgroup netns filtering")
	err := probeCgroupNetnsCookie()
	if err == nil {
		t.Skip("kernel supports bpf_get_netns_cookie")
	}
	if !errors.Is(err, CiliumEBPF.ErrNotSupported) {
		t.Fatalf("probe helper: %v", err)
	}
	config := CgroupConfig{
		Path: "/nonexistent-cgroup-for-filter-test", FilterNetns: true,
		MapCapacity: DefaultCgroupMapCapacity(), RedirectIPv4: netip.MustParsePrefix("127.128.0.0/9"),
	}
	backend, err := PrepareCgroup(config)
	if backend != nil || !errors.Is(err, CiliumEBPF.ErrNotSupported) {
		t.Fatalf("filter on unsupported kernel: backend=%v err=%v", backend, err)
	}
	config.FilterNetns = false
	backend, err = PrepareCgroup(config)
	if backend != nil || !errors.Is(err, unix.ENOENT) {
		t.Fatalf("unfiltered backend should continue to cgroup validation: backend=%v err=%v", backend, err)
	}
}

func TestCgroupNetnsFilterObjectLoadIntegration(t *testing.T) {
	requireEBPFIntegration(t, "load netns-filtered cgroup objects into the kernel verifier")
	if err := probeCgroupNetnsCookie(); errors.Is(err, CiliumEBPF.ErrNotSupported) {
		t.Skip("kernel lacks bpf_get_netns_cookie for socket-address programs")
	} else if err != nil {
		t.Fatal(err)
	}
	// This test verifies that cookie-specialized objects pass the kernel
	// verifier. The cookie value need not identify a live namespace; avoid
	// requiring SO_NETNS_COOKIE, which is independent of helper availability.
	const cookie = 1
	gp4 := probeGetpeernameSupport(CiliumEBPF.AttachCgroupInet4GetPeername)
	gp6 := probeGetpeernameSupport(CiliumEBPF.AttachCgroupInet6GetPeername)
	tests := []struct {
		name    string
		direct  bool
		coarse  bool
		storage bool
		release bool
	}{
		{"base", false, false, false, false},
		{"coarse", false, true, false, false},
		{"direct", true, false, false, false},
		{"direct_coarse", true, true, false, false},
		{"storage", false, false, true, true},
		{"storage_coarse", false, true, true, true},
		{"direct_storage", true, false, true, true},
		{"direct_storage_coarse", true, true, true, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.direct && features.HaveProgramHelper(CiliumEBPF.CGroupSockAddr, asm.FnGetCurrentPidTgid) != nil {
				t.Skip("cgroup current-TGID helper is unavailable")
			}
			if test.coarse && features.HaveProgramHelper(CiliumEBPF.CGroupSockAddr, asm.FnKtimeGetCoarseNs) != nil {
				t.Skip("cgroup coarse-time helper is unavailable")
			}
			if test.storage && (features.HaveMapType(CiliumEBPF.SkStorage) != nil || features.HaveProgramHelper(CiliumEBPF.CGroupSockAddr, asm.FnSkStorageGet) != nil) {
				t.Skip("cgroup socket-local storage is unavailable")
			}
			bypass, err := NewSelfBypassWithCapacity(64)
			if err != nil {
				t.Fatal(err)
			}
			defer bypass.Close()
			selfMap, err := bypass.PreparedMap()
			if err != nil {
				t.Fatal(err)
			}
			runtimeState := &cgroupRuntime{
				maps:                     make(map[string]*CiliumEBPF.Map),
				programs:                 make([]*CiliumEBPF.Program, cgroupProgramCount),
				enable_tcp:               true,
				enable_udp:               true,
				direct_tgid:              test.direct,
				coarse_time_supported:    test.coarse,
				sk_storage:               test.storage,
				socket_release_supported: test.release,
				getpeername4_supported:   gp4,
				getpeername6_supported:   gp6,
			}
			backend := &CgroupBackend{
				runtime:        runtimeState,
				netnsCookie:    cookie,
				redirectIPv4:   netip.MustParsePrefix("127.0.0.0/8"),
				redirectIPv6:   netip.MustParsePrefix("fd00::/64"),
				enableIPv6:     true,
				selfBypassTGID: 1,
			}
			if err = prepareCgroupMaps(runtimeState, CgroupMapCapacity{
				TCPRedirect: 64, UDPRedirect: 64, UDPPeer: 64, UDPFlow: 64, SocketBypass: 64,
			}, 0, 0, selfMap, dualStackCIDRPrefixes{}); err == nil {
				runtimeState.programs, err = backend.loadCgroupObjectPrograms()
			}
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			if runtimeState.direct_tgid != test.direct ||
				runtimeState.coarse_time_supported != test.coarse ||
				runtimeState.sk_storage != test.storage ||
				runtimeState.getpeername4_supported != gp4 ||
				runtimeState.getpeername6_supported != gp6 {
				t.Fatalf("netns-filtered load fell back unexpectedly: direct=%v/%v coarse=%v/%v storage=%v/%v gp4=%v/%v gp6=%v/%v",
					runtimeState.direct_tgid, test.direct,
					runtimeState.coarse_time_supported, test.coarse,
					runtimeState.sk_storage, test.storage,
					runtimeState.getpeername4_supported, gp4,
					runtimeState.getpeername6_supported, gp6)
			}
		})
	}
}
