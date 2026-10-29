//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"errors"
	"net/netip"
	"os"
	"runtime"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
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
