//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestProcessTrackerMetadataAdmissionFailureIntegration(t *testing.T) {
	requireEBPFIntegration(t, "count process tracker metadata admission failures")
	root, err := DetectCgroup2Root()
	if err != nil {
		t.Fatal(err)
	}
	path, dedicated := createIntegrationCgroup(t, root, 171)
	if !dedicated {
		t.Skip("cannot create a dedicated cgroup")
	}
	moveCurrentProcessToCgroup(t, path, root)
	metadata, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.Hash, KeySize: 8, ValueSize: 4, MaxEntries: 1, Flags: bpfFlagNoPrealloc})
	if err != nil {
		t.Fatal(err)
	}
	defer metadata.Close()
	if err = metadata.Put(uint64(1), uint32(SocketMetadataSelfBypass)); err != nil {
		t.Fatal(err)
	}
	tracker, err := AttachProcessTracker(ProcessTrackerConfig{EnableTCP: true, MetadataMap: metadata, Default: DecisionPass})
	if err != nil {
		t.Fatal(err)
	}
	defer tracker.Close()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err = unix.Connect(fd, &unix.SockaddrInet4{Port: 1, Addr: [4]byte{127, 0, 0, 1}}); err != nil && !errors.Is(err, unix.ECONNREFUSED) {
		t.Fatal(err)
	}
	cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := tracker.LookupOwner(cookie)
	if err != nil {
		t.Fatal(err)
	}
	wantPID := uint32(os.Getpid())
	if inNestedPIDNamespace() {
		wantPID = 0
	}
	if owner.ProcessID != wantPID || owner.UserID != uint32(os.Getuid()) {
		t.Fatalf("owner %+v, want PID %d, UID %d", owner, wantPID, os.Getuid())
	}
	stats, err := tracker.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.MetadataUpdateFailures != 1 || stats.OwnerUpdateFailures != 0 {
		t.Fatalf("unexpected process tracker failure counters: %+v", stats)
	}
}

// No self-bypass or cgroup interception release hook is present: application
// socket metadata must be reclaimed by the process tracker itself.
func TestProcessTrackerPolicySocketReleaseIntegration(t *testing.T) {
	requireEBPFIntegration(t, "test process tracker metadata cleanup")
	if os.Getenv("SING_EBPF_TEST_SHARED_SOCKET") == "1" {
		sendTrackedDatagram(t, 3) // first ExtraFiles descriptor
		return
	}
	root, err := DetectCgroup2Root()
	if err != nil {
		t.Fatal(err)
	}
	path, dedicated := createIntegrationCgroup(t, root, 170)
	if !dedicated {
		t.Skip("cannot create a dedicated cgroup")
	}
	moveCurrentProcessToCgroup(t, path, root)
	for _, policy := range []bool{false, true} {
		name := "owner_only"
		if policy {
			name = "uid_policy"
		}
		t.Run(name, func(t *testing.T) {
			owners, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.LRUHash, KeySize: 8, ValueSize: 8, MaxEntries: 8})
			if err != nil {
				t.Fatal(err)
			}
			metadata, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.LRUHash, KeySize: 8, ValueSize: 4, MaxEntries: 8})
			if err != nil {
				_ = owners.Close()
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = metadata.Close() })
			tracker := &ProcessTracker{owners: owners}
			t.Cleanup(func() { _ = tracker.Close() })
			tracker.stats, err = CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.PerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: processTrackerStatCount})
			if err != nil {
				t.Fatal(err)
			}
			if policy {
				tracker.policyUID, err = CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.LPMTrie, KeySize: 8, ValueSize: 1, MaxEntries: 1, Flags: bpfFlagNoPrealloc})
				if err != nil {
					t.Fatal(err)
				}
				uid := uint32(os.Getuid())
				if err = populateUIDPolicyMap(tracker.policyUID, compileUIDRanges([]UIDRange{{Start: uid, End: uid}})); err != nil {
					t.Fatal(err)
				}
				tracker.metadata = metadata
			}
			tracker.attachReleaseCleanup(path)
			if !tracker.ReleaseCleanup() {
				t.Fatal("process tracker socket-release hook did not attach")
			}
			for _, hook := range processTrackerHooks(ProcessTrackerConfig{EnableTCP: true, EnableUDP: true, EnableIPv6: true}) {
				program, err := newProcessTrackerProgram(hook, owners.FD(), tracker.stats.FD(), tracker.policyUIDFD(), tracker.metadataFD(), false)
				if err != nil {
					t.Fatal(err)
				}
				tracker.programs = append(tracker.programs, program)
				link, err := attachCgroupProgram(path, program, hook.attachType)
				if err != nil {
					t.Fatal(err)
				}
				tracker.links = append(tracker.links, link)
			}
			if !policy {
				assertSharedSocketOwner(t, tracker)
			}
			for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
				for _, kind := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
					// Churn beyond capacity; cleanup must not depend on eviction.
					for iteration := 0; iteration < 24; iteration++ {
						assertProcessTrackerSocketReleased(t, tracker, metadata, family, kind, iteration%2 == 0)
					}
				}
			}
			if stats, err := tracker.Stats(); err != nil || stats != (ProcessTrackerStats{}) {
				t.Fatalf("successful publication changed failure counters: %+v, %v", stats, err)
			}
		})
	}
}

func sendTrackedDatagram(t *testing.T, fd int) {
	t.Helper()
	if err := unix.Sendto(fd, []byte{1}, 0, &unix.SockaddrInet4{Port: 1, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
}

// The kernel owner follows the last observed sender, including when the
// socket outlives that process. Compare raw TGIDs across the two sends so
// this also exercises kernels where procfs exposes a child PID namespace.
func assertSharedSocketOwner(t *testing.T, tracker *ProcessTracker) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	socket := os.NewFile(uintptr(fd), "shared UDP socket")
	defer socket.Close()
	cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
	if err != nil {
		t.Fatal(err)
	}
	read := func() ProcessSocketOwner {
		t.Helper()
		var value ProcessSocketOwner
		if err := tracker.owners.Lookup(&cookie, &value); err != nil || value.ProcessID == 0 {
			t.Fatalf("missing shared socket owner: %+v, %v", value, err)
		}
		return value
	}
	sendTrackedDatagram(t, fd)
	parent := read()
	child := exec.Command(os.Args[0], "-test.run=^TestProcessTrackerPolicySocketReleaseIntegration$")
	child.ExtraFiles = []*os.File{socket}
	child.Env = append(os.Environ(), "SING_EBPF_TEST_SHARED_SOCKET=1")
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("child send: %v: %s", err, output)
	}
	if got := read(); got.ProcessID == parent.ProcessID || got.UserID != parent.UserID {
		t.Fatalf("child send did not change process: %+v -> %+v", parent, got)
	}
	sendTrackedDatagram(t, fd)
	if got := read(); got != parent {
		t.Fatalf("parent did not regain ownership: %+v", got)
	}
}

func assertProcessTrackerSocketReleased(t *testing.T, tracker *ProcessTracker, metadata *CiliumEBPF.Map, family, kind int, removeOwner bool) {
	t.Helper()
	fd, err := unix.Socket(family, kind|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}()
	cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
	if err != nil {
		t.Fatal(err)
	}
	var destination unix.Sockaddr = &unix.SockaddrInet4{Port: 1, Addr: [4]byte{127, 0, 0, 1}}
	if family == unix.AF_INET6 {
		destination = &unix.SockaddrInet6{Port: 1, Addr: [16]byte{15: 1}}
	}
	if kind == unix.SOCK_STREAM {
		err = unix.Connect(fd, destination)
	} else {
		err = unix.Sendto(fd, []byte{1}, 0, destination)
	}
	if err != nil && !errors.Is(err, unix.ECONNREFUSED) {
		t.Fatal(err)
	}
	var owner ProcessSocketOwner
	if err = tracker.owners.Lookup(&cookie, &owner); err != nil {
		t.Fatalf("socket was not tracked (family=%d kind=%d): %v", family, kind, err)
	}
	if tracker.metadata != nil {
		var value uint32
		if err = metadata.Lookup(&cookie, &value); err != nil || value != SocketMetadataPolicyBypass {
			t.Fatalf("policy metadata = %d, want bypass: %v", value, err)
		}
	}
	if removeOwner {
		// Owner LRU eviction must not prevent metadata cleanup.
		if err = tracker.owners.Delete(&cookie); err != nil {
			t.Fatal(err)
		}
	}
	if err = unix.Close(fd); err != nil {
		t.Fatal(err)
	}
	fd = -1
	deadline := time.Now().Add(time.Second)
	for {
		var value uint32
		ownerErr := tracker.owners.Lookup(&cookie, &owner)
		metadataErr := metadata.Lookup(&cookie, &value)
		if errors.Is(ownerErr, CiliumEBPF.ErrKeyNotExist) && errors.Is(metadataErr, CiliumEBPF.ErrKeyNotExist) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("closed socket retained (family=%d kind=%d): owner=%v metadata=%v value=%d", family, kind, ownerErr, metadataErr, value)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestProcessTrackerOwnerNamespaceIntegration(t *testing.T) {
	requireEBPFIntegration(t, "check process IDs across PID namespaces")
	owners, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.LRUHash, KeySize: 8, ValueSize: 8, MaxEntries: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer owners.Close()
	raw := ProcessSocketOwner{ProcessID: 42, UserID: 1001}
	if err = owners.Put(uint64(7), raw); err != nil {
		t.Fatal(err)
	}
	for _, nested := range []bool{false, true} {
		tracker := &ProcessTracker{owners: owners, nestedPIDNamespace: nested}
		want := raw
		if nested {
			want.ProcessID = 0
		}
		if got, err := tracker.LookupOwner(7); err != nil || got != want {
			t.Fatalf("nested=%v: got %+v, %v; want %+v", nested, got, err, want)
		}
		if _, err := tracker.LookupOwner(8); !errors.Is(err, CiliumEBPF.ErrKeyNotExist) || !errors.Is(err, unix.ENOENT) {
			t.Fatalf("missing owner: %v", err)
		}
	}
}

func BenchmarkProcessTrackerLookupOwner(b *testing.B) {
	requireEBPFIntegration(b, "benchmark socket ownership lookups")
	owners, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.LRUHash, KeySize: 8, ValueSize: 8, MaxEntries: compactProcessSocketOwnerCapacity})
	if err != nil {
		b.Fatal(err)
	}
	defer owners.Close()
	owner := ProcessSocketOwner{ProcessID: 42, UserID: 1000}
	if err = owners.Put(uint64(1), owner); err != nil {
		b.Fatal(err)
	}
	tracker := &ProcessTracker{owners: owners}
	b.Run("hit", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if got, err := tracker.LookupOwner(1); err != nil || got != owner {
				b.Fatalf("%+v: %v", got, err)
			}
		}
	})
	b.Run("miss", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := tracker.LookupOwner(2); !errors.Is(err, CiliumEBPF.ErrKeyNotExist) || !errors.Is(err, unix.ENOENT) {
				b.Fatal(err)
			}
		}
	})
}
