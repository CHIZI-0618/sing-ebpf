//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"errors"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

// Restrict descriptors in a child only. The first backend models a live
// inbound while its replacement is being prepared. No hooks are attached.
func TestTCPreparationBudget(t *testing.T) {
	requireEBPFIntegration(t, "check TC descriptor ownership under pressure")
	requireTCSocketAssignment(t)
	const child = "SING_EBPF_TEST_FD_CHILD"
	if os.Getenv(child) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestTCPreparationBudget$", "-test.v")
		cmd.Env = append(os.Environ(), child+"=1")
		output, err := cmd.CombinedOutput()
		t.Logf("%s", output)
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	config := TCConfig{ListenerPort: 65530, EnableLocal: true, EnableIPv4: true, EnableTCP: true, EnableUDP: true, AssignmentCapacity: 256}
	prepare := func() *TCBackend {
		t.Helper()
		b, err := PrepareTC(config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = b.Close() })
		return b
	}
	// Warm up any process-wide probe descriptors before taking the baseline.
	if err := prepare().Close(); err != nil {
		t.Fatal(err)
	}
	base := openFDCount(t)
	live := prepare()
	resources := live.RuntimeResources()
	if resources.Error != nil || len(resources.Maps) == 0 || len(resources.Programs) == 0 {
		t.Fatalf("inspect live backend: %v", resources.Error)
	}
	var memory uint64
	var known int
	for _, m := range resources.Maps {
		if m.info == nil {
			continue
		}
		if bytes, ok := m.info.Memlock(); ok {
			known++
			memory += bytes
		}
	}
	steady := openFDCount(t)
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	low := limit
	low.Cur = min(limit.Cur, uint64(steady+8))
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &low); err != nil {
		t.Fatal(err)
	}
	// cilium/ebpf may diagnose a second failed feature probe as an
	// unsupported map flag. Prove descriptor exhaustion independently.
	var held []int
	for {
		fd, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.EMFILE) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, fd)
	}
	// Existing descriptors can sit above the new soft limit. Keep any
	// surplus occupied so each run leaves exactly eight slots.
	const spare = 8
	if len(held) < spare || spare >= len(resources.Maps) {
		t.Fatalf("invalid descriptor pressure: %d free, %d required maps", len(held), len(resources.Maps))
	}
	for _, fd := range held[:spare] {
		if err := unix.Close(fd); err != nil {
			t.Fatal(err)
		}
	}
	failed, prepareErr := PrepareTC(config)
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	for _, fd := range held[spare:] {
		if err := unix.Close(fd); err != nil {
			t.Fatal(err)
		}
	}
	if failed != nil {
		_ = failed.Close()
	}
	if prepareErr == nil {
		t.Fatalf("prepared a second backend with only %d spare FDs", spare)
	}
	t.Logf("limited preparation with %d spare FDs: %v", spare, prepareErr)
	if after := openFDCount(t); after != steady {
		t.Fatalf("failed replacement changed fd count: %d -> %d", steady, after)
	}
	next := prepare()
	overlap := openFDCount(t)
	t.Logf("fd baseline=%d live=%d overlap=%d limit=%d programs=%d maps=%d memlock=%d known=%d",
		base, steady, overlap, low.Cur, len(resources.Programs), len(resources.Maps), memory, known)
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
	if err := live.SetNetworkGeneration(2); err != nil {
		t.Fatalf("live backend after rollback and retry: %v", err)
	}
	if err := live.Close(); err != nil {
		t.Fatal(err)
	}
	if after := openFDCount(t); after != base {
		t.Fatalf("backend close changed fd count: %d -> %d", base, after)
	}
}
