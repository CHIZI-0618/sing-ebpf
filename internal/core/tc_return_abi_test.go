//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"
)

// The retiring bit is part of the return-route ABI shared with
// native/tc_isolation.h. A mismatch can make userspace treat a live route as
// retiring, or accept a route that the kernel has fenced.
func TestTCReturnRetiringMatchesNative(t *testing.T) {
	// Kernel-guest tests execute prebuilt binaries outside the module. When the
	// source tree is present, however, a missing header must fail loudly rather
	// than silently removing the ABI check.
	if _, err := os.Stat("../../go.mod"); errors.Is(err, fs.ErrNotExist) {
		t.Skip("not running inside the sing-ebpf source tree")
	}
	header, err := os.ReadFile("../../native/tc_isolation.h")
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("#define SB_TC_RETURN_RETIRING 0x%08XU", tcReturnRetiring)
	if !strings.Contains(string(header), want) {
		t.Fatalf("native/tc_isolation.h lacks %q", want)
	}
	if generation := uint32(1); generation&tcReturnRetiring != 0 {
		t.Fatal("a valid network generation is treated as retiring")
	}
}

// TestTCAssignmentReleasedMatchesNative pins the assignment release mark to
// the native header. The kernel republishes a released record because its
// network generation no longer matches; userspace must use the same bit.
func TestTCAssignmentReleasedMatchesNative(t *testing.T) {
	if _, err := os.Stat("../../go.mod"); errors.Is(err, fs.ErrNotExist) {
		t.Skip("not running inside the sing-ebpf source tree")
	}
	header, err := os.ReadFile("../../native/tc_isolation.h")
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("#define SB_TC_ASSIGNMENT_RELEASED 0x%08XU", tcAssignmentReleased)
	if !strings.Contains(string(header), want) {
		t.Fatalf("native/tc_isolation.h lacks %q", want)
	}
	if tcAssignmentReleased&networkGenerationMask != 0 {
		t.Fatal("the release mark overlaps valid network generations")
	}
}
