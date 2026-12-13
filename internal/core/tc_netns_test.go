//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"
)

func TestPrepareTCNetnsFilter(t *testing.T) {
	probe, read := probeTCNetnsCookie, readTCNetnsCookie
	t.Cleanup(func() { probeTCNetnsCookie, readTCNetnsCookie = probe, read })
	for _, test := range []struct {
		name       string
		enabled    bool
		probeError error
		readError  error
		listener   uint64
		cookie     uint64
		wantError  string
	}{
		{name: "disabled", probeError: unix.EPERM},
		{name: "current namespace", enabled: true, cookie: 0xfedcba9876543210},
		{name: "explicit listener cookie", enabled: true, listener: 0x7654321000000001, cookie: 0x7654321000000001, readError: unix.EIO},
		{name: "unsupported helper", enabled: true, probeError: CiliumEBPF.ErrNotSupported, wantError: "bpf_get_netns_cookie"},
		{name: "probe denied", enabled: true, probeError: unix.EPERM, wantError: "bpf_get_netns_cookie"},
		{name: "socket option unavailable", enabled: true, readError: unix.ENOPROTOOPT, wantError: "SO_NETNS_COOKIE"},
		{name: "zero cookie", enabled: true, wantError: "zero network namespace cookie"},
	} {
		t.Run(test.name, func(t *testing.T) {
			probes, reads := 0, 0
			probeTCNetnsCookie = func() error { probes++; return test.probeError }
			readTCNetnsCookie = func() (uint64, error) { reads++; return test.cookie, test.readError }
			cookie, err := prepareTCNetnsFilter(test.enabled, test.listener)
			if test.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantError) || cookie != 0 {
					t.Fatalf("cookie=%x err=%v, want %s", cookie, err, test.wantError)
				}
				cause := test.probeError
				if cause == nil {
					cause = test.readError
				}
				if cause != nil && !errors.Is(err, cause) {
					t.Fatalf("lost cause: %v", err)
				}
			} else if err != nil || cookie != test.cookie {
				t.Fatalf("cookie=%x err=%v, want %x", cookie, err, test.cookie)
			}
			if !test.enabled && (probes != 0 || reads != 0) {
				t.Fatalf("disabled filter performed probes=%d reads=%d", probes, reads)
			}
			if test.enabled && test.probeError != nil && reads != 0 {
				t.Fatal("read cookie despite failed helper probe")
			}
			if test.listener != 0 && reads != 0 {
				t.Fatal("read current cookie despite explicit listener cookie")
			}
		})
	}
}

func TestTCNetnsFilterOnlyGuardsLocalEgress(t *testing.T) {
	cookie := uint64(0xfedcba9876543210)
	original, err := loadTC()
	if err != nil {
		t.Fatal(err)
	}
	filtered, err := withTCNetnsFilter(loadTC, cookie)()
	if err != nil {
		t.Fatal(err)
	}
	unfiltered, err := withTCNetnsFilter(loadTC, 0)()
	if err != nil {
		t.Fatal(err)
	}
	guarded := 0
	for symbol, program := range filtered.Programs {
		body := original.Programs[symbol].Instructions
		if !reflect.DeepEqual(body, unfiltered.Programs[symbol].Instructions) {
			t.Fatalf("disabled filter changed %s", program.SectionName)
		}
		isLocal := strings.HasPrefix(program.SectionName, "classifier/local_egress_")
		if !isLocal {
			if !reflect.DeepEqual(body, program.Instructions) {
				t.Fatalf("filter changed non-local program %s", program.SectionName)
			}
			continue
		}
		guarded++
		instructions := program.Instructions
		if instructions[1].Constant != int64(asm.FnGetSocketCookie) ||
			instructions[3].OpCode != asm.Mov.Reg(asm.R1, asm.R6).OpCode ||
			instructions[3].Dst != asm.R1 || instructions[3].Src != asm.R6 ||
			instructions[4].Constant != int64(asm.FnGetNetnsCookie) || instructions[5].Constant != int64(cookie) {
			t.Fatalf("missing full-width socket namespace check in %s", symbol)
		}
		if !reflect.DeepEqual(body[1:], instructions[13:]) {
			t.Fatalf("changed local program body after guard in %s", symbol)
		}
	}
	if guarded != 4 {
		t.Fatalf("guarded %d local egress programs, want 4", guarded)
	}
}
