//go:build with_ebpf && (linux || android)

package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"
	"strings"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

func TestPrepareCgroupNetnsFilter(t *testing.T) {
	probe, read := probeCgroupNetnsCookie, readCgroupNetnsCookie
	t.Cleanup(func() { probeCgroupNetnsCookie, readCgroupNetnsCookie = probe, read })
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
		{name: "full-width cookie", enabled: true, cookie: 0xfedcba9876543210},
		{name: "listener cookie", enabled: true, listener: 0x7654321000000001, cookie: 0x7654321000000001, readError: unix.EIO},
		{name: "old kernel", enabled: true, probeError: CiliumEBPF.ErrNotSupported, wantError: "bpf_get_netns_cookie"},
		{name: "probe denied", enabled: true, probeError: unix.EPERM, wantError: "bpf_get_netns_cookie"},
		{name: "socket option unavailable", enabled: true, readError: unix.ENOPROTOOPT, wantError: "SO_NETNS_COOKIE"},
		{name: "invalid zero cookie", enabled: true, wantError: "zero network namespace cookie"},
	} {
		t.Run(test.name, func(t *testing.T) {
			probes, reads := 0, 0
			probeCgroupNetnsCookie = func() error { probes++; return test.probeError }
			readCgroupNetnsCookie = func() (uint64, error) { reads++; return test.cookie, test.readError }
			cookie, err := prepareCgroupNetnsFilter(test.enabled, test.listener)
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
				t.Fatal("opened a temporary socket despite a listener cookie")
			}
		})
	}
}

func TestCgroupNetnsFilterObjectVariants(t *testing.T) {
	cookie := uint64(0xfedcba9876543210)
	for name, load := range map[string]func() (*CiliumEBPF.CollectionSpec, error){
		"normal":              loadCgroup,
		"coarse":              loadCgroupCoarse,
		"storage":             loadCgroupStorage,
		"storage_coarse":      loadCgroupStorageCoarse,
		"tgid":                loadCgroupTGID,
		"tgid_coarse":         loadCgroupTGIDCoarse,
		"tgid_storage":        loadCgroupTGIDStorage,
		"tgid_storage_coarse": loadCgroupTGIDStorageCoarse,
	} {
		t.Run(name, func(t *testing.T) {
			original, err := load()
			if err != nil {
				t.Fatal(err)
			}
			filtered, err := withCgroupNetnsFilter(load, cookie)()
			if err != nil {
				t.Fatal(err)
			}
			unfiltered, err := withCgroupNetnsFilter(load, 0)()
			if err != nil {
				t.Fatal(err)
			}
			expected := 0
			for _, program := range original.Programs {
				if program.Type == CiliumEBPF.CGroupSockAddr {
					expected++
				}
			}
			guarded := 0
			for symbol, program := range filtered.Programs {
				body := original.Programs[symbol].Instructions
				if !reflect.DeepEqual(body, unfiltered.Programs[symbol].Instructions) {
					t.Fatalf("disabled filter changed %s", program.SectionName)
				}
				if program.Type != CiliumEBPF.CGroupSockAddr {
					if !reflect.DeepEqual(body, program.Instructions) {
						t.Fatalf("changed release program %s", symbol)
					}
					continue
				}
				guarded++
				instructions := program.Instructions
				// Entry metadata (BTF func_info, line_info, and symbol) moves
				// from body[0] onto guard[0] so the kernel verifier sees both
				// first records at offset 0. Everything else in the body stays
				// unchanged.
				if want := btf.FuncMetadata(&body[0]); want != nil {
					if got := btf.FuncMetadata(&instructions[0]); got == nil || got.Name != want.Name {
						t.Fatalf("guard[0] missing moved func_info %q in %s (got %v)", want.Name, symbol, got)
					}
					if btf.FuncMetadata(&instructions[7]) != nil {
						t.Fatalf("body[0] retained func_info at nonzero offset in %s", symbol)
					}
				}
				if want := body[0].Source(); want != nil {
					if got := instructions[0].Source(); got == nil || got.String() != want.String() {
						t.Fatalf("guard[0] missing moved line_info %q in %s (got %v)", want.String(), symbol, got)
					}
					if instructions[7].Source() != nil {
						t.Fatalf("body[0] retained line_info at nonzero offset in %s", symbol)
					}
				}
				if want := body[0].Symbol(); want != "" {
					if got := instructions[0].Symbol(); got != want {
						t.Fatalf("guard[0] missing moved symbol %q in %s (got %q)", want, symbol, got)
					}
					if got := instructions[7].Symbol(); got != "" {
						t.Fatalf("body[0] retained symbol %q in %s", got, symbol)
					}
				}
				if body[0].OpCode != instructions[7].OpCode || body[0].Dst != instructions[7].Dst ||
					body[0].Src != instructions[7].Src || body[0].Offset != instructions[7].Offset ||
					body[0].Constant != instructions[7].Constant {
					t.Fatalf("changed body[0] opcode/operands of %s", symbol)
				}
				if !reflect.DeepEqual(body[1:], instructions[8:]) {
					t.Fatalf("changed body[1:] of %s", symbol)
				}
				if instructions[1].Constant != int64(asm.FnGetNetnsCookie) || instructions[2].Constant != int64(cookie) {
					t.Fatalf("missing full-width socket netns check in %s", symbol)
				}
				// Resolve the guard label in each byte order, including the
				// two-slot 64-bit immediate. The original ELF offsets stay valid.
				for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
					var data bytes.Buffer
					if err = instructions.Marshal(&data, order); err != nil {
						t.Fatal(err)
					}
				}
			}
			if expected < 15 || guarded != expected {
				t.Fatalf("guarded %d variants, want all %d socket-address programs", guarded, expected)
			}
		})
	}
}

func TestCgroupNetnsFilterFailurePrecedesCgroupMutation(t *testing.T) {
	probe := probeCgroupNetnsCookie
	t.Cleanup(func() { probeCgroupNetnsCookie = probe })
	probeCgroupNetnsCookie = func() error { return unix.EPERM }
	backend, err := PrepareCgroup(CgroupConfig{Path: "/does-not-exist", FilterNetns: true, MapCapacity: DefaultCgroupMapCapacity()})
	if backend != nil || !errors.Is(err, unix.EPERM) || !strings.Contains(err.Error(), "bpf_get_netns_cookie") {
		t.Fatalf("backend=%v err=%v; expected filter failure before touching the cgroup", backend, err)
	}
}
