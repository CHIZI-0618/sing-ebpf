//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"fmt"
	"runtime"

	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

const cgroupMarkProbeValue = 0x12345678

// Linux 5.10 allows getsockopt in connect programs but neither implements
// SO_MARK nor allows the helper in sendmsg programs. Loading a generic helper
// probe therefore cannot establish that mark bypass works.
func probeCgroupMarkSupport(enableUDP, enableIPv6 bool) (retErr error) {
	if err := features.HaveProgramHelper(CiliumEBPF.CGroupSockAddr, asm.FnGetsockopt); err != nil {
		return err
	}
	resultMap, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{
		Type: CiliumEBPF.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1,
	})
	if err != nil {
		return err
	}
	defer resultMap.Close()
	// Sockets inherit the creating thread's cgroup. Do not move any task or
	// attach to the configured interception scope just to test this option.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	path, err := detectTaskCgroup2Path("/proc/thread-self/cgroup")
	if err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, cgroupMarkProbeValue); err != nil {
		return err
	}
	cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
	if err != nil {
		return err
	}
	hooks := cgroupMarkProbeHooks(enableUDP, enableIPv6)
	var connect *CiliumEBPF.Program
	for _, hook := range hooks {
		program, err := CiliumEBPF.NewProgram(&CiliumEBPF.ProgramSpec{
			Type: CiliumEBPF.CGroupSockAddr, AttachType: hook, License: "GPL",
			Instructions: cgroupMarkProbeInstructions(resultMap.FD(), cookie),
		})
		if err != nil {
			var verifierErr *CiliumEBPF.VerifierError
			if errors.As(err, &verifierErr) || errors.Is(err, unix.EINVAL) {
				return fmt.Errorf("%w: bpf_getsockopt(SO_MARK) on %s: %w", CiliumEBPF.ErrNotSupported, hook, err)
			}
			return err
		}
		defer program.Close()
		if hook == CiliumEBPF.AttachCGroupInet4Connect {
			connect = program
		}
	}
	// Multi-only attachment never displaces an existing cgroup owner. Every
	// socket is allowed unchanged; only the private cookie writes the result.
	attached, err := attachCgroupProgramShared(path, connect, CiliumEBPF.AttachCGroupInet4Connect)
	if err != nil {
		return E.Cause(err, "attach cgroup SO_MARK probe")
	}
	defer func() { retErr = E.Errors(retErr, attached.Close()) }()
	// UDP connect invokes the hook without sending a packet. Its routing
	// outcome is irrelevant; the option is read before route lookup.
	connectErr := unix.Connect(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: 9})
	var key uint32
	var result struct {
		Called uint32
		Status int32
	}
	if err = resultMap.Lookup(&key, &result); err != nil {
		return err
	}
	if result.Called == 0 {
		return fmt.Errorf("cgroup SO_MARK probe did not observe its socket (connect: %v)", connectErr)
	}
	if result.Status != 0 {
		return fmt.Errorf("%w: bpf_getsockopt(SO_MARK) returned %v", CiliumEBPF.ErrNotSupported, unix.Errno(-result.Status))
	}
	return nil
}

func cgroupMarkProbeHooks(enableUDP, enableIPv6 bool) []CiliumEBPF.AttachType {
	hooks := []CiliumEBPF.AttachType{CiliumEBPF.AttachCGroupInet4Connect}
	if enableIPv6 {
		hooks = append(hooks, CiliumEBPF.AttachCGroupInet6Connect)
	}
	if enableUDP {
		hooks = append(hooks, CiliumEBPF.AttachCGroupUDP4Sendmsg)
		if enableIPv6 {
			hooks = append(hooks, CiliumEBPF.AttachCGroupUDP6Sendmsg)
		}
	}
	return hooks
}

func cgroupMarkProbeInstructions(mapFD int, cookie uint64) asm.Instructions {
	return asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.FnGetSocketCookie.Call(),
		asm.LoadImm(asm.R1, int64(cookie), asm.DWord),
		asm.JNE.Reg(asm.R0, asm.R1, "allow"),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Imm(asm.R2, unix.SOL_SOCKET),
		asm.Mov.Imm(asm.R3, unix.SO_MARK),
		asm.Mov.Reg(asm.R4, asm.RFP),
		asm.Add.Imm(asm.R4, -4),
		asm.Mov.Imm(asm.R5, 4),
		asm.FnGetsockopt.Call(),
		asm.Mov.Reg(asm.R7, asm.R0),
		asm.JNE.Imm(asm.R0, 0, "save"),
		asm.LoadMem(asm.R0, asm.RFP, -4, asm.Word),
		asm.JEq.Imm(asm.R0, cgroupMarkProbeValue, "save"),
		asm.Mov.Imm(asm.R7, -int32(unix.EINVAL)),
		asm.StoreImm(asm.RFP, -8, 0, asm.Word).WithSymbol("save"),
		asm.LoadMapPtr(asm.R1, mapFD),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -8),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "allow"),
		asm.StoreImm(asm.R0, 0, 1, asm.Word),
		asm.StoreMem(asm.R0, 4, asm.R7, asm.Word),
		asm.Mov.Imm(asm.R0, 1).WithSymbol("allow"),
		asm.Return(),
	}
}
