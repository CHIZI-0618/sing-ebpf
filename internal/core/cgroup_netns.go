//go:build with_ebpf && (linux || android)

package core

import (
	"errors"

	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

var probeCgroupNetnsCookie = func() error {
	return features.HaveProgramHelper(CiliumEBPF.CGroupSockAddr, asm.FnGetNetnsCookie)
}

var readCgroupNetnsCookie = currentNetnsCookie

// currentNetnsCookie uses a socket created in the caller's network namespace.
// Neither a procfs namespace inode nor bpf_get_netns_cookie(NULL) identifies
// that namespace: the latter returns the initial network namespace's cookie.
// Do not cache this value across backends created in different namespaces.
func currentNetnsCookie() (uint64, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EPROTONOSUPPORT) {
		fd, err = unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	}
	if err != nil {
		return 0, E.Cause(err, "create netns cookie socket")
	}
	defer unix.Close(fd)
	return unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
}

func prepareCgroupNetnsFilter(enabled bool, listenerCookie uint64) (uint64, error) {
	if !enabled {
		return 0, nil
	}
	if err := probeCgroupNetnsCookie(); err != nil {
		return 0, E.Cause(err, "cgroup netns filter requires bpf_get_netns_cookie for socket-address programs (Linux 5.7+ or a backport)")
	}
	if listenerCookie != 0 {
		return listenerCookie, nil
	}
	cookie, err := readCgroupNetnsCookie()
	if err != nil {
		return 0, E.Cause(err, "cgroup netns filter requires SO_NETNS_COOKIE")
	}
	if cookie == 0 {
		return 0, E.New("cgroup netns filter received a zero network namespace cookie")
	}
	return cookie, nil
}

// withCgroupNetnsFilter specializes the existing object at load time. Keeping
// the guard out of the embedded object lets unfiltered backends still load on
// kernels without the helper, without maintaining a second set of C programs
// or changing the control-map ABI. The same guard covers normal/coarse clocks,
// TCP/UDP-only variants, IPv4, IPv6, and IPv4-mapped IPv6.
func withCgroupNetnsFilter(load func() (*CiliumEBPF.CollectionSpec, error), cookie uint64) func() (*CiliumEBPF.CollectionSpec, error) {
	if cookie == 0 {
		return load
	}
	return func() (*CiliumEBPF.CollectionSpec, error) {
		spec, err := load()
		if err != nil {
			return nil, err
		}
		for _, program := range spec.Programs {
			// Release hooks must remain available for cleanup and do not need
			// this helper. TC and shared-network programs are never changed.
			if program.Type != CiliumEBPF.CGroupSockAddr || len(program.Instructions) == 0 {
				continue
			}
			guard := asm.Instructions{
				asm.Mov.Reg(asm.R6, asm.R1),
				asm.FnGetNetnsCookie.Call(),
				asm.LoadImm(asm.R1, int64(cookie), asm.DWord),
				asm.JEq.Reg(asm.R0, asm.R1, "cgroup_netns_match"),
				asm.Mov.Imm(asm.R0, 1),
				asm.Return(),
				asm.Mov.Reg(asm.R1, asm.R6).WithSymbol("cgroup_netns_match"),
			}
			// The helper consumes the socket-address context, not NULL (which
			// would select init_net). R6 preserves it across the helper call.
			// Every map access and address rewrite stays behind the guard.
			//
			// Entry metadata on instruction 0 (BTF func_info, line_info, and
			// the function symbol) must move onto guard[0]: the verifier
			// requires both the first func_info and the first line_info record
			// of func#0 to sit at instruction offset 0.
			first := program.Instructions[0]
			if fn := btf.FuncMetadata(&first); fn != nil {
				guard[0] = btf.WithFuncMetadata(guard[0], fn)
				first = btf.WithFuncMetadata(first, nil)
			}
			if src := first.Source(); src != nil {
				guard[0] = guard[0].WithSource(src)
				first = first.WithSource(nil)
			}
			if sym := first.Symbol(); sym != "" {
				guard[0] = guard[0].WithSymbol(sym)
				first = first.WithSymbol("")
			}
			program.Instructions[0] = first
			program.Instructions = append(guard, program.Instructions...)
		}
		return spec, nil
	}
}

// NetworkNamespaceCookie is zero when namespace filtering is disabled.
func (b *CgroupBackend) NetworkNamespaceCookie() uint64 {
	if b == nil {
		return 0
	}
	return b.netnsCookie
}
