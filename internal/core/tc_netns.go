//go:build with_ebpf && (linux || android)

package core

import (
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	E "github.com/sagernet/sing/common/exceptions"
)

var probeTCNetnsCookie = func() error {
	return features.HaveProgramHelper(CiliumEBPF.SchedCLS, asm.FnGetNetnsCookie)
}

var readTCNetnsCookie = currentNetnsCookie

func prepareTCNetnsFilter(enabled bool, listenerCookie uint64) (uint64, error) {
	if !enabled {
		return 0, nil
	}
	if err := probeTCNetnsCookie(); err != nil {
		return 0, E.Cause(err, "TC netns filter requires bpf_get_netns_cookie for classifier programs (Linux 5.7+ or a backport)")
	}
	if listenerCookie != 0 {
		return listenerCookie, nil
	}
	cookie, err := readTCNetnsCookie()
	if err != nil {
		return 0, E.Cause(err, "TC netns filter requires SO_NETNS_COOKIE")
	}
	if cookie == 0 {
		return 0, E.New("TC netns filter received a zero network namespace cookie")
	}
	return cookie, nil
}

// withTCNetnsFilter adds an opt-in guard to local egress classifiers only.
// bpf_get_netns_cookie(skb) resolves the namespace from skb->sk; the TC
// delivery listener lives in a separate private namespace and is deliberately
// not the cookie compared here.
func withTCNetnsFilter(load func() (*CiliumEBPF.CollectionSpec, error), cookie uint64) func() (*CiliumEBPF.CollectionSpec, error) {
	if cookie == 0 {
		return load
	}
	return func() (*CiliumEBPF.CollectionSpec, error) {
		spec, err := load()
		if err != nil {
			return nil, err
		}
		for _, program := range spec.Programs {
			if program.Type != CiliumEBPF.SchedCLS || len(program.Instructions) == 0 ||
				program.SectionName != "classifier/local_egress_ethernet_isolated" &&
					program.SectionName != "classifier/local_egress_raw_ip_isolated" &&
					program.SectionName != "classifier/local_egress_ethernet_isolated_process" &&
					program.SectionName != "classifier/local_egress_raw_ip_isolated_process" {
				continue
			}
			guard := asm.Instructions{
				asm.Mov.Reg(asm.R6, asm.R1),
				asm.FnGetSocketCookie.Call(),
				asm.JEq.Imm(asm.R0, 0, "tc_netns_no_socket"),
				// BPF helper calls clobber R1-R5. Restore the skb context before
				// passing it to bpf_get_netns_cookie as well.
				asm.Mov.Reg(asm.R1, asm.R6),
				asm.FnGetNetnsCookie.Call(),
				asm.LoadImm(asm.R1, int64(cookie), asm.DWord),
				asm.JEq.Reg(asm.R0, asm.R1, "tc_netns_match"),
				asm.Mov.Imm(asm.R0, -1), // TC_ACT_UNSPEC: leave the packet untouched.
				asm.Return(),
				asm.Mov.Imm(asm.R0, -1).WithSymbol("tc_netns_no_socket"),
				asm.Return(),
				asm.Mov.Reg(asm.R1, asm.R6).WithSymbol("tc_netns_match"),
			}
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
