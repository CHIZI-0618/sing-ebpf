//go:build with_ebpf && (linux || android)

package core

import (
	"bufio"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

// selfBypassProbePort is the discard port used by the socket-address probe.
// The probe only connects a UDP socket or sends an empty datagram to loopback.
const selfBypassProbePort = 9

// selfBypassOwner resolves the metadata owner; tests replace it to force the
// post-attach probe to fail.
var selfBypassOwner = selfBypassOwnerTGID

// initialPIDNamespaceInode is PROC_PID_INIT_INO, the fixed inode of the initial
// PID namespace.
const initialPIDNamespaceInode = 0xEFFFFFFC

// selfBypassOwnerTGID returns the thread-group id the metadata hooks compare
// against. bpf_get_current_pid_tgid returns the kernel (initial namespace) TGID.
// NSpid starts at the PID namespace of the procfs mount, so a nested namespace
// with its own /proc (containers, WSL) never shows that value there. Ask the
// kernel through BPF in that case, and report an error rather than an id no
// hook can match when it cannot answer.
//
// Android kernels may omit /proc/*/ns/pid even for a process that can otherwise
// use cgroup BPF. NSpid is then the only source, and kernels without PID
// namespace support omit that too and use os.Getpid().
func selfBypassOwnerTGID() (uint32, error) {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		status = nil
	}
	return resolveSelfBypassOwnerTGID(os.Getpid(), string(status), inNestedPIDNamespace(), kernelCurrentTGID)
}

func resolveSelfBypassOwnerTGID(pid int, status string, nested bool, kernelTGID func() (uint32, error)) (uint32, error) {
	var namespacePIDs []string
	for _, line := range strings.Split(status, "\n") {
		if value, found := strings.CutPrefix(line, "NSpid:"); found {
			namespacePIDs = strings.Fields(value)
			break
		}
	}
	if nested {
		tgid, err := kernelTGID()
		if err == nil {
			return tgid, nil
		}
		// More than one field means that /proc belongs to an outer namespace,
		// whose first id is the best remaining candidate.
		if len(namespacePIDs) < 2 {
			return 0, E.Cause(err, "resolve kernel TGID from a nested PID namespace")
		}
	}
	if len(namespacePIDs) > 0 {
		parsed, err := strconv.Atoi(namespacePIDs[0])
		if err != nil {
			return 0, E.Cause(err, "parse process kernel TGID")
		}
		pid = parsed
	}
	if pid <= 0 || pid > math.MaxInt32 {
		return 0, E.New("process id out of range: ", pid)
	}
	return uint32(pid), nil
}

// inNestedPIDNamespace reports whether this process is known to run outside
// the initial PID namespace.
func inNestedPIDNamespace() bool {
	var stat unix.Stat_t
	if err := unix.Stat("/proc/self/ns/pid", &stat); err != nil {
		return false
	}
	return stat.Ino != initialPIDNamespaceInode
}

// kernelCurrentTGID runs a program once in the context of this process and
// returns the TGID that BPF helpers observe for it.
func kernelCurrentTGID() (uint32, error) {
	program, err := CiliumEBPF.NewProgram(&CiliumEBPF.ProgramSpec{
		Type: CiliumEBPF.RawTracepoint,
		Instructions: asm.Instructions{
			asm.FnGetCurrentPidTgid.Call(),
			asm.RSh.Imm(asm.R0, 32),
			asm.Return(),
		},
	})
	if err != nil {
		return 0, E.Cause(err, "load kernel TGID probe")
	}
	defer program.Close()
	tgid, err := program.Run(&CiliumEBPF.RunOptions{})
	if err != nil {
		return 0, E.Cause(err, "run kernel TGID probe")
	}
	if tgid == 0 || tgid > math.MaxInt32 {
		return 0, E.New("kernel TGID out of range: ", tgid)
	}
	return tgid, nil
}

// verifyOwnerMetadata checks on the running kernel that every requested hook
// writes self-bypass metadata for a socket owned by this process. In cgroup
// mode the consumer stops registering sockets itself, so a partially working
// hook set must not be reported as active.
func (b *SelfBypass) verifyOwnerMetadata(socketAddr bool, config SelfBypassCgroupConfig, storage ...bool) error {
	storageEnabled := len(storage) > 0 && storage[0]
	if socketAddr {
		if !config.EnableTCP && !config.EnableUDP {
			return E.New("eBPF self-bypass socket-address hooks have no enabled protocol")
		}
		if config.EnableTCP {
			if err := b.verifyOwnerSocketAddr(unix.AF_INET, unix.SOCK_STREAM, false, "TCP IPv4 connect", storageEnabled); err != nil {
				return err
			}
			if config.EnableIPv6 {
				if err := b.verifyOwnerSocketAddr(unix.AF_INET6, unix.SOCK_STREAM, true, "TCP IPv6 connect", storageEnabled); err != nil {
					return err
				}
			}
		}
		if config.EnableUDP {
			if err := b.verifyOwnerSocketAddr(unix.AF_INET, unix.SOCK_DGRAM, false, "UDP IPv4 sendmsg", storageEnabled); err != nil {
				return err
			}
			if config.EnableIPv6 {
				if err := b.verifyOwnerSocketAddr(unix.AF_INET6, unix.SOCK_DGRAM, true, "UDP IPv6 sendmsg", storageEnabled); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := b.verifyOwnerSocketCreate(unix.AF_INET, "socket-create IPv4", storageEnabled); err != nil {
		return err
	}
	if config.EnableIPv6 {
		if err := b.verifyOwnerSocketCreate(unix.AF_INET6, "socket-create IPv6", storageEnabled); err != nil {
			return err
		}
	}
	return nil
}

func (b *SelfBypass) verifyOwnerSocketCreate(family int, label string, storage bool) error {
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return E.Cause(err, "create eBPF self-bypass ", label, " probe socket")
	}
	defer unix.Close(fd)
	return b.verifyOwnerSocketMetadata(fd, label, storage)
}

func (b *SelfBypass) verifyOwnerSocketAddr(family, socketType int, ipv6 bool, label string, storage bool) error {
	fd, err := unix.Socket(family, socketType|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return E.Cause(err, "create eBPF self-bypass ", label, " probe socket")
	}
	defer unix.Close(fd)
	if ipv6 {
		address := &unix.SockaddrInet6{Port: selfBypassProbePort, Addr: [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}
		if err = unix.Connect(fd, address); err != nil && !errors.Is(err, unix.ECONNREFUSED) {
			return E.Cause(err, "trigger eBPF self-bypass ", label, " hook")
		}
	} else {
		address := &unix.SockaddrInet4{Port: selfBypassProbePort, Addr: [4]byte{127, 0, 0, 1}}
		if socketType == unix.SOCK_STREAM {
			if err = unix.Connect(fd, address); err != nil && !errors.Is(err, unix.ECONNREFUSED) {
				return E.Cause(err, "trigger eBPF self-bypass ", label, " hook")
			}
		} else if err = unix.Sendto(fd, nil, 0, address); err != nil && !errors.Is(err, unix.ECONNREFUSED) {
			return E.Cause(err, "trigger eBPF self-bypass ", label, " hook")
		}
	}
	return b.verifyOwnerSocketMetadata(fd, label, storage)
}

func (b *SelfBypass) verifyOwnerSocketMetadata(fd int, label string, storage bool) error {
	cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
	if err != nil {
		return E.Cause(err, "read eBPF self-bypass ", label, " probe socket cookie")
	}
	var metadata uint32
	lookupErr := b.sockets.Lookup(&cookie, &metadata)
	_ = b.sockets.Delete(&cookie)
	if lookupErr != nil || metadata&SocketMetadataSelfBypass == 0 {
		return E.New("eBPF self-bypass ", label, " hook did not mark a socket of this process")
	}
	if storage {
		metadata = 0
		storageKey := int32(fd)
		if b.storage == nil || b.storage.Lookup(&storageKey, &metadata) != nil || metadata&SocketMetadataSelfBypass == 0 {
			return E.New("eBPF self-bypass ", label, " hook did not publish socket-local metadata")
		}
	}
	return nil
}

func processCgroupExclusive(path string) (bool, error) {
	pid := os.Getpid()
	found, exclusive, err := readExclusiveCgroupMembers(path, pid)
	if err != nil || !exclusive || !found {
		return found && exclusive, err
	}
	return inspectExclusiveCgroupDescendants(path)
}

func readExclusiveCgroupMembers(path string, pid int) (found bool, exclusive bool, err error) {
	file, err := os.Open(filepath.Join(path, "cgroup.procs"))
	if err != nil {
		return false, false, E.Cause(err, "read process cgroup members")
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		member, parseErr := strconv.Atoi(line)
		if parseErr != nil {
			return false, false, E.Cause(parseErr, "parse process cgroup member")
		}
		if member != pid {
			return found, false, nil
		}
		found = true
	}
	if err = scanner.Err(); err != nil {
		return false, false, E.Cause(err, "read process cgroup members")
	}
	return found, true, nil
}

func inspectExclusiveCgroupDescendants(path string) (bool, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return false, E.Cause(err, "read process cgroup children")
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		childPath := filepath.Join(path, entry.Name())
		populated, childErr := cgroupHasMembers(childPath)
		if childErr != nil {
			return false, childErr
		}
		if populated {
			return false, nil
		}
		childExclusive, childErr := inspectExclusiveCgroupDescendants(childPath)
		if childErr != nil || !childExclusive {
			return false, childErr
		}
	}
	return true, nil
}

func cgroupHasMembers(path string) (bool, error) {
	file, err := os.Open(filepath.Join(path, "cgroup.procs"))
	if err != nil {
		return false, E.Cause(err, "read child cgroup members")
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if scanner.Text() != "" {
			return true, nil
		}
	}
	if err = scanner.Err(); err != nil {
		return false, E.Cause(err, "read child cgroup members")
	}
	return false, nil
}
