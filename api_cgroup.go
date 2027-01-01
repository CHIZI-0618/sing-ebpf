//go:build with_ebpf && (linux || android)

package singebpf

import (
	"net/netip"
	"time"

	core "github.com/CHIZI-0618/sing-ebpf/internal/core"
)

type CgroupConfig struct {
	Path string
	// FilterNetns restricts sockets to the selected listener network namespace.
	// Requires bpf_get_netns_cookie and SO_NETNS_COOKIE (Linux 5.7+ or backport).
	FilterNetns bool
	// NetnsCookie can be obtained via SO_NETNS_COOKIE on an actual listener.
	// Zero selects the calling thread's current namespace via a temporary socket.
	// Ignored unless FilterNetns is enabled.
	NetnsCookie uint64
	// BypassMarks bypasses sockets in cgroup connect/sendmsg hooks when
	// (SO_MARK & Mask) == Mark. Checked ahead of regular ActionPolicy rules
	// without affecting recvmsg address restoration.
	BypassMarks  []MarkMatch
	EnableTCP    bool
	EnableUDP    bool
	EnableIPv6   bool
	RedirectIPv4 netip.Prefix
	RedirectIPv6 netip.Prefix
	MapCapacity  CgroupMapCapacity
	UDPTimeout   time.Duration
	Policy       CompiledPolicy
	SelfBypass   *SelfBypass
}

// PrepareCgroup prepares a caller-owned cgroup backend. Attach only after
// listeners are ready. Close the backend even if attachment fails.
func PrepareCgroup(config CgroupConfig) (*CgroupBackend, error) {
	return core.PrepareCgroupWithSelfBypass(core.CgroupConfig{
		Path:         config.Path,
		FilterNetns:  config.FilterNetns,
		NetnsCookie:  config.NetnsCookie,
		BypassMarks:  config.BypassMarks,
		EnableTCP:    config.EnableTCP,
		EnableUDP:    config.EnableUDP,
		EnableIPv6:   config.EnableIPv6,
		RedirectIPv4: config.RedirectIPv4,
		RedirectIPv6: config.RedirectIPv6,
		MapCapacity:  config.MapCapacity,
		UDPTimeout:   config.UDPTimeout,
		Policy:       config.Policy,
	}, config.SelfBypass)
}

type ProcessTrackerConfig struct {
	EnableTCP    bool
	EnableUDP    bool
	EnableIPv6   bool
	UIDDecisions []UIDDecision
	Default      Decision
	SelfBypass   *SelfBypass
}

// AttachProcessTracker installs process hooks with the supplied final UID
// decisions. Keep the borrowed self-bypass registry alive until tracker shutdown.
func AttachProcessTracker(config ProcessTrackerConfig) (*ProcessTracker, error) {
	return core.AttachProcessTrackerWithSelfBypass(core.ProcessTrackerConfig{
		EnableTCP:    config.EnableTCP,
		EnableUDP:    config.EnableUDP,
		EnableIPv6:   config.EnableIPv6,
		UIDDecisions: config.UIDDecisions,
		Default:      config.Default,
	}, config.SelfBypass)
}
