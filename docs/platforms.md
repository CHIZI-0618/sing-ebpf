# Platform requirements

Support depends on the selected path's map creation, program load, helper and
attachment results. A kernel release alone is not a compatibility guarantee.
Probes do not establish permission to change routes, links or sysctls; perform
a real startup, traffic and graceful-shutdown test as well.

## Mechanisms

| Requirement | Local cgroup | Shared packet rewrite | Socket assignment, either scope |
| --- | --- | --- | --- |
| BPF syscall and required map/helper support | Required | Required | Required |
| cgroup v2 and `CONFIG_CGROUP_BPF` | Required | Not required | Optional self-bypass/process hooks |
| TC classifier and usable TC attachment | Not required | Required | Required |
| Ethernet external interface | No interface attachment | Required | Ethernet or supported raw-IP/L3 framing |
| Private netns, `CONFIG_NET_NS` | Not required | Not required | Required |
| Netkit or veth | Not required | Not required | Required delivery link |
| `bpf_sk_assign` | Not required | Not required | Required for the TC assignment path |

TC configurations normally need `CONFIG_NET_CLS_BPF`, `CONFIG_NET_SCH_INGRESS`
and `CONFIG_NET_CLS_ACT` for the clsact fallback. `CONFIG_BPF_JIT` is strongly
recommended for packet-path performance. Enable IPv6 facilities for every
scope that requests IPv6.

SOCKMAP, SK_LOOKUP, SK_STORAGE, TCX, coarse time and batch commands are optional
and have independently selected fallbacks. `CONFIG_INET_UDP_DIAG` is optional;
without the cgroup socket-release hook it lets maintenance reclaim UDP state of
released sockets before LRU eviction. Packet objects contain neither BTF nor
CO-RE sections. The separate `map_count` diagnostic iterator retains BTF.
Deep diagnostics fall back to bounded enumeration when it is unavailable
(see [map observations](diagnostics.md#map-metadata-and-health)). BTF may still supply positive evidence for the kernel safety
exception below; it is not a general loading prerequisite.

The optional cgroup network-namespace filter requires `SO_NETNS_COOKIE` and
`bpf_get_netns_cookie` for cgroup socket-address programs (upstream Linux 5.7+
or equivalent backports). It is not part of the default cgroup path.

Local TC namespace filtering also needs `SO_NETNS_COOKIE` and classifier
support for `bpf_get_netns_cookie`. Local cgroup mark matching requires
working `bpf_getsockopt(SO_MARK)` on each selected socket-address hook.
See [socket marks](design/optional-kernel-paths.md#socket-marks) for the
temporary marked-socket probe during preparation. TC reads the packet mark.
Unsupported explicit filters fail preparation.

The optional UDP socket-destruction observer uses `NETLINK_SOCK_DIAG` multicast
notifications (upstream Linux 4.2+) and `SO_COOKIE` (4.12+), making 4.12 its
upstream feature floor. It needs `CONFIG_INET_DIAG`, `CONFIG_INET_UDP_DIAG` and
permission to receive notifications in the observer's network namespace. The
runtime verifies cookie-matched IPv4 delivery and, when enabled, IPv6 delivery
before selecting this path. Missing modules, permissions or event delivery keep
the scanning fallback. `CONFIG_INET_DIAG_DESTROY`, which enables administrative
socket destruction, is not required for passive notifications. Neither BTF nor
SK_STORAGE is required. These optional facilities do not raise the cgroup
data plane's minimum requirements.

## Kernel versions and CI

Cgroup UDP recvmsg hooks entered mainline in Linux 5.2 and were backported to
the pinned 4.19.325 stable kernel. That does not establish support on earlier
4.19 patches. `bpf_sk_assign` entered mainline in 5.7; a kernel without that
capability or a backport cannot use the TC assignment path.

Linux 5.10 introduced `bpf_redirect_peer`. Shared socket assignment can use
it on veth after a successful delivery probe. The probe needs an AF_PACKET
raw socket (`CONFIG_PACKET` and `CAP_NET_RAW`) and TCX or clsact. A restricted
Android policy can block the probe without preventing ordinary delivery.

Netkit entered mainline in 6.7 with `CONFIG_NETKIT`. The runtime attempts a
complete L2 netkit setup and falls back to veth after rejected setup. This does
not increase the older veth path's feature floor. TCX remains optional at every
priority. Version boundaries describe upstream facilities, not positive probes.

The compatibility workflow pins restricted 4.19.325 and 5.4.290 profiles,
full-path 5.10.240, 5.15.227, 6.1.194 and 6.6.110 profiles, and NETKIT-enabled
6.12.121, 6.18.67 and 7.3.8 profiles. Linux 5.15 and 6.1 cover major Android
GKI generations and close otherwise large compatibility gaps. Each full-path guest also tests shared veth peer delivery and forced probe
failure with IPv4 and IPv6. The newer
profiles require actual native netkit delivery and
exercise partial native-hook failure followed by TCX fallback; older
ones exercise veth where socket assignment is supported. See
[Developing](../DEVELOPING.md#compatibility-ci-and-performance-evidence) and the
workflow/test runner for exact gates. These jobs do not certify all vendor
kernels, physical-NIC offloads or OpenWrt firmware.

A separate monthly and manually dispatched Android GKI workflow builds pinned
Android common commits and each branch's x86 GKI baseline: Android 12 / 5.4,
Android 13 / 5.10, Android 14 / 5.15 and 6.1, Android 15 / 6.6, Android 16 /
6.12, and Android 17 / 6.18. Only VM transport and test-network facilities are
added. The 5.4 and 5.10 profiles are build/configuration checks because the
pinned GKI guests cannot mount the current VM runner's second 9p share. The
Android 17 / 6.18 profile is also build-only because that pinned x86 GKI kernel
faults during early memory initialization under the hosted QEMU runner, before
any eBPF test can start. Their upstream counterparts retain full runtime
coverage. Profiles from 5.15 through 6.12 run the selected eBPF paths in the
guest. Kernel BTF is disabled only for the 6.12 and 6.18 GKI test builds whose
Android common per-CPU variables exceed the host pahole limit; the upstream
matrix separately exercises BTF-backed optional paths.

This workflow covers Android common patchsets, GKI configuration and verifier
behaviour; it does not replace ARM64 Android devices with vendor modules,
SELinux and OEM backports. Push CI uses the upstream matrix so ordinary changes
do not rebuild both kernel families. Markdown-only changes run the lightweight documentation checks and skip the kernel push
and pull-request verification workflows; workflow files, scripts and source
changes continue to run them.

## Standard Linux and OpenWrt

Run the consumer as root. BPF creation generally requires `CAP_BPF` or
`CAP_SYS_ADMIN` in the initial user namespace, and network configuration needs
`CAP_NET_ADMIN`. Namespace creation/reentry needs `CAP_SYS_ADMIN` even on newer
kernels. Attached-program inspection during startup cleanup and TCX ordering
also needs elevated access. Before Linux 5.11, raising the per-user memlock
budget may require `CAP_SYS_RESOURCE`. LSM and lockdown policies can impose
additional restrictions.

Mount cgroup2 when selecting cgroup interception. bpffs is needed only for
pin-based integration, such as coexistence with pinned netd programs, rather
than every deployment. Delivery-link sysctls must be writable. No global host
NAT change is required by isolated assignment; shared rewrite owns per-interface
`route_localnet` leases.

OpenWrt modules must match the running target kernel and architecture. Depending
on firmware and data plane, common package names include `kmod-bpf`,
`kmod-sched-core` and `kmod-veth`; verify the BPF classifier and cgroup support
actually provided by that release. Netkit uses `CONFIG_NETKIT=y`.
Package names and availability differ by target. A cgroup-only deployment does
not need TC or veth merely because another mechanism uses them.

Runtime operation uses BPF syscalls and netlink directly. It does not invoke
`ip`, `tc`, `bpftool`, libbpf or clang. Diagnostic and test tools have their own
optional dependencies.

## Root Android

Root is necessary but not sufficient. Test from the service's actual SELinux
domain, capability set, cgroup view and namespaces. The service needs access to
the selected hierarchy and operations; a permissive interactive root shell does
not establish that the managed service can perform them.

Vendor netd can own cgroup hooks in single-program mode. Only narrowly verified
pass-through programs may be temporarily replaced by the interception backend;
accounting or policy programs remain untouched. Optional hook rejection must
not disable an otherwise supported primary path. See
[Existing hook owners](data-paths.md#existing-hook-owners).

Assignment additionally needs vendor netns, netkit or veth, TC, transparent
socket and route/sysctl support, including SELinux permission for `unshare` and
`setns`. Local cgroup alone needs none of those delivery facilities. Cellular
raw-IP links and hotspot transitions require device testing. MAC selectors
require Ethernet framing even when assignment accepts the L3 link.

Record model, build fingerprint, full kernel release, relevant kernel config,
SELinux denials, selected backends and cleanup results. Neither a GKI version
nor a successful non-attaching probe substitutes for traffic on that device.

## LPM trie update safety

Linux 6.6.0 through 6.6.46 contains an LPM key-layout defect that can fault on
affected UBSAN/fortify builds during map updates. The upstream fix, using
`bpf_lpm_trie_key_u8`, is included in 6.6.47 and may be backported.

An update probe is unsafe on affected kernels. Before writing LPM policy, the
library checks this release range and requires positive fixed-layout BTF
evidence there. If it cannot confirm the fix, it refuses the update. There is
no unsafe override. The check is separate from normal capability detection.

UID ranges can require LPM writes even without an address prefix.
Empty policy maps do not require LPM updates. Consumers may omit redundant
force-intercept prefixes when their own semantics permit it, but the library
does not infer application defaults. `NeedLPMPolicy` reserves the check for
planned updates during probing; actual policy writes also enforce safety.
Exact-host HASH maps do not use the affected update path.
