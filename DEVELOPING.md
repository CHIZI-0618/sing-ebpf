# Developing sing-ebpf

This guide describes the repository workflow for changes to BPF programs,
generated objects, Go control-plane code, capability fallbacks, and network
resource lifecycles. Read [ARCHITECTURE.md](ARCHITECTURE.md) first when changing
package boundaries or ownership.

## Supported development lines

- `dev` follows the sing-box testing/development dependency line.
- `main` remains compatible with the stable/backport consumer line.

Do not update `github.com/sagernet/sing`, `netlink`, `x/sys`, `x/net`, or
`netipx` in isolation merely to obtain a newer revision. Align them with the
consumer line, review semantic changes used by this module, and verify both the
library and consumer. `github.com/cilium/ebpf` may be updated independently only
when Android/Linux support and generated-object behavior remain compatible.

The module must not use a sing-box or sing-tun fork. The dependency direction
is always consumer → sing-ebpf.

## Compatibility policy

Treat a missing kernel capability and a removed Go API as separate cases.

- **Runtime correctness is required.** Preserve supported Linux and Android
  kernels, including vendor backports and partial feature implementations.
  Keep probes, representative loads, attach and registration checks, ownership
  rollback and the working fallback for each supported data plane. A version
  string or a successful probe alone cannot establish that a path works.
  Report an unsupported required feature explicitly. Preserve the user's
  routing, isolation and cleanup semantics on every fallback.
- **Development APIs move together.** Update `sing-ebpf/dev` and the current
  `sing-box/ebpf-inbound` consumer in the same change series. Remove superseded
  entry points, duplicate fields, aliases and branches that only serve older
  library versions. Pin both consumer modules to the tested commit. Break an
  API when it simplifies maintenance or improves measured performance.
  Do not add shims for older dependency graphs. Run the manual **Check stable
  dependencies** workflow on the candidate revision when preparing a backport
  to `main`. Resolve stable-only differences on the backport line.
- **Diagnostics use one current schema.** For a breaking wire change, advance
  the schema, reserve removed protobuf tags and names, regenerate bindings and
  update the dashboard, benchmark validator and fixtures together. Reject a
  mismatched schema before interpreting counters. Keep historical reports tied
  to their original versions. Do not emit redundant values for old clients.
- **Verify reachability before deleting tests.** Remove tests whose only subject
  was a deleted API. Move live assertions with the owning mechanism. A skip
  caused by build tags, privilege, kernel features, architecture or hardware
  is conditional coverage. Exercise the applicable matrix or document the
  remaining gap. Measure allocations and bounded work on changed hot paths.

## Self-bypass in consumers

Protect outbound connections, peer discovery, NAT traversal and required
server replies. Trace the socket that actually sends the packet. Prefer the
consumer's shared dialer and listener, including upstream UDP open and egress
callbacks used by Tailscale, NetBird and WireGuard. Keep protocol packages
independent of the eBPF backend.

Do not add protocol patches, kernel checks or configuration restrictions
solely to coordinate overlapping transparent inbounds such as TProxy, TUN
and eBPF. Their coexistence alone does not justify tracking every temporary
reply socket. For a protocol-specific change, document a reproducible
failure in a supported path, explain why shared hooks cannot own the socket
and add a regression test. Recheck that exception when upstream changes.

Preserve automatic kernel ownership and userspace fallback on Linux and
Android. Test the selected path, including failed binds, port reuse,
interface changes and teardown. Keep the original registration with the
owner that can release it. Preserve raw UDP access and batch I/O. Treat
map-pressure reclamation as a fallback when upstream offers no close hook.

See [Self-bypass and process tracking](docs/data-paths.md#self-bypass-and-process-tracking).

## Repository map

| Location | Responsibility |
| --- | --- |
| `native/` | BPF C programs, shared parsers/policy helpers, and C ABI declarations |
| `internal/bpfgen/` | Checked-in little-/big-endian objects, generated Go bindings, and source/object manifest |
| `internal/core/` | Raw maps/programs/FDs, loaders, capability selection, probes, and low-level lifecycle owners |
| `internal/policy/` | Final action values independent of kernel encoding |
| `internal/selection/` | Capability evidence and fallback history |
| `internal/ownership/` | Slots, leases and coordination locks |
| `socket_lifecycle.go` | Borrowed registries, registration tokens and close wrappers |
| root package | Public value types, policy compilation, backend façades, flow operations, and capability results |
| `runtime/` | TC/TCX attachment, netkit/veth and sysctl ownership, topology reconciliation, recovery scheduling, health, and rollback |
| `testing/checksumoffload/` | Real-NIC checksum and segmentation-offload verification tool |
| `docs/` | Mechanism references, platform requirements, diagnostics, consumer integration and design proposals |

Raw kernel handles must stay below `internal/core`. Adding a public accessor to
an `ebpf.Map`, `ebpf.Program`, link FD, filter handle, or netlink resource is a
boundary change, not a convenience method.

## Choose the correct layer

Before editing, classify the requirement:

- packet parsing, policy decision, rewrite/assignment, or a kernel counter:
  `native/` plus the mirrored Go ABI and generated objects;
- map/program construction, feature probing, attachment primitive, or raw
  cleanup: `internal/core`;
- topology, route/rule, qdisc/filter, veth, sysctl, retry, and transaction:
  `runtime/`;
- application configuration, DNS/FakeIP meaning, listener/session behavior,
  route rules, package names, process cache, logging, or API output: consumer.

If a generic library feature was motivated by FakeIP or another application
concept, name it by its mechanism (`force_intercept`, prefix priority, flow
metadata), not by the consumer feature.

## Ordinary Go changes

Namespace socket-assignment changes additionally require
`TestTCNamespaceLifetimeIntegration`, `TestTCIsolatedVerifierIntegration`,
`TestTCIsolatedRoundTripIntegration`, `TestTCIsolatedExistingSNATIntegration`
and `TestTCReturnRouteLifetimeIntegration`. These verify TCP/UDP tuple
preservation, local/shared delivery, IPv4/IPv6, local raw-IP framing, host port
conflicts, existing SNAT, large fragmented UDP replies, filter/veth repair and
pinned return-map capacity.
SNAT tests need `iptables` only in the test environment; production does not.
Do not flush the host conntrack table to make a test pass. Keep real-device
checks separate from namespace test evidence, particularly vendor raw-IP
interfaces and NIC MTU/offload behavior.

The library is build-tagged for Linux/Android eBPF consumers. Run:

```sh
go test -tags with_ebpf ./...
go test -race -tags with_ebpf ./...
go vet -tags with_ebpf ./...
```

Changes to public APIs also require a consumer build with and without
`with_ebpf`. A build without the tag and a process without an eBPF inbound must
not install hooks, change dial behavior, create goroutines, or touch kernel
network state.

## Platform compatibility matrix

Keep platform claims capability-based and test them separately:

| Environment | Required evidence | Common compatibility risks |
| --- | --- | --- |
| Standard Linux | cgroup2 when selected, optional bpffs pins, BPF syscall, TC classifier and selected helper/program loads; privileged namespace tests | distro kernel config, LSM, missing netkit/veth/TC modules, route or sysctl policy |
| OpenWrt | exact target-kernel modules, writable cgroup2 when selected, optional bpffs pins, TC netkit/veth checks where selected, and a real router/interface test | module names/configs vary by target; low RAM and concurrent-flow map pressure |
| Root Android | root-service capability probe, vendor BPF/TC objects, netd coexistence, SELinux audit, interface transition and cleanup test | cgroup single-program owners, vendor backports, bpffs namespace, raw-IP/rmnet framing, hotspot/default-interface changes |

Do not publish a minimum kernel version as a substitute for these checks. Record
the exact kernel release, config or module list, architecture, LSM/SELinux
policy, link framing, selected fallback, and map capacities in real-device
results. A successful object preflight is not evidence that a service can attach
to a cgroup/interface or change routes and sysctls.

## BPF C and generated objects

Generation is intentionally reproducible and pinned to Android NDK r29 Clang
21. Normal consumers use checked-in objects and need neither cgo nor the NDK.

Set `ANDROID_NDK_HOME` when r29 is not installed at the Makefile default, then
run:

```sh
make generate
make check
```

`make generate`:

1. clears host include-path environment variables;
2. compiles every selected object for `bpfel` and `bpfeb` with `-mcpu=v1`;
3. strips BTF and CO-RE sections from packet objects; the optional map-count
   iterator retains them for kernel type/kfunc relocation;
4. regenerates Go bindings; and
5. records generator, dependency, source, and object hashes in
   `internal/bpfgen/manifest.txt`.

Commit C sources, Go ABI changes, both endian object variants, bindings, and the
manifest together. Never make CI the only place that regenerates objects, and
never hand-edit generated `.go`, `.o`, or manifest content.

### ABI checklist

For every C structure used as a map key/value or control record:

1. compare C and Go size, alignment, field offsets, signedness, byte order, and
   reserved bytes;
2. initialize every key byte, including padding;
3. add or update compile-time C assertions and Go layout tests;
4. check map type, key/value size, flags, maximum entries, and per-CPU shape for
   replacements;
5. regenerate both endiannesses and run manifest freshness checks; and
6. load every affected object variant on a real kernel.

Changing only the Go mirror while leaving an embedded object untouched can
compile successfully and still corrupt lookup semantics.

## Capability and fallback changes

### Verifier budget audit

Set `SING_EBPF_VERIFIER_AUDIT=1` when running the TC and cgroup object-selection
integration matrices. CI records `verified_insns` where available, translated
instruction bytes and JIT bytes for each actually loaded variant. Modern
programs reaching 800,000 processed instructions fail the audit, leaving
headroom below the million-instruction complexity limit. Older kernels may
not expose the processed count; object-load success remains mandatory.

Compare the same compiler, object selection and kernel before changing
inlining. Global BPF subprograms can reduce repeated verifier state exploration,
but are not a throughput optimization by themselves. Keep them out of legacy
objects unless the compatibility matrix proves their supported argument and
context rules. If state grows, capture the failed verifier log and identify the
branch/subprogram responsible before introducing a modern-only variant.

Evaluations of socket marks, BPF timers and conntrack kfuncs are recorded in
[optional kernel paths](docs/design/optional-kernel-paths.md). They are not
default capabilities or substitutes for the compatibility maintenance worker.

Kernel release numbers are not positive capability evidence. Vendor kernels
backport and disable facilities independently. A new optional path needs:

- a probe for the exact map, program type, helper, link or attach flag used;
- representative object loading when verifier behavior matters;
- a deterministic fallback that does not reference the unavailable facility;
- runtime diagnostics for the path that actually loaded/attached; and
- tests that force the primary path to fail and prove the fallback semantics.

The Linux 6.6 LPM-trie defect is the deliberate exception: probing by updating
the map can itself fault affected kernels, so the safety deny-list and positive
BTF evidence are kept separate from ordinary capability selection.

Current important fallbacks include TCX → owned `clsact`, SOCKMAP-capable TCP →
legacy TCP lookup, an MPTCP TCP listener (the Go default since Go 1.24, which a
SOCKMAP rejects) → listener lookup by port for that family only, which needs a
wildcard bind, any other listener the SOCKMAP rejects → direct listener lookup
selected at registration,
cgroup socket-release notification → bounded LRU cleanup with periodic
socket-diagnostics reclaim of released sockets, skipped while another network
namespace is in use or UDP socket diagnostics are unavailable,
connected TCP/UDP peer state → non-cloned `BPF_MAP_TYPE_SK_STORAGE` when the
kernel exposes socket-storage support, independently of socket release,
otherwise the cookie-keyed peer maps remain the compatibility path,
socket-release probe permission denial → the same bounded LRU cleanup, and
cgroup getpeername restoration → the original token-peer behavior when the
optional hook is unavailable,
cgroup multi-program → compatible legacy exclusive attachment, and a root hook
held by the Android 15+ netd pass-through placeholder → unflagged replacement
of that placeholder, restored on detach. Do not turn an optional fallback
failure into a silent feature claim; diagnostics must name the effective path.
In particular, the runtime cgroup diagnostics distinguish `link_create`,
`legacy_multi`, `legacy_exclusive`, `legacy_netd_replace`, and `mixed`
attachment paths, as well as the effective UDP cleanup, socket-storage, and
time-source modes.
The socket-release capability probe is deliberately multi-only: it must never
fall back to an unflagged attach that could replace an existing cgroup owner.
The ordinary cgroup hook attach may still use the legacy-exclusive fallback
after querying for an existing owner, but only for the interception backend
(which has no other fallback) and the self-bypass hooks in an exclusive process
cgroup. The only existing owner it replaces, and only for the interception
backend, is a pass-through recognized in `internal/core/cgroup_netd.go`: the lone owner of a
hook in single-program or override mode whose translated instructions reduce to
`r0 = 1; exit`. Names, BTF and pins vary across netd builds and are consulted
only when the kernel withholds the instructions. The replacement and the
restore use the hook's own flags, so the hook never leaves the mode netd's
restart path requires. The displaced program is kept open and put back by the
same code that detaches ours. Optional components, the self-bypass hooks
included, never replace an owner. Startup reclaim
of a stale takeover on a netd device swaps in netd's pin or an `sb_hook_allow`
pass-through rather than emptying the hook. Optional components that share a cgroup with the interception backend,
such as the process tracker on the cgroup v2 root, use
`attachCgroupProgramShared`: a single-program hook would make the kernel reject
the backend's own multi-program or link attachment on that hook. Startup
reclaim may detach the `sb_ebpf_*` programs of the backend's own cgroup slot, or
of every slot while it holds the cgroup lock exclusively, and `sb_proc_*`
programs only when one is the sole program of a hook not in multi-program mode;
keep the program name prefixes in `program_name.go` and the slot suffixes of
`cgroupKernelProgramName` in sync with that rule.

On kernels without `BPF_MAP_LOOKUP_AND_DELETE_ELEM`, userspace must not emulate
atomic consume with separate lookup and delete syscalls. It retains the bounded
entry and lets normal expiry or LRU cleanup reclaim it. Tests for this path must
prove that a concurrent replacement is not deleted accidentally.

TCP assignment consumption follows the same rule. Test concurrent publication,
SYN retransmission before and after consumption, network-generation changes,
and lookup-only reclamation. ACK/data must not recreate setup metadata; neither
consumption nor retransmission may remove its return route. TCP never deletes
the UDP listener mirror. The `tcp_assignment_consume` selection remains
unverified until a real command succeeds, misses, or selects the unsupported
fallback; ordinary read-only lookups do not verify it.
The pinned 5.10 guest must exercise the actual HASH lookup-only fallback; 6.6
and newer test guests must exercise atomic consumption. These CI expectations
do not replace runtime command detection.

These fallbacks are kernel-capability compatibility, not transitional API
compatibility. Keep them while supported Linux and Android kernels may select
different map, verifier, helper, or attachment paths. Remove compatibility
shorthands, old consumer-facing aliases, and superseded diagnostics fields in
the consumer and dashboard only after their migration is complete; do not
delete a native fallback merely because a newer kernel is used in CI.

## Lifecycle and concurrency review

Trace construction, successful start, partial start, reconcile, and close.
Every resource must have one owner and appear in reverse-order cleanup. Verify:

- interception is enabled only after listeners, maps, attachments, routes, and
  required sysctls are ready;
- a failed replacement preserves the last working state or reports why it was
  disabled;
- a non-nil owner returned with an error remains closeable and retained until
  cleanup succeeds;
- `Close` is idempotent and retries partial detach/restore failures;
- only positively owned qdiscs, filters, routes, rules, links, locks, and
  sysctls are removed;
- workers are cancellable and joined; timers do not create idle wakeups without
  a concrete unobservable state to check; and
- callbacks are never invoked while holding a lock they can re-enter.

Several runtimes may share an interface, a cgroup and a network namespace (see
the multi-instance section of [ARCHITECTURE.md](ARCHITECTURE.md)). For any new
kernel state that another instance could also create, verify:

- its name, handle or identifier is derived from a held instance slot, never a
  fixed constant shared by every instance;
- startup reclaims stale state only under the slot whose names it carries, and
  a reclaim must not depend on a numeric handle alone;
- a setting several runtimes depend on is restored by the last lease holder,
  not by the runtime that happened to change it;
- a read-then-claim sequence over shared state holds an instance mutex; and
- programs keep passing unselected traffic (`TC_ACT_UNSPEC`, `TCX_NEXT`, or
  `1` from a cgroup hook) so later instances on the same hook still see it.

Shared runtime notifications are delivered after releasing the runtime lock.
`PrepareBackend` is different: it is a synchronous factory inside the
reconciliation transaction and must not call back into the runtime.

Retired TC attachments/delivery links and shared packet-rewrite attachments use
bounded 16-entry cleanup queues. A failed cleanup is retried before new
resources are released; when failures persist, the oldest retained reference
is evicted at the bound instead of accumulating unbounded state.

## TC runtime diagnostics

Use `CgroupBackend.Diagnostics` for a coherent cgroup mechanism snapshot and
`runtime.SharedPacketRewriteRuntime.State` for shared owner state. These replace
duplicate convenience getters; they do not transfer resource ownership.

Cgroup recovery consumers pass release events to `runtime.UDPRecoveryScheduler`.
Keep the ring-buffer reader and NAT callbacks in the consumer. Test deadline
identity, kernel loss, userspace overflow, partial scans, failed scans and reader
fallback independently. Stop and join the scheduler before closing its backend.

`runtime.TCRuntime.TCDiagnostics` is a request-driven, value-only snapshot of
the effective TC socket-assignment runtime. It reports the actual TCX/clsact
attachment mode (including `mixed`), SOCKMAP versus direct listener lookup
(`mixed` when one listener family is found by port),
delivery interface and policy-routing values, active and retired resource
counts, priority, and whether the backend requires a rebuild. It does not
expose maps, programs, links, file descriptors, or netlink objects.

The snapshot does not scan maps, inspect every packet, or start a timer. Health
and reconciliation timestamps, network-generation state, and user-facing
status belong to the sing-box consumer, which owns the monitor and retry
scheduler. Keep packet pass/intercept counters out of the default path unless
they are already maintained by a cheap native per-CPU counter.

## Test layers

Keep each test tied to a current contract. Delete a test and its fixtures when
the production path it protects is removed, or when another test exercises the
same preconditions and assertions at the same layer. Do not retain tests merely
to prevent a deleted implementation from returning.

Conversely, rarity is not a reason to remove rollback, detach-failure,
resource-ownership, concurrency, verifier, ABI, or compatibility-fallback
tests. Prefer one table-driven family/framing/data-plane matrix to parallel
wrappers, and keep implementation-shape assertions only where the shape itself
is contractual, such as helper usage or C/Go ABI layout.

Tests that require root, network namespaces, real maps/programs, or kernel
attachment must use the `ebpf_integration` build tag. Ordinary unit tests should
not attempt a privileged operation and silently skip; this keeps the default
suite deterministic while the privileged CI remains authoritative for real
kernel behavior.

### Unit, race, vet, and generation

Run the ordinary Go commands above plus `make check`. Tests should cover the
smallest value-level policy/ABI rule and injected failure before relying on a
network namespace.

### Privileged real-kernel tests

On a disposable Linux host or VM with root privileges:

```sh
sudo env \
  "PATH=$PATH" \
  SING_EBPF_INTEGRATION=1 \
  go test -v -count=1 -race \
    -tags with_ebpf,ebpf_integration \
    ./...
```

Set `SING_EBPF_REQUIRE_TCX=1` only on a host where TCX is expected and should be
a hard requirement. The normal integration suite must also exercise `clsact`
fallback instead of treating TCX as universally available. TCX serves every TC
priority, so a test that needs the clsact path calls `forceTCClsact(t)` rather
than choosing a non-default priority.

The privileged matrix should cover all affected combinations:

- IPv4 and IPv6; TCP and UDP;
- local socket assignment and cgroup; shared socket assignment and packet rewrite;
- Ethernet and supported raw-IP framing where applicable;
- object-load and attach fallback selection;
- interface absence, recreation, role change, and ifindex reuse;
- several runtimes or backends on one interface, cgroup or namespace,
  including priority order, stale-slot reclaim and shared-setting restore;
- route/rule collision, partial startup, detach failure, and cleanup retry;
- fragmented packet pass behavior and pass/failure counters;
- UDP flow creation, reply restoration, timeout, release, queue pressure, and
  map-capacity behavior; and
- FakeIP-independent force-intercept prefixes and ICMP responder paths when
  changed.

### Real device and NIC tests

Android vendor behavior, netd coexistence, SELinux, cgroup delegation, raw-IP
rmnet framing, hotspot transitions, and power/wakeup behavior require a real
device. Packet rewrite and checksum changes additionally require the
[physical-NIC procedure](docs/checksum-offload.md); veth/virtio tests cannot expose
firmware offload defects.

Record the exact kernel, device, build fingerprint, configuration, selected
runtime paths, before/after diagnostics, and graceful cleanup. A probe result
alone is not an attachment or traffic test.

## Debugging evidence

For verifier failures, retain the complete verifier log and identify the exact
object/program variant. Before Linux 5.2 the verifier rejects a log buffer over
16 MiB with EINVAL and an empty log, so cilium/ebpf's growing log retry can
hide the real error, typically E2BIG from the 131072-instruction complexity
limit; the loader then repeats the load without a log to report it. Changes to
the shared packet-rewrite ingress program should be loaded on a 4.19 kernel,
which has the least verifier headroom. `TestSelectedObjectLoadProbeIntegration`
needs no kernel modules, so a statically linked test binary can run as the init
of a small initramfs under any distribution kernel image in QEMU.

Call a helper that changes packet data, such as `bpf_skb_pull_data`, before
parsing, and load the packet pointers again after it through a volatile read.
Verifiers before Linux 5.10 forget the bounds of a scalar spilled to the stack
across a helper call, so a parsed offset kept across the pull makes them walk
the rest of the program once per side of it. For runtime failures, collect:

- active attachment descriptions and effective mechanisms;
- first error and timestamp, recovery state, and retry deadline;
- map occupancy/capacity and relevant failure/pass counters before and after a
  controlled flow;
- routes, rules, links, qdiscs and filters owned by the test; and
- pstore/dmesg for any kernel fault.

Avoid adding packet-path logging or periodic full-map scans as diagnostics.
Prefer per-event/per-CPU counters and request-driven inspection.

## Consumer integration checklist

Before updating a consumer revision:

1. compare its `sing`, `netlink`, `x/sys`, `x/net`, and `netipx` versions with
   this branch;
2. review APIs and semantics used for socket controls, UDP OOB/batch I/O,
   process ownership, network updates, listener close/error behavior, and route
   metadata;
3. build the consumer with and without its eBPF tag;
4. run its adapter tests for configuration, listener/session ownership,
   diagnostics, and shutdown; and
5. verify the library commit is reachable before committing a consumer
   dependency update.

No textual conflict and a successful compile are not compatibility evidence.
Upstream implementations can change error, EOF, locking, caching, or lifecycle
semantics without changing a function signature.

## Documentation and release gate

For a documentation-only change, run `python3 .github/scripts/check-docs.py`
and `go test -tags with_ebpf -run '^Example' .` on Linux. The first command
checks local Markdown links and the BTF layout with `readelf`.

Update the relevant architecture, data-path, platform, diagnostic or development
reference when its contract changes. Keep README as the short entry point.
Consumer documentation owns application configuration and operational guidance;
implementation and adapter-maintenance details live here under `docs/`.
Design proposals must state that they are unimplemented and stay separate from
current capability claims. Keep user documentation translations synchronized.

Before publishing a library revision, require:

```text
go test -tags with_ebpf ./...
go test -race -tags with_ebpf ./...
go vet -tags with_ebpf ./...
make check
privileged real-kernel tests for affected paths
consumer builds with and without eBPF support
```

Keep implementation commits reviewable and independently revertible. A release
tag marks a tested compatibility point; it should not be created for every
commit.

## Compatibility CI and performance evidence

`Kernel compatibility` runs checksum-pinned Linux 4.19.325, 5.4.290, 5.10.240,
5.15.227, 6.1.194, 6.6.110, 6.12.121, 6.18.67 and 7.3.8 with vmtest 0.18.0.

- 4.19 is a restricted profile: cgroup and shared packet-rewrite TCP/UDP,
  including IPv4/IPv6 object loads, policy fixtures, real bidirectional traffic,
  original-destination lookup and teardown. The pinned 4.19.325 stable kernel
  backports cgroup UDP recvmsg hooks; both connected and unconnected UDP are
  required. Negative checks reject socket assignment, not UDP. This does not
  imply that every older 4.19 patch level or vendor kernel has the backport.
- 5.4 additionally requires cgroup UDP recovery tests and shared rewrite
  ICMP/clsact replacement. Both legacy
  profiles require packet-rewrite zero-checksum/partial-checksum delivery.
- 5.10/5.15/6.1/6.6 run the full namespace suite with optional TCX fallback.
- 6.12/6.18/7.3 run the full namespace suite and require the isolated delivery
  transaction to select the L2 netkit pair; the older profiles prove the veth
  fallback remains operational.

The 4.19/5.4 selections fail on skipped or empty test runs. The IPv4/IPv6 veth
round-trip fixture uses static neighbors to isolate token rewriting from ARP/NDP
policy. Host tests do not prove these guest jobs, OpenWrt firmware, physical NIC
offloads or Android vendor kernels passed; check their logs and device evidence.

The netkit guests compare native delivery with a shared Ethernet
`bpf_redirect_peer` trial. The trial moves frame validation from the primary
hook to private TCX ingress and keeps the native peer return hook. An actual
frame must cross the namespace boundary. Probe rejection and a failed return
hook attachment must both restore ordinary native delivery. The 6.18 and 7.3
guests also request 128 bytes of headroom, check both devices with RTM_GETLINK
and exercise a return program without the two compatibility adjustments.
These trials run only in integration tests. Attribute readback and guest
traffic cannot establish the headroom of every skb on a vendor driver.

For a local comparison, run the integration binaries in an isolated test
environment as in `.github/scripts/run-kernel-tests.sh`. Use
`SING_EBPF_TEST_NETKIT=native`, `peer` or `headroom` with
`SING_EBPF_SHARED_LATENCY=1`. Compare three interleaved rounds of IPv4 UDP
echo latency (64, 512 and 1200 bytes) and eight flows with one outstanding
datagram each (20,000 replies). The window test also checks the private
mirror is empty. `TestTCPrivateUDPMirrorFootprintIntegration` compares
4,096 new assignments with and without the mirror on the same kernel.
Compare entry counts separately from kernel-specific memory accounting.

Benchmark without concurrent compilation:
`go test -bench BenchmarkOOBBatchReceive -benchmem ./common/udpio` in sing-box,
and as root here:
`SING_EBPF_INTEGRATION=1 go test -tags with_ebpf,ebpf_integration ./internal/core -run '^$' -bench BenchmarkTCIngress`.

Keep benchmark results with the exact revisions, toolchain, workload and target
environment in release or measurement reports. One-off WSL microbenchmarks are
not a standing end-to-end latency or Android throughput guarantee.

### Selection and diagnostic contracts

The ordinary test suite includes injected TC object-load failures, direct-TGID
verification, per-family listener registration, observed batch-command support,
selection snapshot isolation, map semantics and recovery scheduling. Keep these
tests independent of root. Privileged object-selection matrices must additionally
load the representative objects; a mock loader is not verifier evidence.

For each change, record the preferred and effective mechanisms, attempted
fallbacks, exact toolchain/kernel and skipped cases. Preserve the restricted
4.19/5.4 profiles when adding fast-path tests. Do not delete a production
fallback until the corresponding cross-kernel and Android paths have evidence.

Compare benchmarks sequentially, using the same toolchain and workload with no
concurrent build. Record allocation and bytes/op as well as timings. UDP
scratch benchmarks do not measure end-to-end UDP throughput, queue latency or
physical-interface offloads. For those, use the same device and traffic matrix
for uplink/downlink, small packets, concurrency and bursts; include P50/P95/P99,
queue bytes, batch sizes, drops, CPU and memory high-water marks. Distinguish
SOCKMAP registration from actual SK_LOOKUP attachment, retain batch/per-key
comparisons, and report unavailable modes rather than treating them as zero.

### Handover and resource regression checks

The kernel matrix requires `TestTCReplyRouteHandover` on the socket assignment
profiles. The sing-box integration workflow also sends the first alternate
UDP reply after a network change with the janitor stopped. Keep both tests:
a successful map lookup alone cannot prove delivery.

`TestTCPreparationBudget` runs in a child with a temporarily reduced descriptor
limit. It checks failed preparation, overlap with a live backend and final
cleanup. Its FD counts include the process and the directory used for counting.
Map memory covers only maps reporting memlock. These figures exclude listeners,
attached links and the rest of the consumer process.

A manual run of Verify sing-ebpf records eight samples for TCP accept and
owner map hits and misses in the verifier artifact. Compare like-for-like
runs with benchstat. The lookup benchmark excludes hook execution and process
metadata resolution. Use the sing-box workflow for the latter and UDP ingress.

### Measuring UDP queues and reply sockets

Run the first command in sing-ebpf and the second in sing-box with the
matching library revision. Use the same benchmark fixtures on both sides
of a comparison.

```sh
go test -tags with_ebpf -run '^$' -bench '^BenchmarkDeadlinePoolAcquireHit$' -benchmem -count=8 ./runtime
go test -tags with_ebpf -run '^$' -bench '^Benchmark(TCReplyBatch|UDPNATBatchRead)$' -benchmem -count=8 ./protocol/ebpf
```

The pool benchmark borrows a cached value with an empty callback.
The reply benchmark checks bindings, groups replies by source and borrows
warm sockets. A discard writer excludes socket I/O. The read benchmark
enqueues and drains a batch on a reused connection. Compare allocations
per batch at the same packet and source counts. Include a single packet,
a full batch and replies from multiple sources.

Alternate baseline and candidate binaries on the same device. Check the
observed peer address or port to confirm interception. Record process CPU
per completed exchange, throughput, tail latency and loss independently of
the microbenchmarks. Collect CPU profiles, allocation deltas and traces in
separate runs. A post-run RSS sample cannot establish peak memory use.

For TC packet writes, inspect the loaded program with
`bpftool prog dump xlated`. Direct writes can insert a cloned-skb check and
a failure exit before the first policy decision. Exercise bypass traffic
as well as redirected packets. A faster program test on an uncloned packet
does not establish equivalent behavior on cloned packets.

### Measuring the socket assignment path

Run `BenchmarkTCIngress` in a private network namespace. New flows use unique
source ports in bounded batches and reset the maps outside the timed region.
A SYN retry keeps its original assignment. ACK and data runs remove the setup
record first. Use `kernel-ns/op` to compare the same workload across builds.
The single-run syscall cost for new tuples makes Go wall times incomparable
with in-kernel repeats. `TestTCObjectCallSites` counts static helper sites in
the generated ELF, including mutually exclusive branches. Verifier work and
translated size are separate metrics.

Set `SING_EBPF_SHARED_TRANSPORT=1` and run
`TestTCSharedTransportIntegration` with the same native and peer settings
as above. Each IPv4 or IPv6 fixture registers only its enabled family. TCP
timings separate client dial, accept after dial, assignment consumption with
return pinning, and total time to the first echoed byte. They include Go and
kernel scheduling. The fixture also verifies a 32 MiB transfer each way.

One-way UDP uses 1, 8, 32 and 128 flows, with up to 32 outstanding datagrams
in total. Sender credits stay in-process. Each size and direction requires
16,384 distinct deliveries and checks the receiving endpoint and payload.
Latency includes queuing until the receiving application reads the packet.
CPU ticks and context switches cover the entire guest and can be noisy.
Compare repeated runs on the same guest and check both protocols before
changing the default delivery path.

For the Netkit transport comparison, rotate four modes over five rounds.
`native` uses the primary hook. `gate` moves validation to private TCX
ingress but still redirects both protocols normally. `udp_peer` changes
only UDP to peer delivery. `peer` sends both protocols over the peer path.
The last three require the same successful peer probe. The probe result
describes the pair, while the test classifier determines the protocols.
The untimed IPv4 test counts primary transmissions before and after TCP
setup to distinguish ordinary forwarding from peer delivery. The two
additional classifiers can also be compared on veth with
`SING_EBPF_TEST_SHARED_REDIRECT=gate` or `udp_peer`. There is no production
configuration switch.
