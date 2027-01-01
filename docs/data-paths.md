# Data paths

This reference describes mechanisms. Application policy is supplied through the
[decision model](../DECISION_MODEL.md); resource ownership is defined in
[Architecture](../ARCHITECTURE.md).

## Scope combinations

The library has three mechanisms and four scope paths:

| Local | Shared | Delivery |
| --- | --- | --- |
| cgroup | packet rewrite | Socket-address redirection and independent Ethernet rewrite; no assignment namespace |
| cgroup | socket assignment | Cgroup redirection and an independent shared assignment namespace |
| socket assignment | packet rewrite | Local assignment namespace and independent shared rewrite |
| socket assignment | socket assignment | One assignment engine and namespace, with separate scope policies |

Either scope may run alone. TCP/UDP and per-scope IPv6 enablement must not leak
between disabled and enabled paths. Optional cgroup hooks for self-bypass or
process tracking do not turn TC interception into a cgroup data plane.

## Policy updates

The caller supplies final actions. Each backend owns its compiled prefix
slices. Destination pass updates accept up to 65,536 canonical prefixes
per address family. Match `ErrPolicyCapacity` with `errors.Is` for a
capacity failure. An explicit policy must never be truncated.

The backend compares sorted prefixes while holding the backend lock. It
skips unchanged writes only with usable state and matching control flags.
Normally it inserts new keys before deleting obsolete ones. If the union
exceeds the map limit, it first frees the minimum number of old keys that
do not overlap any new prefix. If that cannot preserve common coverage,
the transition fails before changing that family. Updates are incremental.
Packets may observe intermediate results. Existing flow decisions may
outlive a successful update.

On failure, undo late deletions, additions and early deletions in reverse
phase order. IPv4 failure also restores IPv6. If control publication fails,
restore the prior maps and flags. A failed rollback invalidates the backend.
Check `RequiresRebuild` before retrying on another snapshot.

Port policies are loaded into fresh hash maps. Tables with up to two keys
use individual writes. Larger tables use bounded batches when supported,
with a separate capability result from UID and CIDR tries. A failed load
closes the unpublished backend.

## Cgroup redirection

Connect and UDP sendmsg/recvmsg programs attach to a selected cgroup v2 subtree.
Selected destinations become token addresses in consumer-supplied redirect
prefixes. The original destination is stored by token. TCP metadata is consumed
after accept; UDP retains bounded session state, and recvmsg restores the
original peer when the listener replies from the token address.

`CgroupConfig.FilterNetns` optionally limits redirects to sockets in the
network namespace identified by `NetnsCookie`. A zero cookie is resolved from
a temporary socket in the caller's current namespace; integrations that own
listeners should pass `SO_NETNS_COOKIE` read from those listener sockets.
Enabling the filter requires both that socket option and
`bpf_get_netns_cookie` for cgroup socket-address programs. The helper guard is
specialized into each selected program at load time, before any map access or
address rewrite. Unsupported kernels fail preparation; the library does not
silently widen interception scope. The option is disabled by default, so
unfiltered objects do not require the helper.

`CgroupConfig.BypassMarks` optionally bypasses local sockets whose `SO_MARK`
matches a configured `(mark, mask)` pair. This uses `bpf_getsockopt` and is
checked before action policy; it is disabled when no rules are supplied.
Preparation verifies the selected connect/sendmsg hooks and reads back a
marked probe socket. Generic helper support alone is insufficient: upstream
Linux 5.10 cannot retrieve `SO_MARK`. Unsupported configurations fail before
the interception backend is prepared; configurations without marks retain
their existing kernel requirements.

The TCP token map is an LRU map so abandoned attempts cannot permanently exhaust
it. UDP uses socket-release cleanup when the optional hook is available and a
bounded LRU variant otherwise. In the LRU variant, the recovery scheduler's
periodic pass reclaims UDP redirect and token state whose socket cookie is no
longer reported by `NETLINK_SOCK_DIAG`, so state of released sockets does not
wait for eviction. Both maps share a per-call scan budget and completed phases
remain paused until the other map finishes. Pressure samples require both
phases to complete. Candidates are deduplicated by listener key and socket
cookie within each call. A two-second deadline bounds socket diagnostics;
interrupted, overflowing or malformed dumps never establish socket absence.
The map scan precedes the socket dump and every deletion
rechecks the owning cookie; a socket created during the pass is therefore
retained. Reclaimed original destinations enter the recovery map, as socket
release would. A completed traversal also projects redirect and token map
occupancy at the fallback interval from the remaining entries and the reclaim
rate; at 70% the pass repeats every second instead, until three projections stay
at or below 50%. A skipped pass retains the last pressure observation but does
not schedule pressure retries. Repeated skips back off from the fallback
interval to at most five minutes before accessing maps or procfs again; a
successful pass resets the backoff. Recovery-cache expiry continues separately.
The socket dump covers only the backend's network namespace: a
pass is skipped and reported as `foreign_network_namespace` while any process
uses another one. Namespaces referenced only by a file descriptor or bind mount
are not detected. A kernel without UDP socket diagnostics
(`CONFIG_INET_UDP_DIAG`) reports `socket_diag_unavailable` and keeps the plain
LRU behaviour. Connected peer state uses non-cloned socket
storage when the map type and helper are available, independently of release
support, because the kernel frees it with the socket. Otherwise it uses
cookie-keyed peer maps. Coarse-time objects retain a precise-time fallback.

Integrations can request UDP destroy notifications with
`UDPRecoverySchedule.EnableDestroyNotifications`. Actual event delivery must
pass verification. Positive cookie evidence reclaims indexed state without a
process namespace scan, including while liveness reconciliation is blocked.
Probe or reader failure retains scanning; the release-ring path takes priority.
Notifications cover their subscribed namespace and may be lost, so unindexed
state and missed events still need the watchdog. See
[UDP reclaim measurements](design/udp-reclaim-measurements.md) for costs.

Optional getpeername hooks restore the original peer of connected sockets. If
their load or attachment is rejected, interception remains available with the
token-peer behavior reported as a fallback.

### Redirect routes

Redirect prefixes must not conflict with existing addresses or routes.
`LocalRouteSet` owns only the local routes it creates. An interface-bound socket
can skip a loopback-only local route, so `ReconcileInterfaceRoutes` also installs
each prefix on up, addressed interfaces of the appropriate family. The preferred
source is that interface's address. An IPv4 loopback route is installed first
for unbound sockets. Owned routes use protocol 83. Consumers reconcile them on
interface and address changes.

At most 64 interfaces get a route per prefix, so a PPPoE concentrator or a
container host does not grow the local table by a route for each session or
network. Beyond that the interface public destinations leave through comes
first, then physical interfaces, then PPP and tunnels, then bridges, veth and
the like. A socket bound to an interface left out is routed as if the prefix had
no interface routes. An equal route someone else installed is used as it is and
never replaced or removed.

Reconciliation has the kernel select the owned routes (Linux 4.20), so its cost
does not depend on the size of the routing tables, and it changes nothing on the
word of a listing the kernel reports as interrupted.

### Existing hook owners

Multi-program attachment is preferred. Legacy exclusive attachment is attempted
only on compatible errors and after ownership checks. Optional release probes
use multi-program attachment only; they never replace an existing program.

The interception backend recognizes a narrow pass-through exception for a lone
single-program or override owner whose translated instructions reduce to
`r0 = 1; exit`. Names and pins are not positive evidence when instructions are
readable. If instructions are withheld, only verified netd pin identity is
accepted. Replacement preserves the hook's flags and retains the displaced
program for restoration. Diagnostics call this `legacy_netd_replace`.
Accounting or policy programs, including netd socket-release programs, remain
untouched. Other occupied hooks fail with `ErrCgroupHookOccupied`.

Startup reclaim requires positive ownership and instance-slot coordination.
On a netd device a stale single-program takeover is replaced with netd's pinned
program or an equivalent `sb_hook_allow`, rather than leaving a hook whose mode
would break netd's next attach. A foreign single-program root owner can block
descendant hooks too; selecting a child cgroup does not guarantee a solution.

## Socket assignment

Local traffic is selected at the default interface's TC egress hook. Forwarded
traffic is excluded using ingress-interface metadata. Shared traffic is selected
at configured ingress interfaces. Both cross an owned delivery link into a
private network namespace, where transparent listeners receive the original
TCP/UDP IP addresses and ports.

`TCConfig.BypassMarks` matches `skb->mark` on local egress and bypasses before
packet parsing or action policy. It does not apply to shared ingress traffic.
`TCConfig.FilterNetns` can restrict local egress to sockets whose namespace
cookie matches the configured listener namespace. The guard uses the originating
socket (`skb->sk`), not the private delivery namespace, and is inserted only
when requested. It requires `bpf_get_netns_cookie` for TC classifiers and
`SO_NETNS_COOKIE`; unsupported kernels fail preparation rather than widening
the selected scope.

### Namespace and delivery

Create `runtime.NewTCNamespace` before listeners, use its `Path()` for listener
and transparent reply sockets, and pass it to `NewTCRuntime`. Outbound dialing
remains in the host namespace. Bind isolated UDP listeners to `127.0.0.1`/`::1`
and TCP listeners to wildcard addresses. This prevents an original remote UDP
port equal to the listener port from colliding with listener lookup.

The namespace is caller-owned and must outlive the runtime and its sockets.
No named namespace mount, holder process or host NAT change is needed. A
namespace is mandatory; there is no silent host-listener fallback.
The namespace keeps no TIME_WAIT state (`tcp_max_tw_buckets=0`): its
transparent listeners close first whenever the remote server does, and a
client reusing such a tuple would otherwise have its SYN assigned to a
TIME_WAIT socket the kernel cannot hand to a listener on another port.

The delivery transaction first attempts L2 netkit, available upstream since
Linux 6.7 with `CONFIG_NETKIT`. A rejected create or subsequent setup operation
rolls back the candidate and retries with veth. Diagnostics identify the actual
link and hook separately. Netkit first attempts native primary/peer hooks,
loading the existing packet logic with the corresponding expected attach types.
Both links attach through the host end: primary delivers to the private peer,
peer handles replies. Native transmit cannot assign a peer-namespace socket.
It requires every enabled listener in SOCKMAP and a private-netns SK_LOOKUP
link; unsupported listeners retain TCX/clsact delivery. A rejected load or attachment closes the partial links
and programs before trying TCX ingress, then clsact ingress. Veth uses the same
TCX/clsact fallback. A failed setup of that chain rolls back the pair before
trying veth. Link selection alone is not evidence of a measured performance gain.

For shared Ethernet ingress on veth, the runtime probes the SCHED_CLS
`bpf_redirect_peer` helper and loads a dedicated classifier. Before publishing
each new pair it sends an experimental Ethernet frame from the private end.
A temporary host ingress program reflects it to the private peer. The probe
must receive the frame on private ingress and detach the temporary hook.
A failed probe or rejected classifier keeps `bpf_redirect`. A failed detach
aborts setup so the pair can be cleaned up safely.

The peer helper skips the host veth transmit path. The private ingress hook
still runs. The control map stores the verified choice in the high bit of the
positive delivery ifindex so switching pairs cannot apply it to a different
target. Local egress, raw-IP and VLAN traffic retain ordinary redirect, as do
netkit pairs, whose native primary hook must see transmitted packets.
The kernel resolves the peer after the classifier returns. There is no retry
of an individual packet after that point.

The host end takes no part in the host's routing. It is up but kept dormant (RFC
2863 link mode), so it never reports `IFF_RUNNING`: IPv6 address configuration
does not start on it, and DHCP clients and network managers, which wait for a
carrier, leave it alone. Before that, the kernel gave it `fe80::/64` and
`ff00::/8` routes, and a client that manages every interface could give it a
`169.254.0.0/16` address and a default route, which sent the host's traffic into
the private namespace. Redirect helpers and the drivers do not look at the link
mode. Repair removes any address or route found on the link, and
`IsTCDeliveryInterface` lets consumers that follow the default interface skip it.

Veth ends get explicit locally administered MAC addresses. If udev manages the
host namespace, setup waits up to three seconds for host-end processing before
configuring neighbors and sysctls. Health checks detect changed peer addresses
and repair the programmed delivery identity. Netkit supplies its L2 addresses.

External Ethernet and raw-IP program variants follow netlink framing. L3 links
receive the necessary Ethernet header before internal delivery. Shared packet
rewrite does not use these raw-IP variants. Source MAC policy requires actual
Ethernet framing; an unavailable MAC is not replaced by a synthetic identity.

### Listener lookup

TCP first looks for an established socket using the original tuple, then falls
back to the registered listener. SOCKMAP is preferred when map creation,
representative object load and listener registration succeed. Rejected listeners,
including MPTCP listeners, use direct port lookup for the affected family.
Fallback objects do not reference unsupported SOCKMAP facilities.

UDP may attach an optional SK_LOOKUP program to the private namespace. It handles
only tuples published by TC; unrelated UDP and reply sockets keep normal lookup.
Object loading alone is insufficient: listener registration and namespace-link
attachment must succeed. Otherwise TC retains SOCKMAP or direct UDP lookup.
Direct TC lookup substitutes the internal listener endpoint for lookup without
changing the delivered packet tuple.

Native netkit uses a separate private-entry lookup object. Its frozen gate
contains the private peer ifindex and network generation. The primary hook
accepts only frames the selecting programs marked, whether or not their
assignment is published yet; the namespace hook requires that ingress and the
current generation before choosing a TCP or UDP listener. This replaces the
UDP five-tuple HASH lookup with a single-entry ARRAY lookup. A network handover revokes the old gate and creates
a new pair, preventing queued packets on a retired entry from matching a new
generation. `TCRuntime.SetNetworkGeneration` coordinates that replacement;
direct backend changes are detected by the health check. Legacy TC delivery
retains its tuple/generation validation and direct-listener fallbacks.

With the private gate attached, new UDP assignments skip publication to
`sb_tc_udplook`. The assignment records whether it owns a mirror entry. If
delivery falls back to tuple lookup, existing assignments without a mirror
use TC listener lookup until the tuple is published again. Conversely, a
mirrored assignment keeps its mirror until replacement or retirement. Cleanup
uses the record's publication mode even if the active delivery hook has changed.
The non-preallocated mirror map stays available for fallback.

### Assignment and return state

`sb_tc_assign` is setup metadata; `sb_tc_return` is a separate bounded HASH for
return routing. TCP SYN packets publish assignment metadata. Established
ACK/data refresh return state without recreating consumed setup metadata.

`AcceptTCP` reads the assignment and retains its return route under one
network generation. The two map operations are separate. On failure close
the connection, including when `ErrTCReturnRoute` reports a failed retain.
Release a successful handle exactly once after the last write.

Use `LookupUDPAssignment` for datagrams. Only a new or changed binding needs
`AcquireUDPReturnRoute`, with the network generation from that assignment.
Use `AcquireReplyRoute` for an alternate source. Release each handle once and
call `ReleaseUDPAssignmentIfMatch` with the original publication at close.

TCP accept uses atomic `LOOKUP_AND_DELETE` when the actual map command supports
it. Unsupported commands select lookup-only retention for bounded maintenance;
separate lookup and delete must not emulate atomic consumption. TCP consumption
does not delete the UDP mirror or the return route. SYN retransmission,
concurrent publication and network-generation changes have separate tests.
`tcp_assignment_consume` is verified only by a real operation.

Closing a consumer session releases its UDP assignment instead of deleting
it. The record stays readable for datagrams delivered before the close, and
its release mark makes the next packet of the tuple republish it under a new
generation; maintenance reclaims a record that stays released for two seconds,
or for 1.25 once a quarter of the map waits for that. Released records queue in
release order, so short flows are reclaimed as fast as they end and not only
when the bounded map scan reaches them. Where the kernel has an atomic lookup
and delete for hash maps (5.14), a record is taken out and put back if a packet
used or replaced it meanwhile; older kernels fence it with a claim first. A
consumer looking up a record waits briefly for one still being published.
A deletion at close lost a reopening session's first datagram, and the
kernel's one-second activity coalescing cannot reveal such a packet to a
delayed delete. Packets that find a userspace retirement claim, a sibling CPU
publishing the same socket's tuple, or a retiring return route are delivered
rather than dropped: neither the TC listener lookup nor netkit's private lookup
depends on the UDP mirror, and a retiring route is replaced by a new incarnation that the reclaimer's
generation recheck leaves alone. Steady UDP packets consult the claim map only
when they refresh the activity stamp, at most once per second per flow.

Consumers retain generation-bearing return handles for live sessions and UDP
reply aliases. Return keys use the interface slot for the network generation.
The actual interface stays in the value. After a handover the same tuple can
publish a new route while the old generation drains, even on kernels without
atomic map consumption. Both entries count toward the same capacity until
the old route is reclaimed. Fragment keys still use the fragment ID.
Maintenance skips referenced records and reclaims idle orphans.
Releasing the last handle retains an activity grace for FIN/ACK and in-flight
replies. Full capacity rejects new admission instead of evicting live routes.
Publication failures, competing owners and missing routes have separate counters.

Replies return through the host delivery ingress hook to the original interface:
ingress for local clients, egress for shared clients, outside host NAT. The
private reply route uses the minimum selected-interface MTU. Its IP stack
segments TCP and fragments UDP when the consumer permits it. A bounded,
short-lived `sb_tc_rfrag` LRU cache carries the return path to later fragments
for up to two seconds. Missing or expired fragment routes drop the fragment and
increment their own failure classes; they do not evict active return routes.

### Policy routing

Local bypass matching reads the original packet mark before selection.
On isolated delivery, the classifier assigns the entire `skb->mark` to the
runtime routing mark. The private routing rule matches the allocated bit
using a mask. The return classifier clears the mark before redirecting.
Do not rely on other mark bits surviving this path. This is separate from
socket self-bypass. Dedicated IPv4/IPv6 rules select local routes in a private table.
Two `/1` routes per family avoid Android kernels rejecting a local `/0` route.

Routing slots coordinate mark, table and rule-priority allocation. Setup rejects
unrelated state referencing the selected table. Routes/rules precede control-map
enablement and are removed only after interception and attachments are disabled.

## Shared packet rewrite

Ethernet ingress rewrites selected client packets to consumer-owned token
listeners; egress restores reply addresses, ports and checksums. It uses its
own flow state, local routes and `route_localnet` leases, independently of a
local cgroup or socket-assignment path. `SharedPacketRewriteRuntime` exclusively
owns its backend; consumers borrow it for flow and policy operations, not close
ownership. Backend creation may wait until an eligible interface exists.

The consumer looks up the original client and destination using the
token before handing traffic to a session. Keep the reply binding alive
until its owner retires it. A new flow can reuse a tuple, so release the
old generation by its handle rather than deleting the current tuple.
On interface replacement, discard stale bindings in the consumer purge
callback. Compare rewrite errors, token admission failures and interface
reconciliation failures separately. A missing lookup alone cannot tell
whether a flow expired or publication failed.

## Self-bypass and process tracking

`NewSelfBypass` is lazy: construction alone creates no kernel map. Preparation,
attachment or registration initializes required state and reports failures.

The local cgroup data plane first attempts a direct-TGID object. It identifies
the owner process without per-socket publication. Rejected representative loads
select the cookie-compatible object, which does not reference that helper.

For local TC, socket storage is an optional visibility path. Cgroup socket-create
or address hooks publish a self flag and retain a cookie-hash shadow. The actual
TC storage object must load before storage is selected. A socket without usable
storage falls back to the cookie shadow. Userspace can register storage through
a live FD; failed storage publication likewise falls back to cookies.

Decision, producer, visibility, cleanup, reclaim and attachment are independent
diagnostic dimensions. Dedicated-cgroup producers use TGID filtering; address
hooks and userspace controls remain fallback producers. Cleanup may use socket
storage lifetime, socket-release hooks or explicit userspace unregister.
`proc_fd_reclaim` is bounded map-full recovery, not a per-packet scan or a
substitute for ordinary socket cleanup. Registration tokens bind fallback-cookie
cleanup to the socket actually published. Never evict arbitrary live self
entries to recover capacity: doing so can reintercept the consumer's traffic.

Use `SocketRegistry` and the socket lifecycle helpers for registration and
cleanup. Capture cleanup while the FD is live. Consumers retain failed-dial,
parallel-dial, lazy/TFO and external-listener ownership semantics.

The optional process tracker records cookie/PID/UID through root-cgroup address
hooks. The kernel records a TGID in the initial PID namespace. In a known
nested PID namespace, `LookupOwner` returns a zero process ID and retains the
UID. Consumers that need a path must resolve the socket in their own namespace.
The tracker accepts final UID actions. Its release hook cleans owner and policy
metadata, including application sockets outside a narrower self-bypass cgroup.
Without release coverage, owner lookup remains bounded by LRU. Shared socket
metadata is a non-evicting HASH; it is not an LRU cache. CIDR bypass does not
populate self-bypass state. Publication counters distinguish owner and policy
metadata failures. Process hooks are multi-only and never displace foreign owners.

## Multiple instances

Up to 16 instance slots coordinate each interface, cgroup and routing namespace.
Abstract Unix sockets hold slots for the owner's lifetime. Names and handles
encode slots; stale cleanup is permitted only with the corresponding ownership
proof. Cross-namespace cgroup lock holders prevent unsafe reclaim.

TCX uses every configured TC priority, with a bound `sb_tcx_prio` map and
revision-checked ordering among library programs. If ordering cannot be read or
TCX is rejected, owned clsact filters retain numeric priority semantics. Equal
priorities have unspecified relative order. Programs pass unselected traffic
to later owners. Shared `route_localnet` is restored by the last lease holder.

Cgroup backends retain their own listeners and redirect prefixes. Token markers
prevent another library backend from redirecting an already redirected socket.
Single-program kernels may still admit only one backend. Share one `SelfBypass`
across runtimes in a process, and coordinate cross-process ownership policy.
Do not combine older single-instance rewrite builds with lease-aware builds on
the same interface: the older build cannot participate in sysctl leases.

## Reconciliation and shutdown

Consumers feed interface/default-route events into reconciliation. The runtime
compares name, ifindex, framing, role and attachment identity and checks owned
delivery state, routes and sysctls. A low-frequency drift check is still needed
for changes without notifications; event-driven does not mean watchdog-free.

Missing shared interfaces can attach later. A shared interface that becomes the
default upstream is excluded unless the consumer explicitly permits that
topology. The last local attachment can remain while no replacement default
interface is available. Network transitions coordinate control enablement,
generation, attachments, host policy and consumer invalidation callbacks.
Failed updates attempt to restore the last working state.

Retired TC and shared-rewrite resources use bounded cleanup queues. Preserve
non-nil owners returned with startup errors until cleanup succeeds. Stop
callbacks and workers and close consumer sockets/sessions as required by their
owner, then release runtime resources and finally the caller-owned namespace.
The runtime disables interception before detaching, removing routes/restoring
sysctls and closing programs/maps. Cleanup must not remove foreign resources.

## Fragments

External IPv4 fragments and non-atomic IPv6 fragments bypass packet interception;
IPv6 atomic fragments continue parsing. Reply-fragment routing in the private
namespace does not imply input-fragment interception. The separate
[design proposal](design/fragment-interception.md) is not an implemented feature.

Ethernet parsing accepts at most two VLAN headers. IPv6 parsing traverses at
most four supported hop-by-hop, routing, destination-options or authentication
headers before reaching transport. DHCP/DHCPv6 service traffic bypasses packet
interception. These gates are distinct from consumer-selected port policy.
