# sing-box integration

This reference describes the sing-box adapter maintained in the companion
repository. It is consumer-specific guidance, not an additional dependency or
configuration API in sing-ebpf. Bare adapter filenames are relative to `protocol/ebpf/` in sing-box.
Paths beginning with a directory name start at the sing-box root. User options are documented in the
[eBPF inbound guide](https://github.com/CHIZI-0618/sing-box.sagernet.org/blob/main/content/docs/configuration/inbound/ebpf.mdx).

## Ownership

- `config.go` validates options and builds the data-plane plan. The plan is
  fixed for the inbound lifetime; changing attachments does not change it.
- `lifecycle_*.go` constructs listeners and connects the selected runtimes.
  `interface_*.go` translates network-manager events into reconciliation.
- sing-ebpf owns programs, maps, attachment mechanisms, kernel compatibility,
  routing resources and the TC/shared worker in `runtime.FlowMaintenance`. Its runtime snapshots
  describe effective resources without exposing kernel handles.
- sing-box owns DNS/FakeIP integration, rule-set and package policy translation,
  listener metadata, routing, NAT sessions, application logs and API encoding.

Local cgroup/socket assignment and shared packet rewrite/socket assignment
remain independent choices. A lifecycle helper must not require an unrelated
data plane or change the meaning of a user's configuration.

## UDP state

`udp_session_registry.go` provides sharded lookup and generation ownership for
both client tables. The payloads remain separate: cgroup/TC bindings and shared
rewrite flows have different return handles and cleanup obligations.

Acquire a registry shard before a payload lock. Generation claiming, payload
transfer and retirement are serialized by the shard. An old NAT close callback
may retire its own payload but must not remove a replacement generation. Keep
redirect reference updates within that ownership boundary; perform backend
cleanup after collecting the retired handles.

`cgroup_recovery.go` connects the application release reader to sing-ebpf's
`runtime.UDPRecoveryScheduler`. The scheduler owns recovery deadlines, loss
follow-up and bounded scan continuation. NAT notifications remain here. Stop
the reader and join the scheduler before closing the cgroup backend.

`udp_nat.go` implements sing's `canceler.PacketConn` contract: `Timeout` returns
the configured idle interval, and `SetTimeout` updates that interval. Uplink
activity and successful single or batched replies refresh the same cache entry
and LRU position. Batch writers must retain this wrapper. The cleanup heap checks
the cache's current deadline when due; packet writes do not reschedule the heap.
Cache renewal uses the expected connection value so a late write cannot renew a
replacement generation. Session creation counts exclude lifetime updates.

Reply writers classify errors only after a datagram send. `EMSGSIZE` drops the
oversized datagram; `ENOBUFS` and `ENOMEM` drop the datagram under pressure.
`EAGAIN` stays with Go's network poller. A batch keeps its unsent suffix across
poll waits and continues after a packet-local failure without replaying its
successful prefix. Buffer ownership follows sing's `PacketWriter` and
`PacketBatchWriter` contracts, including on errors.

`udpio.DatagramWriteDrops` carries explicit packet-loss counts back to the NAT
wrapper. Only that report is recoverable; setup errors and fatal siblings in a
joined error still terminate the session. A wholly dropped batch does not renew
the idle deadline. sing's existing copier, counters and timeout selection remain
in use; no fork or dependency change is required.

TC replies retain UDP_SEGMENT grouping equivalent to sing's batch writer.
The local sender is needed because that writer's public API does not return
partial progress. A successful GSO prefix is translated to its original
datagram count; unsupported offload falls back to sendmmsg. Congestion or a
too-large GSO message retries only its unsent datagrams without disabling
offload for future batches. OOB replies retain their packet-info controls.

External fragment interception is a separate design described in
[the fragment interception proposal](../design/fragment-interception.md). It is not enabled by these changes.

## Diagnostics

The current wire contract is **schema 41**. Check the producer and both
consumers together when changing it. Follow the
[compatibility policy](../../DEVELOPING.md#compatibility-policy) during upstream
syncs. Self-bypass rejection history lives in `selections["self.self_bypass"]`.
Use the four classified TC return counters to calculate totals on demand.

| Component | Source of truth | Compatibility check |
| --- | --- | --- |
| sing-box | `adapter/ebpf.go`, `daemon/started_service.proto` (RPC), `daemon/ebpf_diagnostics.proto` (messages) | `daemon/started_service_ebpf.go` maps snapshots to protobuf. `cmd/sing-box/cmd_api_ebpf.go` emits protobuf JSON including zero values. |
| Dashboard | `src/api/ebpf.ts`, vendored eBPF descriptors | Run `pnpm exec python3 scripts/check-ebpf.py ../sing-box`. Use `pnpm generate:dev` to sync the diagnostics file. Edit a changed RPC explicitly, preserving unrelated services. |
| inbound-bench | `internal/subject/singbox/diagnostics.go` and its test fixtures | Run `./scripts/check-ebpf-contract.sh ../sing-box`. Review fixture changes from `--update` before accepting a new schema. |

`requested` and
`probed` describe a candidate; only `verified` with a nonempty `selected`
identifies a working backend. An object load does not prove that an optional
SK_LOOKUP attachment succeeded. Removed protobuf field numbers are reserved.
Update the server and dashboard together when changing the wire contract.
Unknown or missing measurements must not be displayed as healthy zeroes,
disabled features or successful recovery.

Selection keys are scoped by owner: `self.`, `cgroup.`, `tc.` and
`shared_rewrite.`. Attachments carry their own TCX/clsact and framing evidence.
The library records only attempted runtime fallbacks, not failed preliminary
probes. Consumers must not reconstruct the active backend from those probes,
kernel versions or map names.

Map metadata supplies purpose, lifecycle, observability and pressure thresholds.
`non_observable` is neutral, not degraded. The dashboard consumes the owner's
pressure classification instead of calculating health from occupancy alone.
Recovery reports kernel event drops, userspace queue overflows, pending-deadline
overflows, reader failures and sweep outcomes independently.
While the release observer is active, `diagnostics_snapshot.go` samples
kernel ring loss directly for each request. A failed read makes
`recovery.cgroupRingbufDropsKnown` false. Never substitute the scheduler's
cached watchdog sample (`KernelEventDropsKnown`) for this reading.

The report includes cgroup reclaim backend and reconciliation interval, cumulative
process namespace checks, socket dump attempts, collected cookies and elapsed
namespace/dump time. These are cached maintenance counters, not disk I/O or
packet latency measurements. Netlink destroy loss incidents, queue overflows
and reader failures remain separate from release-ring losses. A fallback reason
is selection history, not a current failure. sing-box requests the optional
destroy observer for compatibility cleanup. Real IPv4/IPv6 event delivery must
pass verification; probe or reader failure retains socket-diagnostic scanning.
The release-ring path takes priority and does not open another observer. See
the [measurement report](../design/udp-reclaim-measurements.md) for costs and
remaining coverage limits.

UDP NAT admission has hard limits of 208 KiB per session and 32 MiB per
service. `queueByteCapacity` reports the current backlog admission threshold
per service, summed across independent services. Memory pressure reduces
it from 32 MiB to 16 MiB at warning and zero at critical. This limits appends
to nonempty queues. An empty queue may accept one packet within both hard
limits. Existing bytes remain readable, even above the new threshold.
`queueDepth` counts packets. Compare
`queueDrops` across samples from the same instance.

Lightweight snapshots must not enumerate maps. Deep inspection is cancellable,
uses owned resource IDs and reports collection failures separately from empty
state. Keep packet-path diagnostics free of scans and logs.

## Borrowed sockets and packet readers

| Acquisition | Ownership and failure handling |
| --- | --- |
| Bound listener | Publish with `RegisterListener` or `RegisterPacketConnCleanup` only after bind. Capture the exact token and share its idempotent cleanup with the final transport via `WrapPacketConnCleanup`. Unregister before closing the FD. |
| Outbound dial | Register before connect. Roll back failed attempts. Retain the winning socket through parallel and lazy/TFO paths. Preserve half-close, raw access where available and batch I/O. |
| External `OpenUDP` | `common/dialer/ebpf_self_bypass_linux.go` rolls failed attempts back before interface retry. Success transfers socket lifetime to the external transport without a synchronous close callback. Cleanup depends on the selected backend. Bounded map-full reclaim is a last resort. |
| Reply socket | `udp_reply_socket_pool.go` uses `runtime.DeadlinePool` leases independently of NAT deadlines. Release each lease, quiesce users, then stop the sweeper and close the pool. |

The network manager owns unclaimed self-bypass state. The inbound assumes
cleanup after claiming it. A borrowed listener never closes the registry.
See `TestOpenUDPRollsBackFailedBind` and `TestPacketCleanupUsesRegistrationToken`
in the respective repositories.

`protocol/dns/packet_session.go` reuses a connection's idle timeout only
when that same connection supports cancellable reads and a suitable timeout.
Keep one reader, let writers update activity, and retain the waiter/canceler
fallback. Unwrapping to find a reader could skip accounting or cancellation.
`common/udpio` owns OOB batching. Keep per-packet destination metadata and
buffer ownership through the first queued datagram, sniffing and replies.

## Verification

Run the package and daemon tests with `with_ebpf`, including race checks for
session handover, cleanup and recovery. Also test daemon/dialer builds without
the tag and cross-build Android. For runtime changes, run sing-ebpf's privileged
integration tests and retain Android device coverage for vendor-specific hooks.

With a sibling checkout of each consumer, start with these unprivileged
checks from the sing-box root:

```sh
GOWORK=off go test -tags with_ebpf ./protocol/ebpf ./protocol/dns ./common/dialer ./common/listener ./common/udpio ./daemon
GOWORK=off go test ./common/dialer ./daemon
```

After changing the protobuf schema, regenerate Go and dashboard bindings, then
run dashboard tests, type checks, lint and its production build. Generated BPF
objects need regeneration only when their native sources or build inputs change.

## Encoding and observations

The API schema itself declares camelCase protobuf field names. The CLI uses
protobuf JSON with `UseProtoNames`, so `sing-box api ebpf` still emits
`schemaVersion`, `instanceID`, `counterSamples` and `recovery.currentIssue`.
Library diagnostic JSON uses separate snake_case tags. Do not mechanically
convert between the two. The top-level schema version is returned even when
no eBPF inbound is running.

A kernel source's instance ID may change when reconciliation replaces a
backend. Compare cumulative counters only across successful samples with the
same nonempty inbound and source IDs. Missing measurements are not zero.
`recovery.currentIssue` is outstanding state; `lastError` can remain after
recovery. Deep inspection is request-driven, cached for up to five seconds, and
carries cancellation to owner inspection. The top-level kernel resource union
is deduplicated and must not be attributed to each inbound.

The batch-local UDP assignment cache still performs a map lookup for each
datagram. It avoids repeated session/handle work only after the newly read
assignment matches the cached generation. Do not claim that it eliminates
per-datagram kernel lookup. Keep batch traversal for maintenance distinct from
packet delivery lookup.

## Application policy

Configuration defaults, DNS port actions, package-to-UID resolution, private
prefixes and force-intercept decisions belong to `protocol/ebpf`. Generic
action compilation and kernel ABI remain in sing-ebpf. Rule-set callbacks
coalesce updates outside the callback. The adapter applies complete destination
pass sets transactionally across enabled owners and retains retry/rollback
state independently for local and shared scopes.

The startup capability plan includes policies that may later publish LPM
entries. A CLI preflight does not parse the inbound configuration and cannot
certify its policy. FakeIP force entries may be omitted only when the adapter
proves them redundant; that optimization must not move application meaning into
the library.


`android_uid.go` delegates package expansion and Android user exclusions to
sing-tun at startup. User selection constrains the UID space. It does not
add every UID in a selected user to an explicit package allow-list.
Shared UIDs are indistinguishable. Preserve the warning for missing packages.

`pre_match.go` uses `route/rule/static_packet.go` to compile an ordered
prefix. Stop at unresolved predicates or order conflicts. The inbound owns
port 53. Only TC may drop selected packets. A bypass without an outbound
that reaches ordinary routing is skipped. Test source exclusions, mixed
rule sets, capacity, and rule order with `pre_match_test.go`.
