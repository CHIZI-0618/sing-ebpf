# Diagnostics

Diagnostics report owner-provided values. Map names, kernel versions and
successful preliminary probes are not substitutes for actual runtime state.
The consumer owns its API encoding and operational summary; the library does
not depend on a dashboard or application schema.

## Capability and selection

`ProbeKernel` performs requested capability checks. With `VerifyObjectLoad`, it
loads and closes representative objects without attaching traffic hooks or
changing routes, qdiscs, links or sysctls. It creates transient kernel objects;
it is not a purely file-based inspection. It does not prove that namespace,
interface, cgroup or listener registration will succeed at startup.

`BackendSelections` records runtime evidence:

| Field | Interpretation |
| --- | --- |
| `requested` | Preferred mechanism |
| `probed` | Preliminary `pass`, `fail` or `unknown` evidence |
| `verified` | The reported runtime operation verified the selection |
| `selected` | Effective mechanism, empty before verification |
| `stage` | Load, attach, registration or operation stage |
| `fallback_reason` | Why an attempted path selected a fallback |
| `fallback_attempts` | Bounded history of attempted runtime candidates |

An entry needs both `verified` and a nonempty `selected` to identify an effective
backend. Interpret its stage: loading an optional SK_LOOKUP program is not the
same as successfully attaching it to a namespace. Preflight exclusions without
runtime transition do not count as attempted fallbacks. Batch and TCP consume
commands can remain unverified until their first actual operation.

Read TCX/clsact and Ethernet/raw-IP evidence per attachment. Read netkit/veth
from `delivery_link` selection and native netkit/TCX/clsact from `delivery_hook`.
For shared socket assignment, `shared_redirect` records `bpf_redirect_peer`
or `bpf_redirect`. The summary describes Ethernet when multiple frame types
are present. Check each attachment for its own selection. VLAN packets still
use ordinary redirect. A failed helper probe, object load or pair probe reports
`redirect_peer_unavailable`, `redirect_peer_load_failed` or
`redirect_peer_delivery_failed`, respectively. Netkit and raw-IP select
ordinary redirect directly.

Check `udp_delivery` for the active UDP listener path. With
`private_sk_lookup`, `sb_tc_udplook` can remain empty during active traffic.
Use `sb_tc_assign` for assignment occupancy. Entries published before a hook
change may still be present in the mirror until they retire.

Do not infer the selected path from a kernel version or configured
priority. Snapshots copy state rather than reprobe or enumerate packet state.

`tc_stats_batch` records how the current TC backend reads its per-CPU
counter array. A complete, ordered batch yields the counters in one system
call. Kernels that reject the operation or return incomplete or unordered
results use per-key lookups. Both paths sum all possible CPUs. Concurrent
increments can occur during collection.

## Self-bypass

Report dimensions separately:

| Dimension | Examples |
| --- | --- |
| Decision | `direct_tgid`, `cgroup_tgid`, `userspace_control` |
| Producer | `none`, `cgroup_sock_create`, `cgroup_addr`, `userspace_control` |
| Visibility | `direct_tgid`, `sk_storage`, `cookie_hash` |
| Cleanup | `none`, `sk_storage`, `socket_release`, `userspace_unregister` |
| Reclaim | `none`, `proc_fd_reclaim` |
| Attachment | `none`, `bpf_link`, `legacy_attach`, `mixed` |

Direct cgroup bypass needs no per-socket producer/cleanup. Selected TC storage
requires a representative storage-object load and can retain cookie shadow
entries. A small cookie count can therefore be expected. Storage publication
failures and cookie fallbacks have separate counters. Reclaim is map-full
recovery, with attempts, reclaimed entries, failures and last-run time; it is
not the ordinary cleanup backend.

## Map metadata and health

`RuntimeResources` supplies owned resource IDs and metadata. Purpose,
category, lifecycle, observation, eviction and admission criticality come from
the owner. Names are labels and must fit the kernel's 15-byte limit.

| Result | Interpretation |
| --- | --- |
| `healthy`, `warning`, `degraded` | Observable runtime state outside managed eviction caches, at owner-provided thresholds |
| `configured` | Capacity derived from compiled policy; full occupancy can be expected |
| `managed` | A managed eviction cache can remain near capacity |
| `not_applicable` | No meaningful enumerable occupancy |
| `unknown` | Insufficient semantic metadata |
| `unavailable` | Failed, cancelled or unfinished collection |

`non_observable` metadata is neutral. In particular, SK_STORAGE cannot supply
enumerable occupancy and must not be reported as full or degraded merely for
that reason. Dynamic allocation is not permission to evict live entries, and
capacity is not a byte-accurate memory estimate. Shared socket metadata can
break down self, policy and combined flags during deep enumeration.

`InspectRuntimeResourcesContext` uses owned IDs, propagates cancellation, and
shares a two-second deadline and 262,144-entry work budget across the maps.
For HASH and LRU_HASH maps it first attempts an on-demand BTF iterator using
`bpf_map_sum_elem_count`. Successful observations report `kernel_count`; the
kernel's per-CPU sum is approximate during concurrent churn and is clamped to
the map capacity. This object is separate from the BTF-free packet objects.
Missing BTF, kfunc support or permissions reports `kernel_count_unavailable`
in `observation_fallback` and retains bounded enumeration. A missing counter
reports `kernel_count_missing`, rather than a healthy empty map. Maps without
kernel element accounting, including LPM tries, retain bounded enumeration.
Shared socket
metadata still enumerates values when its semantic breakdown is needed.
Batch traversal has a bounded per-key fallback. Limits are checked between
operations, not by interrupting a syscall. Only completed traversal yields
`exact_scan`; partial results cannot establish occupancy percentages or recovery.
Concurrent publication/removal means enumeration is not an atomic snapshot.

The standalone host-wide inspector uses the same counter-first collection for
HASH and LRU_HASH maps. It uses the `sb_` name convention, has no
inbound ownership proof and can include another process. Its unknown semantic
classification must not be attributed to a particular inbound.

## Maintenance and recovery

TC and shared rewrite use independent scan schedules on one worker. TC wakes
leave the shared release queue alone. The first release arms a deadline.
Later releases cannot postpone it. A worker starting with pending releases
checks the queue before waiting. The watchdog still covers kernel-only flows.

Activity, release deadlines and pressure wake bounded jobs. Partial scans
continue after a short delay; errors back off. A low-frequency watchdog remains
necessary for kernel-only state that has no reliable notification. Healthy
cgroup release operation samples loss without unconditional full-table sweeps;
reader failure enables bounded recovery scans. Stop/join workers before closing
their backend.

Keep loss sources separate:

- Kernel event drop: the kernel could not publish a release event.
- Userspace queue overflow: an event was read but could not be enqueued.
- Deadline overflow: the bounded pending-release backlog was full.
- Reader failure: the event reader stopped or failed.
- Scan outcome: complete, partial or failed recovery work.
- Released-socket reclaim: in the LRU cleanup variant, scans that reconciled
  UDP state against live sockets, entries scanned, candidate duplicates,
  entries reclaimed, skipped passes with the last skip reason, failures, whether occupancy
  pressure is active, and how often it was entered.

The scheduler also reports cumulative namespace checks, dump attempts, cookies
collected and elapsed namespace/dump time. Failed and skipped passes retain
their partial work counters. `ReclaimBackend` distinguishes `cgroup_release`,
`socket_diag` and the opt-in `sock_diag_destroy` experiment; it does not infer a
backend from a helper probe. `ReconcileIntervalNS` reports the active watchdog
interval and becomes zero after stop. In the release-ring path this interval
samples notification loss, rather than triggering an unconditional scan.
Blocked liveness reconciliation backs off independently of this watchdog.
Pressure retains its last observation while reconciliation is blocked; a skip
does not establish low occupancy. Skip counters count actual backend attempts,
not watchdog ticks suppressed by backoff.
Destroy-reader fallback reason, events, targeted reclaims, loss incidents,
queue overflows and reader failures are separate from release-ring metrics.
See [UDP reclaim measurements](design/udp-reclaim-measurements.md) for scope,
limitations and the integration's selection policy.

`KernelEventDropsKnown` is false before a successful watchdog sample and after
a failed read. A cached number without that flag is not a current measurement.
Historical loss does not establish a current recovery failure. Pressure clears
only after completed scans remain below the exit watermark for the required
stable rounds.

## Reading a snapshot

| Evidence | Interpretation |
| --- | --- |
| No verified selection | Mechanism not established |
| No deep collection | Occupancy not sampled |
| Failed read, even with an older value | Current measurement unavailable |
| Successful read of zero | Observed zero for that source and instant |

The watchdog and a consumer request may sample at different instants.
See [sing-box sampling](integrations/sing-box.md#diagnostics) for the
API field that accompanies the on-demand loss counter.

## Measurement rules

Compare counter deltas only over a known interval and unchanged owner/source
identity. Missing measurements are not zeroes. Fallback history explains
selection rather than proving the effective backend unhealthy.

Assignment and return occupancy have different lifetimes. Sampled peaks from
maintenance can miss brief spikes and are not continuous high-water marks.
Return lookup failures distinguish missing flow, network-generation mismatch,
missing fragment and expired fragment. Sum the four counters only when a
total is needed.

Keep lightweight snapshots free of map enumeration and packet-path logging.
Consumer-specific schema and counter encoding are described separately in the
[sing-box integration](integrations/sing-box.md#diagnostics).
