# UDP reclaim measurements

## Scope

The LRU compatibility cleanup path reconciles redirect and token state against
live UDP sockets. Before using absence as evidence, it checks process network
namespaces. This check must not be cached across passes: a socket in another
namespace must not be reclaimed because the current namespace's dump omits it.

`UDPSocketLivenessWork` reports process namespace checks, dump attempts, cookies
collected and elapsed time. The scheduler accumulates partial work even when a
check skips reclamation or a dump fails. Reading diagnostics performs no procfs
or netlink work. Counts describe maintenance, not packet activity or disk I/O;
procfs is a kernel interface, not a disk file workload.

For new samples, record the exact Git revision, toolchain, device and
kernel, command, repetition count, workload and a durable raw-output link
alongside the table. Where historical revisions or artifacts are absent,
treat them as unrecorded. Do not infer them from the current checkout.

## Android baseline

Measured on 2026-12-08 with Go 1.27.1, a PKX110 running Android 16 and kernel
`6.6.118-android15-8-g93e223c276e7-abogki500782043-4k`. Each benchmark used
300 ms runs, repeated three times. The device remained in use; these are
wall-clock microbenchmarks, not controlled throughput or CPU measurements.
Socket counts below are additional loopback UDP sockets.

| Additional sockets | Dump only | Namespace check and dump |
| --- | --- | --- |
| 0 | 96–126 µs | 8.05–8.92 ms |
| 256 | 149–176 µs | 6.88–9.09 ms |
| 2048 | 549–1084 µs | 7.83–10.05 ms |

Verified passes performed approximately 980 process namespace stats and
allocated approximately 200 KB. Most of this workload's cost was namespace
inspection. An empty reclaim candidate set performs neither inspection nor a
dump. Counters in the running scheduler are needed to establish its real cost;
these measurements do not imply that each timer tick does this work.

## Destroy notification experiment

`NETLINK_SOCK_DIAG` UDP destroy multicast delivers positive evidence for one
socket cookie. It avoids an absence-based namespace scan for cookie-indexed
tokens. `OpenUDPDestroyReader` verifies actual IPv4 and, when enabled, IPv6
events using local sockets. Subscription alone does not establish support.
The caller owns the reader; close interrupts reads.

In Linux 6.6, a subscriber causes kernel allocation and deferred work for UDP
destruction throughout that network namespace, including sockets belonging to
other applications. Allocation failures can lose notifications silently. UDP-Lite
does not use the UDP destroy groups. Unconnected flows without token-indexed
state and orphan redirect entries still require liveness reconciliation.

| Workload | No subscription | Subscription and event consumption |
| --- | --- | --- |
| One create/cookie/close operation, waiting for its event | 16.8–20.8 µs | 177–198 µs |
| Batch of 64 create/cookie/close operations, then drain matching events | 0.94–1.71 ms | 1.53–1.60 ms |
| Go allocation per batch of 64 | 22,016 B / 576 allocations | approximately 37,062 B / 961 allocations |

The individual-event result includes workqueue delivery and wakeup latency;
it is not a measurement of close CPU cost. Burst measurements did not establish
a net performance benefit. `UDPRecoverySchedule.EnableDestroyNotifications`
therefore remains false by default in the library. sing-box requests the
verified observer for compatibility cleanup so cookie-indexed state can be
reclaimed even when another namespace blocks absence-based reconciliation.
This is a lifecycle improvement, not evidence of higher proxy throughput. It
does not add a user configuration option or a new kernel requirement.
The reader also owns a 64 KiB userspace receive buffer, a bounded cookie queue
and a socket receive buffer requested at 256 KiB (Linux normally doubles the
reported accounting value, subject to host limits). These costs must be
included in a memory comparison, not only Go allocation counts.

When explicitly enabled, a verified reader selects `sock_diag_destroy` and a
30-second reconciliation watchdog by default. Probe failure retains
`socket_diag`; reader failure restores `FallbackInterval` (10 seconds by
default). Existing cgroup release-ring cleanup takes priority and never opens
this observer. All paths preserve bounded scan continuation and pressure
hysteresis. A skipped liveness pass retains the last pressure observation,
without scheduling pressure retries while coverage is unavailable. Repeated
skips back off before accessing maps or procfs, from `FallbackInterval` to at
most five minutes (or `FallbackInterval` when configured longer). Successful
reconciliation resets this delay. Recovery-cache expiry and positive destroy
events continue during the delay. The interval reports watchdog cadence; partial scans,
pressure and loss can require earlier work.

Netlink overrun/truncation incidents, userspace queue overflows and reader
failures have separate counters. Overrun incidents are not a count of lost
events. Any observed loss requests bounded reconciliation. There is always a
watchdog because loss can be silent. Delayed events recheck cookie ownership
before removing tuple state; queued-packet recovery retains its normal grace.

## Reproduction and adoption gate

Build `internal/core` tests with `with_ebpf,ebpf_integration`, set
`SING_EBPF_INTEGRATION=1`, and run as root:

```shell
go test -tags with_ebpf,ebpf_integration ./internal/core -run '^$' \
  -bench 'BenchmarkUDPSocket(Liveness|Destroy)' -benchtime 300ms -count 3 -benchmem
```

When evaluating the integration, compare scheduler-enabled workloads with identical
tracked and unrelated UDP churn. Measure CPU (including kernel worker time),
allocations, reclaim lag, occupancy and loss. Include unconnected UDP,
IPv4/IPv6, multiple namespaces, reader failure, silent notification loss and
Android vendor kernels. Loopback event delivery and map lifecycle tests alone
do not establish improved proxy throughput.
