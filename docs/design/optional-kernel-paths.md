# Optional kernel paths

This note records evaluated mechanisms that are not part of the default data
path. They must remain capability-selected additions and must not raise the
minimum kernel requirements described in [platforms](../platforms.md).

## Socket marks

`SO_MARK` is useful when one component owns the routing mark namespace and can
set a mark before the first packet. It is not a generally safe Android
self-bypass identity:

- AOSP netd's `Fwmark` uses bits 0–15 for the network ID, bits 16–20 for
  selection, VPN protection, permission and billing state, bits 29–30 for
  vendor use, and bit 31 for ingress CPU wakeup. Bits at either end are
  therefore not implicitly free. Device vendors can assign the remaining
  reserved bits as well.
- `SO_MARK` writes a complete value. A consumer that does not own the mark
  namespace must preserve unrelated bits and coordinate its mask with routing
  rules, netd and other transparent-proxy software.
- A packet mark is visible naturally at TC, but it does not identify a socket
  at every cgroup connect hook. Making it the common self-bypass path would add
  a different lookup or helper to the cgroup path.
- Accepted sockets inherit a listener mark. Clearing or preserving it must be
  part of listener ownership, not an incidental packet operation.

Projects such as honk-android can use a configured bypass mark because they own
the corresponding routing policy. sing-ebpf does not. A future experiment may
accept an explicitly reserved `(value, mask)` from an integrating application,
verify that it does not overlap that application's routing mark, and enable it
only for TC. It must remain below cgroup TGID/address and socket-storage
identity in the selection order, report the selected mask, and fall back on any
socket-option, object-load or policy-install failure. No hard-coded low or high
bit is safe enough for a library default.

## UDP destroy notifications

The separate [UDP reclaim measurements](udp-reclaim-measurements.md) evaluate
socket destroy notifications. That experiment remains opt-in: subscribing has
namespace-wide kernel cost and does not eliminate the reconciliation watchdog.

## BPF timers

BPF timers can move a deadline callback into the kernel, but do not remove
lifecycle cost. Timer initialization allocates kernel timer state, the map and
program remain referenced while callbacks are active, and deletion has
cancellation and callback-ordering rules. Per-flow timers would add memory and
wakeups to maps whose current state is maintained in bounded batches.

A single timer that scans a map also needs newer iteration helpers, creates
verifier work, and performs the same global maintenance in a less observable
context. It cannot replace the low-frequency watchdog that recovers state when
kernel events or userspace queues are lost. Retain the userspace maintenance
worker. Reconsider a timer only for one narrowly bounded deadline class after
measuring lower CPU and memory use, and require representative object loading
plus cancellation tests; helper availability is not sufficient.

## Conntrack kfuncs

The conntrack lookup kfuncs are BTF-registered for selected packet program
types, including TC classifiers. They require nf_conntrack support and an
acquire/release reference discipline. Their tuple, zone and namespace state is
netfilter state, not sing-ebpf assignment ownership.

Using conntrack would add a lookup and reference lifecycle to the packet hot
path, would not cover cgroup programs, and cannot be assumed on Android vendor
kernels, OpenWrt builds or systems without usable BTF. It is therefore not a
replacement for assignment, return or maintenance maps. A future optional
experiment must first prove that the relevant flow has conntrack state in the
private delivery namespace and compare memory, instructions and packet CPU
against the existing maps. Failure must select the current path before traffic
is enabled.

## Verifier budget

Global BPF subprograms are a response to measured verifier state growth, not a
runtime optimization by themselves. The object-selection matrices record
verified instruction work where the kernel exposes it and reject modern
programs at 800,000 processed instructions. Current variants remain far below
that threshold. Split a function only when a verifier log identifies repeated
state exploration, then keep the changed object behind a representative load
test on every supported kernel profile.

## Evidence required for adoption

An optional mechanism can enter production selection only when all of the
following are available:

1. an exact object-load and attachment probe;
2. deterministic rollback to the existing path;
3. diagnostics for requested, verified, selected and fallback state;
4. lifecycle tests covering partial startup, handover and shutdown;
5. CPU, memory and verifier comparisons on the same workload; and
6. Android vendor-kernel evidence in addition to upstream CI.

