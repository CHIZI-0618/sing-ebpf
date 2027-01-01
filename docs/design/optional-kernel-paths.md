# Optional kernel paths

Local mark matching is available by configuration. UDP destroy notifications
are selected by the consumer after verification. BPF timers and conntrack
kfuncs remain design candidates. They must remain capability-selected additions and must not raise the
minimum kernel requirements described in [platforms](../platforms.md).

## Socket marks

`SO_MARK` is an opt-in local bypass policy for integrations that own or
coordinate their routing mark namespace. The bypass check only reads the mark.
[Private delivery routing](../data-paths.md#policy-routing) separately
sets and clears packet marks. The caller supplies `(mark, mask)` rules and is
responsible for avoiding conflicts with netd, policy routing, firewall rules,
and other transparent-proxy software. No default mark is safe across Linux and
Android:

- AOSP netd's `Fwmark` uses bits 0–15 for the network ID, bits 16–20 for
  selection, VPN protection, permission and billing state, bits 29–30 for
  vendor use, and bit 31 for ingress CPU wakeup. Bits at either end are
  therefore not implicitly free. Device vendors can assign the remaining
  reserved bits as well.
- Cgroup socket-address programs read `SO_MARK` with `bpf_getsockopt`; TC local
  egress classifiers match the packet's `skb->mark`. The policy is evaluated
  before ordinary local interception rules and does not apply to shared or
  forwarded traffic.
- Cgroup requires `bpf_getsockopt(SO_MARK)` on the selected connect/sendmsg
  hooks (upstream Linux 5.12 or a backport). Preparation loads a probe for each
  selected hook and verifies option retrieval on a private marked socket.
  The temporary connect observer always allows traffic unchanged, uses only
  multi-program attachment in the creating thread's cgroup, and is detached
  before preparation continues. It neither moves tasks nor replaces foreign
  programs. Failure to attach or observe the probe is an error, not evidence
  that the option works. Linux 5.10 allows the generic helper in connect hooks
  but rejects `SO_MARK` at runtime and the helper in UDP sendmsg hooks.
  TC mark matching reads an existing skb field and adds no helper requirement.
- Accepted sockets inherit a listener mark. Clearing or preserving it must be
  part of listener ownership, not an incidental packet operation.

The explicit policy is separate from self-bypass identity and does not alter
the self-bypass backend selection. Integrations should document the selected
mark and mask alongside their routing rules. With no rules, TC checks only the
zero count and does not read the packet mark or iterate the rule array; cgroup
does not call `bpf_getsockopt`.

## UDP destroy notifications

The separate [UDP reclaim measurements](udp-reclaim-measurements.md) evaluate
socket destroy notifications. The library defaults to off. The sing-box adapter requests
the observer for compatibility cleanup when release events are unavailable.
Keep selection explicit because subscribing has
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

