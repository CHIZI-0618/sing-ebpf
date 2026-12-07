// Copyright 2026, sing-box contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include <linux/bpf.h>
#include "bpf_compat.h"

// The shared control prefix has the same ABI as tc.bpf.c. The loader replaces
// this declaration with the actual 32-byte map, retaining its full value size.
struct private_control { __u32 enabled, flags, delivery, mark; __u16 port, reserved; __u32 generation; };
struct private_entry { __u32 ifindex, generation; };
struct bpf_map_def SEC("maps") private_control_map = {BPF_MAP_TYPE_ARRAY, 4, 32, 1, 0};
struct bpf_map_def SEC("maps") private_listeners = {BPF_MAP_TYPE_SOCKMAP, 4, 4, 4, 0};
struct bpf_map_def SEC("maps") private_entry_map = {BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0};

static void *(*private_lookup)(void *, const void *) = (void *)BPF_FUNC_map_lookup_elem;
static long (*private_assign)(void *, struct bpf_sock *, __u64) = (void *)BPF_FUNC_sk_assign;
static long (*private_release)(struct bpf_sock *) = (void *)BPF_FUNC_sk_release;

SEC("sk_lookup")
int sing_ebpf_private_lookup(struct bpf_sk_lookup *ctx) {
    __u32 zero = 0;
    const struct private_control *control = private_lookup(&private_control_map, &zero);
    const struct private_entry *entry = private_lookup(&private_entry_map, &zero);
    // The entry is frozen before attaching and never updated. A generation
    // switch revokes old links even if their packets are still queued.
    if (!control || !entry || !control->enabled || !entry->ifindex ||
        ctx->ingress_ifindex != entry->ifindex || control->generation != entry->generation)
        return SK_PASS;
    __u32 listener;
    if (ctx->protocol == 6) {
        if (!(control->flags & (1U << 2))) return SK_PASS;
        listener = 0;
    } else if (ctx->protocol == 17) {
        if (!(control->flags & (1U << 3))) return SK_PASS;
        listener = 2;
    } else return SK_PASS;
    if (ctx->family == 10) listener++;
    else if (ctx->family != 2) return SK_PASS;
    struct bpf_sock *socket = private_lookup(&private_listeners, &listener);
    if (!socket) return SK_DROP;
    long result = private_assign(ctx, socket, 0);
    private_release(socket);
    return result ? SK_DROP : SK_PASS;
}

char _license[] SEC("license") = "GPL";
