// Copyright 2026, sing-box contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// Optional diagnostics object only. Unlike packet objects, this requires
// kernel BTF and the bpf_map_sum_elem_count kfunc. Keep its CO-RE relocations.
#include <linux/bpf.h>
#include "bpf_compat.h"

struct seq_file;
struct bpf_map {
    __u32 id;
    __u32 max_entries;
    __s64 *elem_count;
} __attribute__((preserve_access_index));
struct bpf_iter_meta {
    struct seq_file *seq;
} __attribute__((preserve_access_index));
struct bpf_iter__bpf_map {
    struct bpf_iter_meta *meta;
    struct bpf_map *map;
} __attribute__((preserve_access_index));

struct {
    int (*type)[BPF_MAP_TYPE_HASH];
    int (*max_entries)[256];
    __u32 *key;
    __u32 *value;
} count_requests SEC(".maps");

extern __s64 bpf_map_sum_elem_count(const struct bpf_map *map) __attribute__((section(".ksyms")));
static void *(*lookup_count_request)(void *, const void *) = (void *)BPF_FUNC_map_lookup_elem;
static long (*write_count_record)(struct seq_file *, const void *, __u32) = (void *)BPF_FUNC_seq_write;

SEC("iter/bpf_map")
int sing_ebpf_map_count(struct bpf_iter__bpf_map *ctx) {
    struct bpf_map *map = ctx->map;
    if (map == 0) return 0;
    __u32 id = map->id;
    if (lookup_count_request(&count_requests, &id) == 0 || map->elem_count == 0) return 0;
    struct {
        __u32 id;
        __u32 capacity;
        __s64 count;
    } record = {id, map->max_entries, bpf_map_sum_elem_count(map)};
    write_count_record(ctx->meta->seq, &record, sizeof(record));
    return 0;
}

char _license[] SEC("license") = "GPL";
