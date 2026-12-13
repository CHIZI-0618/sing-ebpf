// Copyright 2026, sing-box contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef SING_EBPF_ABI_H
#define SING_EBPF_ABI_H

#include <linux/types.h>

#define SB_EBPF_ORIGINAL_DST_FLAG_CONNECTED_UDP 1U

#define SB_EBPF_PROTO_TCP 6U
#define SB_EBPF_PROTO_UDP 17U
#define SB_EBPF_UDP_FLOW_ACTION_PROXY 1U
#define SB_EBPF_UDP_FLOW_ACTION_BYPASS 2U

#define SB_EBPF_SOCKET_METADATA_SELF_BYPASS (1U << 0U)
#define SB_EBPF_SOCKET_METADATA_POLICY_BYPASS (1U << 1U)
#define SB_EBPF_SOCKET_METADATA_POLICY_INTERCEPT (1U << 2U)


#define SB_EBPF_CGROUP_FLAG_TCP (1U << 0U)
#define SB_EBPF_CGROUP_FLAG_UDP (1U << 1U)
#define SB_EBPF_CGROUP_FLAG_IPV4 (1U << 2U)
#define SB_EBPF_CGROUP_FLAG_IPV6 (1U << 3U)
#define SB_EBPF_CGROUP_FLAG_UID_POLICY (1U << 5U)
#define SB_EBPF_CGROUP_FLAG_UID_DEFAULT_BYPASS (1U << 6U)
#define SB_EBPF_CGROUP_FLAG_BYPASS_IPV4 (1U << 7U)
#define SB_EBPF_CGROUP_FLAG_BYPASS_IPV6 (1U << 8U)
#define SB_EBPF_CGROUP_FLAG_UDP_FLOW (1U << 10U)
#define SB_EBPF_CGROUP_FLAG_HOST_IPV4 (1U << 13U)
#define SB_EBPF_CGROUP_FLAG_HOST_IPV6 (1U << 14U)
#define SB_EBPF_CGROUP_FLAG_FORCE_INTERCEPT_IPV4 (1U << 15U)
#define SB_EBPF_CGROUP_FLAG_FORCE_INTERCEPT_IPV6 (1U << 16U)
#define SB_EBPF_CGROUP_FLAG_BYPASS_PORT (1U << 17U)
#define SB_EBPF_CGROUP_FLAG_UDP_RELEASE_NOTIFY (1U << 18U)
#define SB_EBPF_CGROUP_FLAG_BYPASS_MARK (1U << 19U)

#define SB_EBPF_CGROUP_MAX_BYPASS_MARKS 16U
#define SB_EBPF_MAX_BYPASS_MARKS SB_EBPF_CGROUP_MAX_BYPASS_MARKS

struct sb_ebpf_mark_match {
    __u32 mark;
    __u32 mask;
};

_Static_assert(sizeof(struct sb_ebpf_mark_match) == 8U, "unexpected eBPF mark match ABI");

struct sb_ebpf_cgroup_control {
    __u32 flags;
    __u32 network_generation;
    __u32 udp_timeout_seconds;
    __u32 redirect_ipv4_prefix;
    __u32 redirect_ipv4_host_mask;
    __u16 listener_port;
    __u16 reserved_policy;
    __u8 redirect_ipv6_prefix[8];
    __u32 self_bypass_tgid;
    __u32 bypass_mark_count;
    struct sb_ebpf_mark_match bypass_marks[SB_EBPF_CGROUP_MAX_BYPASS_MARKS];
};

_Static_assert(sizeof(struct sb_ebpf_cgroup_control) == 168U, "unexpected cgroup control ABI");
_Static_assert(__builtin_offsetof(struct sb_ebpf_cgroup_control, network_generation) == 4U,
    "unexpected cgroup network generation ABI");
_Static_assert(__builtin_offsetof(struct sb_ebpf_cgroup_control, self_bypass_tgid) == 32U,
    "unexpected cgroup self-bypass TGID ABI");
_Static_assert(__builtin_offsetof(struct sb_ebpf_cgroup_control, bypass_mark_count) == 36U,
    "unexpected cgroup bypass mark count ABI");
_Static_assert(__builtin_offsetof(struct sb_ebpf_cgroup_control, bypass_marks) == 40U,
    "unexpected cgroup bypass marks ABI");

struct sb_ebpf_listener_key {
    __u8 family;
    __u8 protocol;
    __u16 listener_port;
    __u8 token_addr[16];
};

struct sb_ebpf_udp_token_reverse_value {
    __u64 socket_cookie;
    __u32 network_generation;
    __u32 reserved;
};

struct sb_ebpf_original_dst {
    __u8 family;
    __u8 protocol;
    __u16 port;
    __u8 addr[16];
    __u8 flags;
    __u8 reserved[3];
    __u64 socket_cookie;
    __u64 created_at_ns;
};

struct sb_ebpf_udp_release_event {
    __u64 socket_cookie;
    struct sb_ebpf_listener_key listener;
    __u32 network_generation;
    __u64 released_at_ns;
};

struct sb_ebpf_udp_peer_key {
    __u64 cookie;
};

struct sb_ebpf_udp_peer_value {
    __u8 family;
    __u8 protocol;
    __u16 port;
    __u8 addr[16];
};

struct sb_ebpf_udp_flow_key {
    __u64 cookie;
    __u8 family;
    __u8 protocol;
    __u16 port;
    __u8 addr[16];
    __u8 reserved[4];
};

struct sb_ebpf_udp_flow_value {
    __u8 action;
    __u8 reserved[3];
    __u32 last_seen_seconds;
    struct sb_ebpf_listener_key listener;
    __u32 network_generation;
};

_Static_assert(sizeof(struct sb_ebpf_listener_key) == 20U, "unexpected redirect key ABI");
_Static_assert(sizeof(struct sb_ebpf_udp_token_reverse_value) == 16U, "unexpected UDP token reverse value ABI");
_Static_assert(sizeof(struct sb_ebpf_original_dst) == 40U, "unexpected original destination ABI");
_Static_assert(__builtin_offsetof(struct sb_ebpf_original_dst, socket_cookie) == 24U, "unexpected socket cookie ABI");
_Static_assert(__builtin_offsetof(struct sb_ebpf_original_dst, created_at_ns) == 32U, "unexpected creation time ABI");
_Static_assert(sizeof(struct sb_ebpf_udp_release_event) == 40U, "unexpected UDP release event ABI");
_Static_assert(__builtin_offsetof(struct sb_ebpf_udp_release_event, listener) == 8U, "unexpected UDP release listener ABI");
_Static_assert(__builtin_offsetof(struct sb_ebpf_udp_release_event, network_generation) == 28U, "unexpected UDP release generation ABI");
_Static_assert(__builtin_offsetof(struct sb_ebpf_udp_release_event, released_at_ns) == 32U, "unexpected UDP release timestamp ABI");
_Static_assert(sizeof(struct sb_ebpf_udp_peer_key) == 8U, "unexpected UDP peer key ABI");
_Static_assert(sizeof(struct sb_ebpf_udp_peer_value) == 20U, "unexpected UDP peer value ABI");
_Static_assert(sizeof(struct sb_ebpf_udp_flow_key) == 32U, "unexpected UDP flow key ABI");
_Static_assert(sizeof(struct sb_ebpf_udp_flow_value) == 32U, "unexpected UDP flow value ABI");
_Static_assert(__builtin_offsetof(struct sb_ebpf_udp_flow_value, network_generation) == 28U,
    "unexpected UDP flow network generation ABI");

struct sb_ebpf_uid_lpm_key {
    __u32 prefixlen;
    __u8 uid[4];
};

struct sb_ebpf_port_key {
    __u8 protocol;
    __u8 reserved;
    __u16 port;
};

struct sb_ebpf_ipv4_cidr_lpm_key {
    __u32 prefixlen;
    __u8 addr[4];
};

struct sb_ebpf_ipv6_cidr_lpm_key {
    __u32 prefixlen;
    __u8 addr[16];
};

#endif
