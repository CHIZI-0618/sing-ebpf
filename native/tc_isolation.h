// Copyright 2026, sing-box contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// Only L2 framing changes at this boundary. IP addresses, transport ports and
// transport checksums remain untouched in both directions.
#define SB_TC_DELIVERY_MAGIC 0x53425443U
#define SB_TC_DELIVERY_UDP_LOOKUP 1U
#define SB_TC_RETURN_ETHERNET 0x100U
// Requests the assignment record; never part of the stored return owner.
#define SB_TC_REDIRECT_RECORD 0x200U
#define SB_TC_ACTIVITY_REFRESH_NS 1000000000ULL
#define SB_TC_RETURN_RETIRING 0x80000000U
#define SB_TC_RETURN_NETWORK_MASK 0x7fffffffU
// Set by userspace when the consumer session of an assignment closes. The
// record stays readable for datagrams already in flight; the next packet of
// the tuple republishes it, and maintenance reclaims it after a quiet grace.
#define SB_TC_ASSIGNMENT_RELEASED 0x80000000U

// Activity is an idle-cleanup hint, not packet accounting. Coalesce writes
// while preserving immediate publication of identity/generation changes.
INLINE void refresh_tc_activity(__u64 *last_seen, __u64 now) {
    if (now > *last_seen && now - *last_seen >= SB_TC_ACTIVITY_REFRESH_NS)
        *last_seen = now;
}

struct sb_tc_return_value {
    __u64 last_seen_ns;
    __u64 generation;
    __u32 ifindex;
    __u32 flags;
    __u8 source_mac[6];
    __u8 destination_mac[6];
    __u32 network_generation;
};
_Static_assert(sizeof(struct sb_tc_return_value) == 40, "sb_tc_return_value ABI size");
_Static_assert(__builtin_offsetof(struct sb_tc_return_value, ifindex) == 16,
    "sb_tc_return_value ifindex ABI offset");

// Unlike assignment metadata, a TCP return route remains necessary after
// accept. Never evict it to admit a new flow; userspace pins live consumers and
// reclaims unreferenced idle entries through bounded maintenance.
MAP(tc_return, struct sb_tc_assign_key, struct sb_tc_return_value, BPF_MAP_TYPE_HASH, 65536U);
// Only locally generated reply fragments use this short-lived cache. It never
// owns a flow and cannot evict a pinned return route. Missing tails fail closed.
MAP(tc_return_frag, struct sb_tc_assign_key, struct sb_tc_return_value, BPF_MAP_TYPE_LRU_HASH, 1024U);

static long (*skb_change_type)(void *ctx, __u32 type) = (void *)BPF_FUNC_skb_change_type;
static long (*skb_adjust_room)(void *ctx, __s32 len_diff, __u32 mode, __u64 flags) = (void *)BPF_FUNC_skb_adjust_room;

#define SB_TC_SHARED_RETURN_HEADROOM 128

INLINE void reverse_flow(struct sb_tc_assign_key *reverse, const struct sb_tc_assign_key *flow) {
    *reverse = *flow;
    reverse->source_port = flow->destination_port;
    reverse->destination_port = flow->source_port;
    __builtin_memcpy(reverse->source_addr, flow->destination_addr, 16U);
    __builtin_memcpy(reverse->destination_addr, flow->source_addr, 16U);
}

INLINE bool same_return_owner(const struct sb_tc_return_value *left,
    const struct sb_tc_return_value *right) {
    return left->ifindex == right->ifindex && left->flags == right->flags &&
        (left->network_generation & SB_TC_RETURN_NETWORK_MASK) ==
            (right->network_generation & SB_TC_RETURN_NETWORK_MASK) &&
        source_mac_equal(left->source_mac, right->source_mac) &&
        source_mac_equal(left->destination_mac, right->destination_mac);
}

// Userspace takes a TCP connection's assignment once, when it accepts the
// connection, and then removes it, so only setup packets need to record it.
// Refreshing it from every later packet would cost an LRU lookup per packet
// and recreate the consumed entry; the return route stays refreshed either way.
INLINE __u32 assignment_record(const struct sb_tc_assign_key *flow, __u8 tcp_flag_byte) {
    return flow->protocol != IPPROTO_TCP_VALUE || (tcp_flag_byte & TCP_FLAG_SYN) != 0U
        ? SB_TC_REDIRECT_RECORD : 0U;
}

INLINE int deliver_isolated(struct __sk_buff *skb, const struct sb_tc_control *control, bool ethernet,
    bool udp_lookup) {
    if (ethernet) {
        if (skb_store_bytes(skb, 0U, control->delivery_mac, 6U, 0U) != 0) return TC_ACT_SHOT;
    } else {
        struct ethernet_header header = {.protocol = skb->protocol};
        __builtin_memcpy(header.destination, control->delivery_mac, 6U);
        if (skb_change_head(skb, sizeof(header), 0U) != 0 ||
            skb_store_bytes(skb, 0U, &header, sizeof(header), 0U) != 0) return TC_ACT_SHOT;
    }
    skb->cb[0] = SB_TC_DELIVERY_MAGIC;
    skb->cb[1] = udp_lookup ? SB_TC_DELIVERY_UDP_LOOKUP : 0U;
    return TC_ACT_REDIRECT;
}

// Publish state and prepare the frame before the caller chooses the helper.
// Keeping the helper in the entry program isolates it from older verifiers.
NOINLINE int prepare_isolated(struct __sk_buff *skb, const struct sb_tc_control *control,
    const struct sb_tc_assign_key *flow, __u64 cookie, __u32 flags) {
    bool record = (flags & SB_TC_REDIRECT_RECORD) != 0U;
    flags &= ~SB_TC_REDIRECT_RECORD;
    bool ethernet = (flags & SB_TC_RETURN_ETHERNET) != 0U;
    __u8 path = flags & 0xffU;
    __u64 now = ktime_get_ns();
    struct sb_tc_return_value value = {
        .last_seen_ns = now, .generation = now, .ifindex = skb->ifindex, .flags = flags,
        .network_generation = control->network_generation & SB_TC_RETURN_NETWORK_MASK,
    };
    if (ethernet) {
        void *data = (void *)(long)skb->data;
        void *end = (void *)(long)skb->data_end;
        struct ethernet_header *header = data;
        if ((void *)(header + 1) > end) return TC_ACT_SHOT;
        __builtin_memcpy(value.source_mac, header->destination, 6U);
        __builtin_memcpy(value.destination_mac, header->source, 6U);
    }
    bool source_mac_valid = ethernet && path == SB_TC_PATH_SHARED;
    struct sb_tc_assign_value *previous = 0;
    if (record) {
        previous = map_lookup(&tc_assignment, flow);
        // Steady fast path. The return route is published before its
        // assignment and refreshed together with it, so while the current
        // incarnation's stamp is less than a refresh interval old the route
        // exists, belongs to this owner and is fresh: maintenance reclaims
        // a route only after two quiet seconds. A changed owner, network
        // generation or release mark fails the comparison and takes the full
        // path below.
        if (previous != 0 && previous->socket_cookie == cookie && previous->ifindex == value.ifindex &&
            (previous->path & ~SB_TC_PATH_NO_MIRROR) == path && previous->source_mac_valid == source_mac_valid &&
            previous->network_generation == control->network_generation &&
            source_mac_equal(previous->source_mac, value.destination_mac) &&
            (now <= previous->last_seen_ns || now - previous->last_seen_ns < SB_TC_ACTIVITY_REFRESH_NS))
            return deliver_isolated(skb, control, ethernet, flow->protocol == IPPROTO_UDP_VALUE &&
                !(previous->path & SB_TC_PATH_NO_MIRROR));
    }
    struct sb_tc_assign_key reverse;
    reverse_flow(&reverse, flow);
    // Return keys have no input interface. Scope them to the network so
    // old packets and reply aliases cannot replace a new network's route.
    reverse.interface_index = value.network_generation;
    struct sb_tc_return_value *existing = map_lookup(&tc_return, &reverse);
    // Republish a route fenced by idle maintenance. Its new generation
    // prevents the retiring consumer from deleting the replacement.
    if (existing != 0 && (existing->network_generation & SB_TC_RETURN_RETIRING) != 0U) {
        if (map_update(&tc_return, &reverse, &value, BPF_ANY) != 0)
            existing = 0;
        else
            existing = map_lookup(&tc_return, &reverse);
    }
    if (existing == 0) {
        // Another CPU may publish this flow concurrently. Never overwrite a
        // different publisher (e.g. overlapping addresses on two LANs).
        map_update(&tc_return, &reverse, &value, BPF_NOEXIST);
        existing = map_lookup(&tc_return, &reverse);
    }
    if (existing == 0) {
        increment_stat(SB_TC_STAT_RETURN_UPDATE_FAILURE);
        return TC_ACT_SHOT;
    }
    if (!same_return_owner(existing, &value)) {
        increment_stat(SB_TC_STAT_RETURN_CONFLICT);
        return TC_ACT_SHOT;
    }
    refresh_tc_activity(&existing->last_seen_ns, now);

    if (!record) return deliver_isolated(skb, control, ethernet, false);

    struct sb_tc_assign_value assignment = {
        .socket_cookie = cookie, .last_seen_ns = now, .ifindex = value.ifindex,
        .path = path, .source_mac_valid = source_mac_valid,
        .generation = next_assignment_generation(previous, now),
        .network_generation = control->network_generation,
    };
    __builtin_memcpy(assignment.source_mac, value.destination_mac, 6U);
    bool udp_flow = flow->protocol == IPPROTO_UDP_VALUE;
    // A released record never matches: the network generation it carries has
    // the release bit set, so its next packet republishes it below.
    if (previous != 0 && previous->socket_cookie == cookie && previous->ifindex == value.ifindex &&
        (previous->path & ~SB_TC_PATH_NO_MIRROR) == path && previous->source_mac_valid == assignment.source_mac_valid &&
        previous->network_generation == assignment.network_generation &&
        source_mac_equal(previous->source_mac, assignment.source_mac)) {
        // Keep the original publication mode for this incarnation. After
        // fallback a mirrorless record uses the TC listener directly, even
        // when a tuple lookup program is attached. Only idle maintenance
        // can retire a current incarnation, and only after the activity stamp
        // went stale, which every stamp refresh rechecks: the refresh comes
        // first, so either the reclaimer's recheck sees it and keeps the
        // record, or its claim is visible here and this packet takes the TC
        // lookup, which does not depend on the mirror being deleted.
        if (now > previous->last_seen_ns && now - previous->last_seen_ns >= SB_TC_ACTIVITY_REFRESH_NS) {
            previous->last_seen_ns = now;
            struct sb_tc_assignment_claim *retiring = map_lookup(&tc_assignment_claim, flow);
            if (retiring != 0 && retiring->state == SB_TC_ASSIGNMENT_CLAIM_RETIRE)
                return deliver_isolated(skb, control, ethernet, false);
        }
        return deliver_isolated(skb, control, ethernet, udp_flow && !(previous->path & SB_TC_PATH_NO_MIRROR));
    }
    struct sb_tc_assignment_claim claim = {
        .socket_cookie = cookie, .generation = assignment.generation,
        .state = SB_TC_ASSIGNMENT_CLAIM_PUBLISH,
    };
    bool claimed = false;
    struct sb_tc_assignment_claim *existing_claim = map_lookup(&tc_assignment_claim, flow);
    if (existing_claim == 0) {
        claimed = map_update(&tc_assignment_claim, flow, &claim, BPF_NOEXIST) == 0;
        if (!claimed) existing_claim = map_lookup(&tc_assignment_claim, flow);
    }
    if (!claimed) {
        // Another owner holds the tuple. A userspace claim fences an
        // incarnation while it is rechecked and released or deleted; a
        // concurrent first packet of the same socket (resolvers send A and
        // AAAA queries at once) finds its sibling publishing; a claim that is
        // already gone was a sibling that finished. None of them is a reason
        // to drop the datagram: deliver it through the TC listener lookup,
        // which needs no mirror, and leave publication to the owner or the
        // next packet. Only a different socket racing for the tuple is a
        // conflict.
        if (existing_claim != 0 && existing_claim->state == SB_TC_ASSIGNMENT_CLAIM_PUBLISH &&
            existing_claim->socket_cookie != cookie) {
            increment_stat(SB_TC_STAT_ASSIGNMENT_UPDATE_FAILURE);
            return TC_ACT_SHOT;
        }
        return deliver_isolated(skb, control, ethernet, false);
    }
    // The publication claim fences the tuple before its UDP mirror is
    // changed. If the mirror cannot be admitted, keep the old assignment (if
    // any) and use the established TC lookup path for this packet.
    // A private entry gate selects the listener independently of the tuple.
    // Retain the publication mode in the assignment, never in return flags.
    bool mirror = udp_flow && !(control->flags & SB_TC_FLAG_PRIVATE_LOOKUP);
    if (udp_flow && !mirror) assignment.path |= SB_TC_PATH_NO_MIRROR;
    bool previous_mirror = udp_flow && previous && !(previous->path & SB_TC_PATH_NO_MIRROR);
    struct sb_tc_assign_key lookup_key = *flow;
    lookup_key.interface_index = 0U;
    if (mirror && map_update(&tc_udp_lookup, &lookup_key, &assignment, BPF_ANY) != 0) {
        map_delete(&tc_assignment_claim, flow);
        increment_stat(SB_TC_STAT_ASSIGNMENT_UPDATE_FAILURE);
        return deliver_isolated(skb, control, ethernet, false);
    }
    if (map_update(&tc_assignment, flow, &assignment, BPF_ANY) != 0) {
        if (mirror) {
            if (previous_mirror && previous) map_update(&tc_udp_lookup, &lookup_key, previous, BPF_ANY);
            else map_delete(&tc_udp_lookup, &lookup_key);
        }
        map_delete(&tc_assignment_claim, flow);
        increment_stat(SB_TC_STAT_ASSIGNMENT_UPDATE_FAILURE);
        return TC_ACT_SHOT;
    }
    if (!mirror && previous_mirror) map_delete(&tc_udp_lookup, &lookup_key);
    map_delete(&tc_assignment_claim, flow);
    return deliver_isolated(skb, control, ethernet, mirror);
}

// Delivered frames carry the delivery peer's MAC and arrive as PACKET_HOST;
// the helper call is needed only when that is not the case.
INLINE bool set_packet_host(struct __sk_buff *skb) {
    return skb->pkt_type == 0U || skb_change_type(skb, 0U) == 0;
}

INLINE int isolated_delivery(struct __sk_buff *skb, bool legacy, bool udp_only, bool defer_udp_lookup, bool use_sockmap) {
    const struct sb_tc_control *control = load_control();
    if (control == 0 || control->enabled == 0U || skb->cb[0] != SB_TC_DELIVERY_MAGIC) return TC_ACT_SHOT;
    bool udp_lookup = defer_udp_lookup && skb->cb[1] == SB_TC_DELIVERY_UDP_LOOKUP;
    skb->cb[0] = 0U;
    skb->cb[1] = 0U;
    if (udp_lookup) {
        // Only a UDP flow whose mirror the selecting program published sets
        // this marker, so the frame needs no second parse. The mark selects
        // the private namespace's local route. Socket selection then runs at
        // its SK_LOOKUP hook, where the registered UDP listener is assigned
        // without the TC sk_lookup_udp path.
        if (!set_packet_host(skb)) return TC_ACT_SHOT;
        skb->mark = control->routing_mark;
        return TC_ACT_OK;
    }
    struct sb_tc_assign_key flow;
    __u8 mac[6];
    if (parse_flow(skb, control, SB_TC_FLAG_LOCAL_IPV6 | SB_TC_FLAG_SHARED_IPV6,
            true, false, &flow, mac, 0) != SB_TC_PARSE_FLOW) return TC_ACT_SHOT;
    struct bpf_sock *socket;
    if (!udp_only && flow.protocol == IPPROTO_TCP_VALUE) {
        socket = legacy ? lookup_tcp_socket_legacy(skb, control, &flow) : lookup_tcp_socket(skb, control, &flow);
    } else {
        // Lookup the private UDP listener at loopback, not at the original
        // remote address. This changes only the lookup key, never the packet.
        // A transparent reply socket can then reuse the listener's port on a
        // different IP without either bind conflicts or lookup ambiguity.
        __builtin_memset(flow.destination_addr, 0, 16U);
        if (flow.family == AF_INET_VALUE) {
            flow.destination_addr[0] = 127U;
            flow.destination_addr[3] = 1U;
        } else {
            flow.destination_addr[15] = 1U;
        }
        socket = use_sockmap
            ? lookup_udp_socket(skb, control, &flow)
            : lookup_udp_socket_direct(skb, control, &flow);
    }
    if (socket == 0) {
        increment_stat(SB_TC_STAT_SOCKET_LOOKUP_FAILURE);
        return TC_ACT_SHOT;
    }
    long result = sk_assign(skb, socket, 0U);
    sk_release(socket);
    if (result != 0) {
        increment_stat(SB_TC_STAT_SK_ASSIGN_FAILURE);
        return TC_ACT_SHOT;
    }
    if (!set_packet_host(skb)) return TC_ACT_SHOT;
    skb->mark = control->routing_mark;
    return TC_ACT_OK;
}

SEC("classifier/isolated_delivery")
int sing_ebpf_tc_isolated_delivery(struct __sk_buff *skb) { return isolated_delivery(skb, false, false, false, true); }
SEC("classifier/isolated_delivery_legacy")
int sing_ebpf_tc_isolated_delivery_legacy(struct __sk_buff *skb) { return isolated_delivery(skb, true, false, false, true); }
SEC("classifier/isolated_delivery_udp")
int sing_ebpf_tc_isolated_delivery_udp(struct __sk_buff *skb) { return isolated_delivery(skb, true, true, false, true); }
SEC("classifier/isolated_delivery_sk_lookup")
int sing_ebpf_tc_isolated_delivery_sk_lookup(struct __sk_buff *skb) {
    return isolated_delivery(skb, false, false, true, true);
}
SEC("classifier/isolated_delivery_sk_lookup_udp")
int sing_ebpf_tc_isolated_delivery_sk_lookup_udp(struct __sk_buff *skb) {
    return isolated_delivery(skb, true, true, true, true);
}
SEC("classifier/isolated_delivery_direct")
int sing_ebpf_tc_isolated_delivery_direct(struct __sk_buff *skb) {
    return isolated_delivery(skb, true, false, false, false);
}
SEC("classifier/isolated_delivery_udp_direct")
int sing_ebpf_tc_isolated_delivery_udp_direct(struct __sk_buff *skb) {
    return isolated_delivery(skb, true, true, false, false);
}

// Native netkit runs before the packet crosses the namespace boundary.
// Socket assignment must therefore wait for the peer namespace's SK_LOOKUP,
// which hands every datagram and connection from this device to the listener of
// its protocol. It needs no per-flow record, so unlike the paths above this one
// has no use for the UDP marker: a datagram whose record another one of the
// same flow is still publishing, or whose record could not be mirrored, is
// delivered like the rest. Dropping it lost one of two datagrams that opened a
// flow at the same time. Only the selecting programs set the magic, after they
// parsed the packet, so there is nothing left to parse here either.
SEC("classifier/isolated_netkit_delivery")
int sing_ebpf_netkit_delivery(struct __sk_buff *skb) {
    const struct sb_tc_control *control = load_control();
    if (control == 0 || control->enabled == 0U || skb->cb[0] != SB_TC_DELIVERY_MAGIC)
        return TC_ACT_SHOT;
    skb->cb[0] = 0U;
    skb->cb[1] = 0U;
    if (!set_packet_host(skb)) return TC_ACT_SHOT;
    skb->mark = control->routing_mark;
    return TC_ACT_OK;
}

INLINE int isolated_return(struct __sk_buff *skb, bool reserve_headroom) {
    const struct sb_tc_control *control = load_control();
    if (control == 0 || control->enabled == 0U) return TC_ACT_SHOT;
    struct sb_tc_assign_key flow;
    __u8 mac[6];
    struct sb_tc_fragment fragment = {};
    void *data = (void *)(long)skb->data;
    void *end = (void *)(long)skb->data_end;
    __u16 protocol;
    __u32 offset;
    if (!parse_ethernet(data, end, &protocol, &offset, mac)) return TC_ACT_SHOT;
    if (protocol == ETH_P_IP_VALUE) {
        if (fill_ipv4_key(data, end, offset, control, &flow, &fragment, 0) != SB_TC_PARSE_FLOW) return TC_ACT_SHOT;
    } else if (protocol == ETH_P_IPV6_VALUE) {
        if (fill_ipv6_key(data, end, offset, control, &flow, &fragment, 0) != SB_TC_PARSE_FLOW) return TC_ACT_SHOT;
    } else {
        return TC_ACT_SHOT;
    }
    // Only fragments use the fragment key: whole datagrams skip building it.
    struct sb_tc_assign_key fragment_key;
    __u64 now = ktime_get_ns();
    struct sb_tc_return_value *entry;
    if (fragment.state == 2U) {
        fragment_key = flow;
        fragment_key.source_port = 0U;
        fragment_key.destination_port = 0U;
        fragment_key.interface_index = fragment.id;
        entry = map_lookup(&tc_return_frag, &fragment_key);
        if (entry == 0) {
            increment_stat(SB_TC_STAT_RETURN_FRAGMENT_MISSING);
            return TC_ACT_SHOT;
        }
        if (now - entry->last_seen_ns > 2000000000ULL) {
            increment_stat(SB_TC_STAT_RETURN_FRAGMENT_EXPIRED);
            return TC_ACT_SHOT;
        }
    } else {
        flow.interface_index = control->network_generation & SB_TC_RETURN_NETWORK_MASK;
        entry = map_lookup(&tc_return, &flow);
        if (entry == 0) {
            increment_stat(SB_TC_STAT_RETURN_FLOW_MISSING);
            return TC_ACT_SHOT;
        }
    }
    if ((entry->network_generation & SB_TC_RETURN_NETWORK_MASK) !=
        (control->network_generation & SB_TC_RETURN_NETWORK_MASK)) {
        increment_stat(SB_TC_STAT_RETURN_GENERATION_MISMATCH);
        return TC_ACT_SHOT;
    }
    if (fragment.state != 2U) refresh_tc_activity(&entry->last_seen_ns, now);
    if (fragment.state == 1U) {
        struct sb_tc_return_value cached = *entry;
        cached.last_seen_ns = now;
        fragment_key = flow;
        fragment_key.source_port = 0U;
        fragment_key.destination_port = 0U;
        fragment_key.interface_index = fragment.id;
        if (map_update(&tc_return_frag, &fragment_key, &cached, BPF_ANY) != 0) {
            increment_stat(SB_TC_STAT_RETURN_UPDATE_FAILURE);
            return TC_ACT_SHOT;
        }
    }
    // Read the route once: the entry stays valid under RCU, and a concurrent
    // replacement is no different from a packet that arrived a moment later.
    __u32 flags = entry->flags;
    __u32 ifindex = entry->ifindex;
    if ((flags & SB_TC_RETURN_ETHERNET) != 0U) {
        // Destination and source MAC are adjacent: rewrite both in one store.
        __u8 addresses[12];
        __builtin_memcpy(addresses, entry->destination_mac, 6U);
        __builtin_memcpy(addresses + 6U, entry->source_mac, 6U);
        if (skb_store_bytes(skb, 0U, addresses, sizeof(addresses), 0U) != 0) return TC_ACT_SHOT;
    }
    if (!set_packet_host(skb)) return TC_ACT_SHOT;
    skb->mark = 0U;
    // bpf_redirect skips the stack's skb_cow_head(); Broadcom DHD stalls its AC_BE flow ring
    // on veth replies without room for its msgbuf header. Grow then shrink to reserve it.
    if (reserve_headroom && (flags & 0xffU) == SB_TC_PATH_SHARED &&
        skb_adjust_room(skb, SB_TC_SHARED_RETURN_HEADROOM, BPF_ADJ_ROOM_NET, BPF_F_ADJ_ROOM_FIXED_GSO) == 0 &&
        skb_adjust_room(skb, -SB_TC_SHARED_RETURN_HEADROOM, BPF_ADJ_ROOM_NET, BPF_F_ADJ_ROOM_FIXED_GSO) != 0)
        return TC_ACT_SHOT;
    return redirect(ifindex, (flags & 0xffU) == SB_TC_PATH_DELIVERY ? BPF_F_INGRESS : 0U);
}

SEC("classifier/isolated_return")
int sing_ebpf_tc_isolated_return(struct __sk_buff *skb) { return isolated_return(skb, true); }

// Only for a netkit pair with verified device headroom in the integration
// matrix. Keep the driver workaround on the production path.
SEC("classifier/netkit_reserved_return")
int sing_ebpf_netkit_reserved_return(struct __sk_buff *skb) { return isolated_return(skb, false); }
