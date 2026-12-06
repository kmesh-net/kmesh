#include "ut_common.h"
#include "xdp_common.h"

#include <linux/bpf.h>

#include "workload/xdp.c"

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(max_entries, 2);
    __array(values, int());
} entry_call_map SEC(".maps") = {
    .values =
        {
            [0] = &xdp_authz,
        },
};

/* 10.0.0.15:23445 -> 10.1.0.15:80 */
#define SRC_IP    0x0F00000A /* 10.0.0.15 */
#define SRC_PORT  23445
#define DEST_IP   0x0F00010A /* 10.1.0.15 */
#define DEST_PORT 80

PKTGEN("xdp", "3_deny_policy_matched")
int test1_pktgen(struct xdp_md *ctx)
{
    const struct iphdr l3 = {
        .version = 4,
        .ihl = 5,
        .tot_len = 40, /* 20 bytes l3 + 20 bytes l4 + 20 bytes data */
        .id = 0x5438,
        .frag_off = bpf_htons(IP_DF),
        .ttl = 64,
        .protocol = IPPROTO_TCP,
        .saddr = SRC_IP,
        .daddr = DEST_IP,
    };
    const struct tcphdr l4 = {
        .source = bpf_htons(SRC_PORT),
        .dest = bpf_htons(DEST_PORT),
        .seq = 2922048129,
        .doff = 0, /* no options */
        .syn = 1,
        .window = 64240,
    };

    return build_xdp_packet(ctx, NULL, &l3, &l4, NULL, 0);
}

JUMP("xdp", "3_deny_policy_matched")
int test1_jump(struct xdp_md *ctx)
{
    bpf_tail_call(ctx, &entry_call_map, 0);
    return TEST_ERROR;
}

CHECK("xdp", "3_deny_policy_matched")
int test1_check(const struct xdp_md *ctx)
{
    const __u32 exp_status_code = XDP_DROP;
    test_init();
    check_xdp_packet(ctx, &exp_status_code, NULL, NULL, NULL, NULL, 0);
    test_finish();
}

PKTGEN("xdp", "4_allow_policy_matched")
int test2_pktgen(struct xdp_md *ctx)
{
    const struct iphdr l3 = {
        .version = 4,
        .ihl = 5,
        .tot_len = 40, /* 20 bytes l3 + 20 bytes l4 + 20 bytes data */
        .id = 0x5438,
        .frag_off = bpf_htons(IP_DF),
        .ttl = 64,
        .protocol = IPPROTO_TCP,
        .saddr = SRC_IP,
        .daddr = DEST_IP,
    };
    const struct tcphdr l4 = {
        .source = bpf_htons(SRC_PORT),
        .dest = bpf_htons(DEST_PORT),
        .seq = 2922048129,
        .doff = 0, /* no options */
        .syn = 1,
        .window = 64240,
    };

    return build_xdp_packet(ctx, NULL, &l3, &l4, NULL, 0);
}

JUMP("xdp", "4_allow_policy_matched")
int test2_jump(struct xdp_md *ctx)
{
    bpf_tail_call(ctx, &entry_call_map, 0);
    return TEST_ERROR;
}

CHECK("xdp", "4_allow_policy_matched")
int test2_check(const struct xdp_md *ctx)
{
    const __u32 exp_status_code = XDP_PASS;
    test_init();
    check_xdp_packet(ctx, &exp_status_code, NULL, NULL, NULL, NULL, 0);
    test_finish();
}

/*
 * Tests 5-7 use an ALLOW policy for port 80 on workload 10.1.0.15.
 * Tests 5 and 6 send packets that answer a connection opened by the
 * workload itself: 10.0.0.15:80 -> 10.1.0.15:23445. The policy only covers
 * inbound connections, so these packets must pass.
 */
#define PEER_PORT        80
#define LOCAL_PORT       23445
#define NOT_ALLOWED_PORT 8080

static __always_inline int build_tcp_packet(struct xdp_md *ctx, __u16 sport, __u16 dport, struct tcphdr *l4)
{
    const struct iphdr l3 = {
        .version = 4,
        .ihl = 5,
        .tot_len = 40, /* 20 bytes l3 + 20 bytes l4 */
        .id = 0x5438,
        .frag_off = bpf_htons(IP_DF),
        .ttl = 64,
        .protocol = IPPROTO_TCP,
        .saddr = SRC_IP,
        .daddr = DEST_IP,
    };

    l4->source = bpf_htons(sport);
    l4->dest = bpf_htons(dport);
    l4->seq = 2922048129;
    l4->window = 64240;

    return build_xdp_packet(ctx, NULL, &l3, l4, NULL, 0);
}

PKTGEN("xdp", "5_allow_policy_reply_syn_ack")
int test5_pktgen(struct xdp_md *ctx)
{
    struct tcphdr l4 = {
        .syn = 1,
        .ack = 1,
    };
    return build_tcp_packet(ctx, PEER_PORT, LOCAL_PORT, &l4);
}

JUMP("xdp", "5_allow_policy_reply_syn_ack")
int test5_jump(struct xdp_md *ctx)
{
    bpf_tail_call(ctx, &entry_call_map, 0);
    return TEST_ERROR;
}

CHECK("xdp", "5_allow_policy_reply_syn_ack")
int test5_check(const struct xdp_md *ctx)
{
    const __u32 exp_status_code = XDP_PASS;
    test_init();
    check_xdp_packet(ctx, &exp_status_code, NULL, NULL, NULL, NULL, 0);
    test_finish();
}

PKTGEN("xdp", "6_allow_policy_reply_data")
int test6_pktgen(struct xdp_md *ctx)
{
    struct tcphdr l4 = {
        .ack = 1,
        .psh = 1,
    };
    return build_tcp_packet(ctx, PEER_PORT, LOCAL_PORT, &l4);
}

JUMP("xdp", "6_allow_policy_reply_data")
int test6_jump(struct xdp_md *ctx)
{
    bpf_tail_call(ctx, &entry_call_map, 0);
    return TEST_ERROR;
}

CHECK("xdp", "6_allow_policy_reply_data")
int test6_check(const struct xdp_md *ctx)
{
    const __u32 exp_status_code = XDP_PASS;
    test_init();
    check_xdp_packet(ctx, &exp_status_code, NULL, NULL, NULL, NULL, 0);
    test_finish();
}

/* A new inbound connection to a port the policy does not allow is still dropped. */
PKTGEN("xdp", "7_allow_policy_unmatched_syn")
int test7_pktgen(struct xdp_md *ctx)
{
    struct tcphdr l4 = {
        .syn = 1,
    };
    return build_tcp_packet(ctx, LOCAL_PORT, NOT_ALLOWED_PORT, &l4);
}

JUMP("xdp", "7_allow_policy_unmatched_syn")
int test7_jump(struct xdp_md *ctx)
{
    bpf_tail_call(ctx, &entry_call_map, 0);
    return TEST_ERROR;
}

CHECK("xdp", "7_allow_policy_unmatched_syn")
int test7_check(const struct xdp_md *ctx)
{
    const __u32 exp_status_code = XDP_DROP;
    test_init();
    check_xdp_packet(ctx, &exp_status_code, NULL, NULL, NULL, NULL, 0);
    test_finish();
}
