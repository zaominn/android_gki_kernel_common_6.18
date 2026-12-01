// SPDX-License-Identifier: GPL-2.0-only
#ifndef BRUTAL_H
#define BRUTAL_H

#include <linux/version.h>
#include <linux/refcount.h>
#include <linux/spinlock.h>
#include <net/tcp.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
#error "TCP Brutal requires Linux 5.10 or later"
#endif

#define BRUTAL_VERSION_MAJOR 2
#define BRUTAL_VERSION_MINOR 0
#define BRUTAL_VERSION_PATCH 1
#define BRUTAL_VERSION ((BRUTAL_VERSION_MAJOR << 16) | (BRUTAL_VERSION_MINOR << 8) | BRUTAL_VERSION_PATCH)

#define TCP_BRUTAL_PARAMS 23301
#define TCP_BRUTAL_VERSION 23302

#define INIT_PACING_RATE 125000
#define INIT_CWND_GAIN 20

#define MIN_PACING_RATE 62500
#define MAX_PACING_RATE 125000000000ULL
#define MIN_CWND_GAIN 5
#define MAX_CWND_GAIN 80
#define MIN_CWND 4

#define PKT_INFO_SLOTS 4

struct brutal_pkt_info
{
    u32 sec;
    u32 acked;
    u32 losses;
};

struct brutal_group
{
    struct hlist_node node;
    refcount_t refcnt;
    spinlock_t lock;
    u64 id;
    kuid_t uid;
    struct net *net;

    u64 rate;
    u32 cwnd_gain;
    u8 locked;
    u32 members;
    u64 sent_bytes;
    u64 next_ns;
};

struct brutal
{
    u64 rate;
    u32 cwnd_gain;
    u32 ack_rate;
    struct brutal_group *group;

    u64 resv_start_ns;
    u64 resv_bytes;
    u64 resv_bytes_sent;

    struct brutal_pkt_info slots[PKT_INFO_SLOTS];
};

struct brutal_params
{
    u64 rate;
    u32 cwnd_gain;
    u64 group_id;
} __packed;

#define BRUTAL_PARAMS_V1_SIZE offsetof(struct brutal_params, group_id)

extern struct tcp_congestion_ops tcp_brutal_ops;
void brutal_update_rate(struct sock *sk);

struct brutal_group *brutal_group_alloc(u64 id);
void brutal_group_put(struct brutal_group *g);
void brutal_group_join(struct brutal *brutal, struct brutal_group *g);
void brutal_group_leave(struct brutal *brutal);
void brutal_sockopt_init(void);
void brutal_sockopt_install(struct sock *sk);
void brutal_sockopt_uninstall(struct sock *sk);

void brutal_apply_rule(struct sock *sk, struct brutal *brutal);
int brutal_rules_init(void);
void brutal_rules_exit(void);

#endif
