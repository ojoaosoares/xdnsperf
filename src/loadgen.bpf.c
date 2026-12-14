// SPDX-License-Identifier: GPL-2.0
/*
 * xdp-dns-loadgen — eBPF side
 *
 * Two XDP programs:
 *   1. dns_mutator  — invoked via bpf_prog_test_run; randomises UDP src-port
 *                     and DNS TxID, fixes checksum, returns XDP_TX.
 *   2. dns_receiver — attached to the physical NIC ingress; redirects DNS
 *                     responses (UDP src-port 53) to an AF_XDP ring.
 *
 * Maps:
 *   xsk_map    – BPF_MAP_TYPE_XSKMAP  (one slot, queue 0)
 *   stats_map  – BPF_MAP_TYPE_PERCPU_ARRAY  (4 counters)
 */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/* ------------------------------------------------------------------ */
/* Stats counter indices                                                */
/* ------------------------------------------------------------------ */
#define STAT_TX_SENT      0   /* packets sent by mutator                */
#define STAT_RX_RECEIVED  1   /* DNS responses redirected to XSK        */
#define STAT_RX_DROPPED   2   /* non-DNS packets dropped at receiver     */
#define STAT_TX_FAIL      3   /* XDP_ABORTED / parse failures            */
#define NUM_STATS         4

/* ------------------------------------------------------------------ */
/* Maps                                                                 */
/* ------------------------------------------------------------------ */
struct {
    __uint(type, BPF_MAP_TYPE_XSKMAP);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u32);
} xsk_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, NUM_STATS);
    __type(key, __u32);
    __type(value, __u64);
} stats_map SEC(".maps");

/* ------------------------------------------------------------------ */
/* Helpers                                                              */
/* ------------------------------------------------------------------ */
static __always_inline void stats_inc(__u32 idx)
{
    __u64 *val = bpf_map_lookup_elem(&stats_map, &idx);
    if (val)
        __sync_fetch_and_add(val, 1);
}

/*
 * Incremental one's-complement checksum update.
 * Replace old 16-bit word with new 16-bit word inside an existing checksum.
 *   new_csum = ~(~old_csum - old_val + new_val)
 * Both old_val and new_val must be in network byte order.
 */
static __always_inline __u16 csum_update(__u16 old_csum, __u16 old_val,
                                          __u16 new_val)
{
    __u32 csum = (~old_csum & 0xffff) + (~old_val & 0xffff) + new_val;
    csum = (csum >> 16) + (csum & 0xffff);
    csum += (csum >> 16);
    return (__u16)(~csum);
}

/* ------------------------------------------------------------------ */
/* DNS header (minimal, network-byte-order fields we care about)       */
/* ------------------------------------------------------------------ */
struct dnshdr {
    __u16 txid;
    __u16 flags;
    __u16 qdcount;
    __u16 ancount;
    __u16 nscount;
    __u16 arcount;
};

/* ------------------------------------------------------------------ */
/* Program 1 — DNS_MUTATOR                                             */
/*                                                                      */
/* Called via bpf_prog_test_run_opts on a template packet.              */
/* Randomises UDP src-port + DNS TxID, updates checksum incrementally,  */
/* then returns XDP_TX to eject the packet directly onto the wire.      */
/* ------------------------------------------------------------------ */
SEC("xdp")
int dns_mutator(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    /* ---- Ethernet ---- */
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        goto aborted;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        goto aborted;

    /* ---- IPv4 ---- */
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        goto aborted;
    if (ip->protocol != IPPROTO_UDP)
        goto aborted;

    /* ---- UDP ---- */
    struct udphdr *udp = (void *)ip + (ip->ihl * 4);
    if ((void *)(udp + 1) > data_end)
        goto aborted;

    /* ---- DNS header ---- */
    struct dnshdr *dns = (void *)(udp + 1);
    if ((void *)(dns + 1) > data_end)
        goto aborted;

    /* Generate entropy */
    __u32 rnd = bpf_get_prandom_u32();

    /* --- Randomise UDP source port (keep > 1024) --- */
    __u16 old_sport = udp->source;
    __u16 new_sport = bpf_htons((__u16)((rnd & 0xBFFF) | 0x4000)); /* 0x4000–0xFFFF */
    udp->source = new_sport;

    /* --- Randomise DNS Transaction ID --- */
    __u16 old_txid = dns->txid;
    __u16 new_txid = bpf_htons((__u16)(rnd >> 16));
    dns->txid = new_txid;

    /*
     * UDP checksum — incremental update for BOTH changed fields.
     * If checksum is 0 we leave it (checksum disabled).
     */
    if (udp->check != 0) {
        __u16 csum = udp->check;
        csum = csum_update(csum, old_sport, new_sport);
        csum = csum_update(csum, old_txid,  new_txid);
        /* RFC 768: checksum 0 means disabled; use 0xFFFF when result is 0 */
        udp->check = (csum == 0) ? 0xFFFF : csum;
    }

    stats_inc(STAT_TX_SENT);
    return XDP_TX;

aborted:
    stats_inc(STAT_TX_FAIL);
    return XDP_ABORTED;
}

/* ------------------------------------------------------------------ */
/* Program 2 — DNS_RECEIVER                                            */
/*                                                                      */
/* Attached to physical NIC ingress.                                    */
/* Filters: ETH_P_IP + IPPROTO_UDP + src_port == 53                    */
/* Redirects matching packets to AF_XDP socket (queue 0 in xsk_map).   */
/* All other traffic passes through normally.                           */
/* ------------------------------------------------------------------ */
SEC("xdp")
int dns_receiver(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    /* ---- Ethernet ---- */
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    /* ---- IPv4 ---- */
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;
    if (ip->protocol != IPPROTO_UDP)
        return XDP_PASS;

    /* ---- UDP ---- */
    struct udphdr *udp = (void *)ip + (ip->ihl * 4);
    if ((void *)(udp + 1) > data_end)
        return XDP_PASS;

    /* Must NOT be a query destined to local DNS server (port 53) */
    if (udp->dest == bpf_htons(53))
        return XDP_PASS;

    /* Only packets from DNS server port 53 */
    if (udp->source != bpf_htons(53))
        return XDP_PASS;

    /* Strictly DNS responses only: check DNS header and QR flag (0x8000) */
    struct dnshdr *dns = (void *)(udp + 1);
    if ((void *)(dns + 1) > data_end)
        return XDP_PASS;

    if ((bpf_ntohs(dns->flags) & 0x8000) == 0)
        return XDP_PASS;

    stats_inc(STAT_RX_RECEIVED);

    /* Redirect to AF_XDP socket at queue index */
    return bpf_redirect_map(&xsk_map, ctx->rx_queue_index, XDP_PASS);
}

char LICENSE[] SEC("license") = "GPL";
