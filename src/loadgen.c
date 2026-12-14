// SPDX-License-Identifier: GPL-2.0
/*
 * xdnsperf — Multi-Core Ultra-High-Performance DNS Load Generator
 *
 * Designed to saturate 10GbE / 40GbE / 100GbE links without client CPU bottlenecking.
 *
 * Architecture:
 *   - Multi-Worker (-c <threads>): Allocates dedicated AF_XDP sockets per queue/core.
 *   - TX: Zero-overhead AF_XDP TX ring with UMEM batching, fast Xorshift32 PRNG,
 *         incremental UDP checksum updates, and zero mutex contention.
 *   - RX: eBPF XDP hook (dns_receiver) redirecting UDP:53 ingress traffic via
 *         bpf_redirect_map across hardware RSS queues directly to AF_XDP RX rings.
 *   - Latency: Dedicated lock-free per-worker TxID timestamp table in CPU L2 cache,
 *              aggregated asynchronously without locking in the fast path.
 *   - Output: Real-time 1s stats and final summary in dnsperf-compatible format.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <pthread.h>
#include <sched.h>
#include <math.h>
#include <getopt.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <linux/bpf.h>
#include <linux/if_xdp.h>
#include <linux/if_link.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "loadgen.skel.h"

/* ------------------------------------------------------------------ */
/* Defaults and Constants                                              */
/* ------------------------------------------------------------------ */
#define DNS_PORT              53
#define DEFAULT_IFACE         "enp1s0f0"
#define DEFAULT_SERVER_IP     "192.168.0.1"
#define DEFAULT_DOMAIN        "example.com"
#define DEFAULT_DURATION      30
#define DEFAULT_RATE          0           /* 0 = unlimited                 */
#define DEFAULT_BATCH         256
#define DEFAULT_CLIENTS       1
#define MAX_WORKERS           32

/* Per-Worker UMEM Configuration */
#define FRAME_SIZE            4096
#define NUM_FRAMES            32768       /* 128 MiB per worker UMEM       */
#define UMEM_SIZE             ((uint64_t)NUM_FRAMES * FRAME_SIZE)
#define RX_FRAMES_COUNT       (NUM_FRAMES / 2)
#define TX_FRAMES_COUNT       (NUM_FRAMES / 2)

#define RING_SIZE_RX          4096
#define RING_SIZE_TX          4096
#define RING_SIZE_FILL        4096
#define RING_SIZE_COMP        4096

#define SOL_XDP               283

#ifndef XDP_FLAGS_SKB_MODE
#define XDP_FLAGS_SKB_MODE    (1U << 1)
#endif
#ifndef XDP_FLAGS_DRV_MODE
#define XDP_FLAGS_DRV_MODE    (1U << 2)
#endif

/* ------------------------------------------------------------------ */
/* High-Resolution Latency Histogram                                  */
/* ------------------------------------------------------------------ */
#define LAT_BUCKETS           5000000     /* 0 to 5,000,000 µs (1 µs res, 5.0s max, dnsperf -t 5 equiv) */

typedef struct {
    uint64_t counts[LAT_BUCKETS];
    uint64_t total;
    uint64_t sum_us;
    uint64_t min_us;
    uint64_t max_us;
} LatencyHist;

static void lat_init(LatencyHist *h)
{
    memset(h, 0, sizeof(*h));
    h->min_us = UINT64_MAX;
}

static inline void lat_record(LatencyHist *h, uint64_t us)
{
    uint64_t bucket = (us < LAT_BUCKETS) ? us : (LAT_BUCKETS - 1);
    __atomic_fetch_add(&h->counts[bucket], 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&h->total, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&h->sum_us, us, __ATOMIC_RELAXED);
    if (us < h->min_us) h->min_us = us;
    if (us > h->max_us) h->max_us = us;
}

static double lat_percentile(const LatencyHist *h, double p)
{
    uint64_t actual_total = 0;
    for (int i = 0; i < LAT_BUCKETS; i++)
        actual_total += h->counts[i];
    if (actual_total == 0) return 0.0;
    uint64_t target = (uint64_t)(actual_total * p / 100.0);
    if (target == 0) target = 1;
    uint64_t cum = 0;
    for (int i = 0; i < LAT_BUCKETS; i++) {
        cum += h->counts[i];
        if (cum >= target)
            return (double)i / 1000.0;
    }
    return (double)(LAT_BUCKETS - 1) / 1000.0;
}

static double lat_mean(const LatencyHist *h)
{
    if (h->total == 0) return 0.0;
    return (double)h->sum_us / h->total / 1000.0;
}

static double lat_stdev(const LatencyHist *h)
{
    if (h->total < 2) return 0.0;
    double mean_us = (double)h->sum_us / h->total;
    double var = 0.0;
    for (int i = 0; i < LAT_BUCKETS; i++) {
        if (!h->counts[i]) continue;
        double diff = (double)i - mean_us;
        var += h->counts[i] * diff * diff;
    }
    return sqrt(var / h->total) / 1000.0;
}

/* ------------------------------------------------------------------ */
/* XSK Rings Data Structure                                           */
/* ------------------------------------------------------------------ */
typedef struct {
    uint8_t  *map;
    uint64_t  map_size;
    uint32_t *producer;
    uint32_t *consumer;
    uint32_t *flags;
    void     *ring;
    uint32_t  size;
    uint32_t  mask;
} XskRing;

typedef struct {
    int       fd;
    void     *umem_area;
    uint64_t  umem_size;

    XskRing   fill;
    XskRing   rx;
    XskRing   tx;
    XskRing   comp;

    uint64_t  tx_frame_idx;
} XskSocket;

static inline uint64_t get_time_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static inline uint16_t csum16(const void *buf, int len)
{
    uint32_t sum = 0;
    const uint16_t *p = buf;
    while (len > 1) { sum += *p++; len -= 2; }
    if (len == 1) sum += *(const uint8_t *)p;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return ~sum;
}

static inline uint16_t csum_update16(uint16_t old_csum, uint16_t old_val, uint16_t new_val)
{
    uint32_t csum = (~old_csum & 0xffff) + (~old_val & 0xffff) + new_val;
    csum = (csum >> 16) + (csum & 0xffff);
    csum += (csum >> 16);
    return (uint16_t)(~csum);
}

static inline uint32_t fast_rand32(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

/* ------------------------------------------------------------------ */
/* DNS Packet Template Builder                                        */
/* ------------------------------------------------------------------ */
typedef struct __attribute__((packed)) {
    uint16_t txid;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
} DnsHdr;

static int build_dns_query_packet(uint8_t *buf, int max_len,
                                  const uint8_t src_mac[6],
                                  const uint8_t dst_mac[6],
                                  uint32_t src_ip, uint32_t dst_ip,
                                  uint16_t src_port,
                                  const char *domain,
                                  int *out_ts_offset)
{
    if (max_len < 256) return -1;
    memset(buf, 0, max_len);

    struct ether_header *eth = (struct ether_header *)buf;
    memcpy(eth->ether_shost, src_mac, 6);
    memcpy(eth->ether_dhost, dst_mac, 6);
    eth->ether_type = htons(ETHERTYPE_IP);

    struct iphdr *ip = (struct iphdr *)(eth + 1);
    struct udphdr *udp = (struct udphdr *)(ip + 1);
    DnsHdr *dns = (DnsHdr *)(udp + 1);
    uint8_t *qname_ptr = (uint8_t *)(dns + 1);

    char tmp[256];
    strncpy(tmp, domain, 255);
    tmp[255] = 0;
    uint8_t *p = qname_ptr;
    char *tok = strtok(tmp, ".");
    while (tok) {
        int l = strlen(tok);
        if (l > 63) l = 63;
        *p++ = (uint8_t)l;
        memcpy(p, tok, l);
        p += l;
        tok = strtok(NULL, ".");
    }
    *p++ = 0;

    *p++ = 0; *p++ = 1; /* Type A */
    *p++ = 0; *p++ = 1; /* Class IN */

    /* EDNS0 OPT Resource Record (RFC 6891 + RFC 7873 Option 10 Cookie) */
    /* Matches dnspyre / dnsperf: --ednsopt=10:11223344556677889900aabb */
    /* Provides 27 payload bytes allowing Netronome SmartNIC in-place tail shrinkage */
    *p++ = 0;              /* Root name (0x00) */
    *p++ = 0; *p++ = 41;   /* Type: OPT (41 = 0x0029) */
    *p++ = 0x10; *p++ = 0; /* UDP payload size: 4096 (0x1000) */
    *p++ = 0;              /* Extended RCODE: 0 */
    *p++ = 0;              /* EDNS version: 0 */
    *p++ = 0; *p++ = 0;    /* Z flags: 0 */
    *p++ = 0; *p++ = 20;   /* RDLENGTH: 20 (4B option header + 16B cookie) */
    *p++ = 0; *p++ = 10;   /* Option Code: 10 (DNS Cookie) */
    *p++ = 0; *p++ = 16;   /* Option Length: 16 bytes */
    /* 16 bytes RFC 7873 cookie (8B client + 8B server) -> 31 bytes total padding for adjust_tail */
    static const uint8_t cookie[16] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
    };
    memcpy(p, cookie, 16);
    p += 16;

    if (out_ts_offset) *out_ts_offset = 0;

    int dns_len = p - (uint8_t *)dns;
    int udp_len = sizeof(struct udphdr) + dns_len;
    int ip_len  = sizeof(struct iphdr) + udp_len;
    int tot_len = sizeof(struct ether_header) + ip_len;

    dns->txid    = htons(0x1337);
    dns->flags   = htons(0x0100);
    dns->qdcount = htons(1);
    dns->arcount = htons(1);

    udp->source = htons(src_port);
    udp->dest   = htons(DNS_PORT);
    udp->len    = htons(udp_len);
    udp->check  = 0;

    ip->ihl      = 5;
    ip->version  = 4;
    ip->tos      = 0;
    ip->tot_len  = htons(ip_len);
    ip->id       = htons(0x4242);
    ip->frag_off = 0;
    ip->ttl      = 64;
    ip->protocol = IPPROTO_UDP;
    ip->saddr    = src_ip;
    ip->daddr    = dst_ip;
    ip->check    = 0;
    ip->check    = csum16(ip, sizeof(struct iphdr));

    return tot_len;
}

/* ------------------------------------------------------------------ */
/* Forward declarations                                               */
/* ------------------------------------------------------------------ */
struct LoadgenApp;

#define MAX_WINDOW_TRACK      65536

typedef struct {
    uint16_t txid;
    uint64_t send_ns;
} PendingQuery;

/* ------------------------------------------------------------------ */
/* Per-Client / Worker Structure                                      */
/* ------------------------------------------------------------------ */
typedef struct {
    int                id;             /* 0 .. num_clients-1 */
    int                queue_id;       /* NIC queue */
    struct LoadgenApp *app;

    /* AF_XDP socket & UMEM */
    XskSocket          xsk;

    /* Per-worker lock-free latency histogram */
    LatencyHist        lat;
    LatencyHist        lat_hw;   /* SmartNIC Hardware Cache Hits (ip->ttl == 255) */
    LatencyHist        lat_drv;  /* Driver Cache Hits (ip->ttl == 128) */
    LatencyHist        lat_usr;  /* Userspace Resolver Hits (ip->ttl == 64 or other) */
    LatencyHist        lat_miss; /* Fallback Misses to Host (ip->ttl != 255) */

    /* Per-worker atomic counters */
    volatile uint64_t  tx_sent;
    volatile uint64_t  rx_received;
    volatile uint64_t  timeouts;

    /* Closed-loop in-flight tracking FIFO */
    PendingQuery       pending_ring[MAX_WINDOW_TRACK];
    uint32_t           pending_head;
    uint32_t           pending_tail;
    volatile int       in_flight_count;

    /* Worker threads */
    pthread_t          tx_tid;
    pthread_t          rx_tid;

    /* Per-worker PRNG state */
    uint32_t           rng_state;
    uint16_t           tx_seq;

    /* Per-worker TxID timestamp tracking table (65536 entries = 512KB) */
    uint64_t           tx_timestamps[65536];
    uint16_t           frame_lens[NUM_FRAMES];
    uint16_t           ts_offsets[NUM_FRAMES];
} XskWorker;

/* ------------------------------------------------------------------ */
/* Global Application State                                           */
/* ------------------------------------------------------------------ */
typedef struct LoadgenApp {
    volatile bool      running;

    /* Options */
    char               ifname[IFNAMSIZ];
    int                ifindex;
    char               server_ip[64];
    char               domain[256];
    char               trace_file[256];
    int                duration_s;
    int                warmup_s;
    uint64_t           target_rate;
    int                batch_size;
    int                num_clients;
    bool               csv_output;
    bool               busy_wait;

    /* Closed-Loop Options */
    bool               closed_loop;
    int                window_size;
    int                timeout_ms;

    uint8_t            src_mac[6];
    uint8_t            dst_mac[6];
    uint32_t           src_ip;
    uint32_t           dst_ip;

    /* Template */
    uint8_t            template_buf[512];
    int                template_len;
    int                ts_offset;

    /* BPF Skeleton & Objects */
    struct loadgen_bpf *skel;
    int                prog_recv_fd;
    int                xsk_map_fd;
    int                attach_flags;

    /* Workers */
    XskWorker          workers[MAX_WORKERS];

    /* Flow steering rule ID (only when num_clients == 1) */
    int                flow_rule_id;

    /* Multi-queue routing multiplexer */
    int                worker_shift;
    uint16_t           worker_seq_mask;
    uint8_t            worker_id_mask;
} LoadgenApp;

static LoadgenApp g_app;

static void sig_handler(int sig)
{
    (void)sig;
    g_app.running = false;
}

/* ------------------------------------------------------------------ */
/* AF_XDP Ring MMAP Helper                                            */
/* ------------------------------------------------------------------ */
static int xsk_mmap_ring(int fd, int opt, XskRing *ring, uint32_t size)
{
    struct xdp_mmap_offsets mmap_off;
    socklen_t optlen = sizeof(mmap_off);

    if (getsockopt(fd, SOL_XDP, XDP_MMAP_OFFSETS, &mmap_off, &optlen) < 0)
        return -errno;

    struct xdp_ring_offset off;
    uint64_t pgoff;
    uint64_t desc_size;

    switch (opt) {
    case XDP_UMEM_FILL_RING:
        off = mmap_off.fr;
        pgoff = XDP_UMEM_PGOFF_FILL_RING;
        desc_size = sizeof(uint64_t);
        break;
    case XDP_UMEM_COMPLETION_RING:
        off = mmap_off.cr;
        pgoff = XDP_UMEM_PGOFF_COMPLETION_RING;
        desc_size = sizeof(uint64_t);
        break;
    case XDP_RX_RING:
        off = mmap_off.rx;
        pgoff = XDP_PGOFF_RX_RING;
        desc_size = sizeof(struct xdp_desc);
        break;
    case XDP_TX_RING:
        off = mmap_off.tx;
        pgoff = XDP_PGOFF_TX_RING;
        desc_size = sizeof(struct xdp_desc);
        break;
    default:
        return -EINVAL;
    }

    uint64_t map_size = off.desc + size * desc_size;
    void *map = mmap(NULL, map_size, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_POPULATE, fd, pgoff);
    if (map == MAP_FAILED)
        return -errno;

    ring->map      = map;
    ring->map_size = map_size;
    ring->producer = map + off.producer;
    ring->consumer = map + off.consumer;
    ring->flags    = map + off.flags;
    ring->ring     = map + off.desc;
    ring->size     = size;
    ring->mask     = size - 1;
    return 0;
}

typedef struct {
    uint16_t len;
    uint8_t  data[256];
} TraceQueryPkt;

static TraceQueryPkt *g_trace_pkts = NULL;
static uint32_t       g_trace_capacity = 0;
static uint32_t       g_num_trace_pkts = 0;

static int load_trace_file(LoadgenApp *app, const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        perror("fopen trace file");
        return -1;
    }

    char line[512];
    g_num_trace_pkts = 0;
    while (fgets(line, sizeof(line), f)) {
        char dom[256] = {0};
        if (sscanf(line, "%255s", dom) == 1) {
            int l = strlen(dom);
            if (l > 0 && dom[l-1] == '.') dom[l-1] = 0;
            l = strlen(dom);
            if (l == 0) continue;

            if (g_num_trace_pkts >= g_trace_capacity) {
                uint32_t new_cap = (g_trace_capacity == 0) ? 131072 : g_trace_capacity * 2;
                TraceQueryPkt *tmp = realloc(g_trace_pkts, (size_t)new_cap * sizeof(TraceQueryPkt));
                if (!tmp) {
                    fprintf(stderr, "Out of memory allocating trace packets!\n");
                    break;
                }
                g_trace_pkts = tmp;
                g_trace_capacity = new_cap;
            }

            int ts_off = 0;
            int plen = build_dns_query_packet(g_trace_pkts[g_num_trace_pkts].data,
                                              sizeof(g_trace_pkts[g_num_trace_pkts].data),
                                              app->src_mac, app->dst_mac,
                                              app->src_ip, app->dst_ip,
                                              55555, dom, &ts_off);
            if (plen > 0) {
                g_trace_pkts[g_num_trace_pkts].len = (uint16_t)plen;
                g_num_trace_pkts++;
            }
        }
    }

    fclose(f);

    printf("Carregadas %u queries da trace '%s' sem desduplicacao (Memoria: %.2f MB)\n",
           g_num_trace_pkts, path,
           (double)(g_num_trace_pkts * sizeof(TraceQueryPkt)) / (1024.0 * 1024.0));
    return g_num_trace_pkts;
}

static int init_xsk_worker(XskWorker *w)
{
    XskSocket *xsk = &w->xsk;
    LoadgenApp *app = w->app;
    int ret;

    /* 1. Create socket */
    xsk->fd = socket(AF_XDP, SOCK_RAW, 0);
    if (xsk->fd < 0) {
        perror("socket(AF_XDP)");
        return -errno;
    }

    /* 2. Allocate UMEM */
    xsk->umem_size = UMEM_SIZE;
    xsk->umem_area = mmap(NULL, xsk->umem_size, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (xsk->umem_area == MAP_FAILED) {
        perror("mmap UMEM");
        close(xsk->fd);
        return -errno;
    }

    /* 3. Register UMEM */
    struct xdp_umem_reg reg = {
        .addr       = (uint64_t)xsk->umem_area,
        .len        = xsk->umem_size,
        .chunk_size = FRAME_SIZE,
        .headroom   = 0,
        .flags      = 0,
    };
    ret = setsockopt(xsk->fd, SOL_XDP, XDP_UMEM_REG, &reg, sizeof(reg));
    if (ret < 0) {
        perror("setsockopt XDP_UMEM_REG");
        return -errno;
    }

    /* 4. Configure ring sizes */
    uint32_t fill_sz = RING_SIZE_FILL;
    uint32_t comp_sz = RING_SIZE_COMP;
    uint32_t rx_sz   = RING_SIZE_RX;
    uint32_t tx_sz   = RING_SIZE_TX;

    setsockopt(xsk->fd, SOL_XDP, XDP_UMEM_FILL_RING, &fill_sz, sizeof(fill_sz));
    setsockopt(xsk->fd, SOL_XDP, XDP_UMEM_COMPLETION_RING, &comp_sz, sizeof(comp_sz));
    setsockopt(xsk->fd, SOL_XDP, XDP_RX_RING, &rx_sz, sizeof(rx_sz));
    setsockopt(xsk->fd, SOL_XDP, XDP_TX_RING, &tx_sz, sizeof(tx_sz));

    /* 5. Memory map rings */
    if (xsk_mmap_ring(xsk->fd, XDP_UMEM_FILL_RING, &xsk->fill, fill_sz) < 0 ||
        xsk_mmap_ring(xsk->fd, XDP_UMEM_COMPLETION_RING, &xsk->comp, comp_sz) < 0 ||
        xsk_mmap_ring(xsk->fd, XDP_RX_RING, &xsk->rx, rx_sz) < 0 ||
        xsk_mmap_ring(xsk->fd, XDP_TX_RING, &xsk->tx, tx_sz) < 0) {
        fprintf(stderr, "Error mmapping XSK rings for worker %d\n", w->id);
        return -1;
    }

    /* 6. Populate Fill Ring with RX frames */
    uint32_t f_prod = *xsk->fill.producer;
    uint64_t *fill_ring = (uint64_t *)xsk->fill.ring;
    for (uint32_t i = 0; i < xsk->fill.size; i++) {
        fill_ring[(f_prod + i) & xsk->fill.mask] = (uint64_t)i * FRAME_SIZE;
    }
    __sync_synchronize();
    *xsk->fill.producer = f_prod + xsk->fill.size;

    /* 7. Pre-populate TX frames with DNS queries */
    for (uint32_t i = RX_FRAMES_COUNT; i < NUM_FRAMES; i++) {
        uint8_t *frame = (uint8_t *)xsk->umem_area + (uint64_t)i * FRAME_SIZE;
        if (g_num_trace_pkts > 0) {
            uint32_t idx = ((uint32_t)w->id * TX_FRAMES_COUNT + (i - RX_FRAMES_COUNT)) % g_num_trace_pkts;
            memcpy(frame, g_trace_pkts[idx].data, g_trace_pkts[idx].len);
            w->frame_lens[i] = g_trace_pkts[idx].len;
            w->ts_offsets[i] = 0;
        } else {
            memcpy(frame, app->template_buf, app->template_len);
            w->frame_lens[i] = app->template_len;
            w->ts_offsets[i] = app->ts_offset;
        }
    }
    xsk->tx_frame_idx = RX_FRAMES_COUNT;

    /* 8. Bind socket to interface queue */
    struct sockaddr_xdp sxdp = {
        .sxdp_family   = AF_XDP,
        .sxdp_ifindex  = app->ifindex,
        .sxdp_queue_id = w->queue_id,
        .sxdp_flags    = XDP_ZEROCOPY,
    };
    if (bind(xsk->fd, (struct sockaddr *)&sxdp, sizeof(sxdp)) < 0) {
        sxdp.sxdp_flags = XDP_COPY;
        if (bind(xsk->fd, (struct sockaddr *)&sxdp, sizeof(sxdp)) < 0) {
            sxdp.sxdp_flags = 0;
            if (bind(xsk->fd, (struct sockaddr *)&sxdp, sizeof(sxdp)) < 0) {
                perror("bind(AF_XDP)");
                return -errno;
            }
        }
    }

    /* 9. Register socket in BPF xsk_map at key = queue_id */
    uint32_t qkey = w->queue_id;
    if (bpf_map_update_elem(app->xsk_map_fd, &qkey, &xsk->fd, BPF_ANY) < 0) {
        perror("bpf_map_update_elem(xsk_map)");
        return -errno;
    }

    lat_init(&w->lat);
    lat_init(&w->lat_hw);
    lat_init(&w->lat_drv);
    lat_init(&w->lat_usr);
    lat_init(&w->lat_miss);
    w->rng_state = (uint32_t)time(NULL) ^ (w->id * 0x9e3779b9) ^ getpid();

    return 0;
}

/* ------------------------------------------------------------------ */
/* Flow Steering Setup / Cleanup                                      */
/* ------------------------------------------------------------------ */
static void setup_flow_steering(LoadgenApp *app)
{
    if (app->num_clients == 1) {
        char cmd[256];
        snprintf(cmd, sizeof(cmd),
                 "ethtool -N %s flow-type udp4 src-port 53 action 0 2>&1",
                 app->ifname);
        FILE *fp = popen(cmd, "r");
        if (!fp) return;
        char out[128] = {0};
        if (fgets(out, sizeof(out), fp)) {
            char *id_str = strstr(out, "rule with ID");
            if (id_str) {
                app->flow_rule_id = atoi(id_str + 13);
                printf("Configured flow steering (DNS replies -> queue 0, rule ID %d)\n",
                       app->flow_rule_id);
            }
        }
        pclose(fp);
    } else {
        /* Multi-queue: enable receive-hashing for hardware RSS across all queues */
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "ethtool -X %s equal %d >/dev/null 2>&1", app->ifname, app->num_clients);
        system(cmd);
        snprintf(cmd, sizeof(cmd), "ethtool -K %s rxhash on >/dev/null 2>&1", app->ifname);
        system(cmd);
        printf("Configured multi-queue RSS: hardware distributes replies across %d queues\n",
               app->num_clients);
    }
}

static void cleanup_flow_steering(LoadgenApp *app)
{
    if (app->num_clients == 1) {
        if (app->flow_rule_id >= 0) {
            char cmd[256];
            snprintf(cmd, sizeof(cmd),
                     "ethtool -U %s delete %d >/dev/null 2>&1",
                     app->ifname, app->flow_rule_id);
            system(cmd);
            app->flow_rule_id = -1;
        }
    } else {
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "ethtool -X %s default >/dev/null 2>&1", app->ifname);
        system(cmd);
    }
}

/* ------------------------------------------------------------------ */
/* Worker Threads                                                     */
/* ------------------------------------------------------------------ */
static void *rx_worker(void *arg)
{
    XskWorker *w = (XskWorker *)arg;
    LoadgenApp *app = w->app;
    XskRing *rx = &w->xsk.rx;
    XskRing *fill = &w->xsk.fill;
    void *umem = w->xsk.umem_area;
    struct pollfd pfd = { .fd = w->xsk.fd, .events = POLLIN };

    struct xdp_desc rxd[app->batch_size];

    prctl(PR_SET_TIMERSLACK, 1);

    /* Pin RX worker to sibling hyperthread */
    int num_cpus_rx = sysconf(_SC_NPROCESSORS_ONLN);
    if (num_cpus_rx > 0) {
        cpu_set_t cpuset;
        CPU_ZERO(&cpuset);
        int half = num_cpus_rx / 2;
        int target_cpu = (half > 0) ? ((w->id % half) + half) : (w->id % num_cpus_rx);
        CPU_SET(target_cpu, &cpuset);
        pthread_setaffinity_np(pthread_self(), sizeof(cpu_set_t), &cpuset);
    }

    while (app->running) {
        uint32_t cons = *rx->consumer;
        uint32_t prod = *rx->producer;
        __sync_synchronize();

        uint32_t count = prod - cons;
        if (count == 0) {
            #if defined(__x86_64__) || defined(_M_X64)
            __builtin_ia32_pause();
            #endif
            if (!app->busy_wait) {
                poll(&pfd, 1, 0); /* Non-blocking kick to driver */
            }
            continue;
        }

        if (count > (uint32_t)app->batch_size) count = app->batch_size;

        for (uint32_t i = 0; i < count; i++) {
            struct xdp_desc *d = &((struct xdp_desc *)rx->ring)[(cons + i) & rx->mask];
            rxd[i] = *d;
        }
        __sync_synchronize();
        *rx->consumer = cons + count;

        /* Process packets */
        for (uint32_t i = 0; i < count; i++) {
            uint8_t *pkt = (uint8_t *)umem + rxd[i].addr;
            uint32_t len = rxd[i].len;

            if (len >= 14 + 20 + 8 + 12) {
                struct iphdr *ip = (struct iphdr *)(pkt + 14);
                struct udphdr *udp = (struct udphdr *)(pkt + 14 + (ip->ihl * 4));
                DnsHdr *dns = (DnsHdr *)(udp + 1);
                uint16_t rx_txid = ntohs(dns->txid);

                uint8_t origin_id = (app->worker_shift < 16) ? ((rx_txid >> app->worker_shift) & app->worker_id_mask) : 0;
                uint16_t origin_seq = rx_txid & app->worker_seq_mask;

                if (origin_id < (uint8_t)app->num_clients) {
                    XskWorker *origin_w = &app->workers[origin_id];
                    uint64_t send_ns = origin_w->tx_timestamps[origin_seq];
                    if (send_ns > 0) {
                        uint64_t now_pkt = get_time_ns();
                        if (now_pkt > send_ns) {
                            uint64_t rtt_us = (now_pkt - send_ns) / 1000;
                            if (rtt_us < 5000000ULL) { /* dnsperf -t 5s limit */
                                lat_record(&origin_w->lat, rtt_us);
                                if (ip->ttl == 255) {
                                    lat_record(&origin_w->lat_hw, rtt_us);
                                } else if (ip->ttl == 128) {
                                    lat_record(&origin_w->lat_drv, rtt_us);
                                    lat_record(&origin_w->lat_miss, rtt_us);
                                } else {
                                    lat_record(&origin_w->lat_usr, rtt_us);
                                    lat_record(&origin_w->lat_miss, rtt_us);
                                }
                            }
                        }
                        origin_w->tx_timestamps[origin_seq] = 0;
                        if (app->closed_loop) {
                            __atomic_fetch_sub(&origin_w->in_flight_count, 1, __ATOMIC_RELAXED);
                        }
                        origin_w->rx_received++;
                    }
                }
            }
        }

        /* Recycle descriptors back to Fill Ring */
        uint32_t f_prod = *fill->producer;
        uint64_t *fill_ring = (uint64_t *)fill->ring;
        for (uint32_t i = 0; i < count; i++) {
            fill_ring[(f_prod + i) & fill->mask] =
                rxd[i].addr & ~((uint64_t)(FRAME_SIZE - 1));
        }
        __sync_synchronize();
        *fill->producer = f_prod + count;
    }
    return NULL;
}

static void *tx_worker(void *arg)
{
    XskWorker *w = (XskWorker *)arg;
    LoadgenApp *app = w->app;
    XskRing *tx   = &w->xsk.tx;
    XskRing *comp = &w->xsk.comp;
    void *umem    = w->xsk.umem_area;
    int batch_sz  = app->batch_size;

    prctl(PR_SET_TIMERSLACK, 1);

    /* Pin TX worker to dedicated physical core */
    int num_cpus_tx = sysconf(_SC_NPROCESSORS_ONLN);
    if (num_cpus_tx > 0) {
        cpu_set_t cpuset;
        CPU_ZERO(&cpuset);
        int half = num_cpus_tx / 2;
        int target_cpu = (half > 0) ? (w->id % half) : (w->id % num_cpus_tx);
        CPU_SET(target_cpu, &cpuset);
        pthread_setaffinity_np(pthread_self(), sizeof(cpu_set_t), &cpuset);
    }

    /* Per-worker rate limit (Open-Loop only) */
    uint64_t worker_rate = (app->num_clients > 0 && app->target_rate > 0)
                         ? (app->target_rate / app->num_clients)
                         : 0;
    uint64_t interval_ns = 0;
    if (!app->closed_loop && worker_rate > 0) {
        interval_ns = 1000000000ULL / worker_rate;
    }
    uint64_t next_send = get_time_ns();

    /* Closed-Loop settings */
    int worker_window = 1;
    if (app->closed_loop) {
        worker_window = app->window_size / app->num_clients;
        if (worker_window < 1) worker_window = 1;
        if (worker_window > MAX_WINDOW_TRACK) worker_window = MAX_WINDOW_TRACK;
    }
    uint64_t timeout_ns = (uint64_t)app->timeout_ms * 1000000ULL;

    uint64_t frame_start = RX_FRAMES_COUNT;
    uint64_t frame_count = TX_FRAMES_COUNT;
    uint64_t cur_frame = frame_start;
    uint32_t trace_idx = (uint32_t)w->id;

    while (app->running) {
        int to_send = (!app->closed_loop && worker_rate > 0) ? 1 : batch_sz;

        if (app->closed_loop) {
            uint64_t now_check = get_time_ns();

            /* 1. Advance tail past already-received or timed-out queries */
            while (w->pending_tail != w->pending_head) {
                uint32_t t_idx = w->pending_tail & (MAX_WINDOW_TRACK - 1);
                uint16_t tid = w->pending_ring[t_idx].txid;
                if (w->tx_timestamps[tid] == 0) {
                    /* Reply received in rx_worker */
                    w->pending_tail++;
                    continue;
                }
                if (now_check > w->pending_ring[t_idx].send_ns &&
                    (now_check - w->pending_ring[t_idx].send_ns) >= timeout_ns) {
                    /* Timed out */
                    w->tx_timestamps[tid] = 0;
                    w->timeouts++;
                    __atomic_fetch_sub(&w->in_flight_count, 1, __ATOMIC_RELAXED);
                    w->pending_tail++;
                    continue;
                }
                /* Oldest in-flight query is still pending */
                break;
            }

            int in_flight = __atomic_load_n(&w->in_flight_count, __ATOMIC_RELAXED);
            if (in_flight < 0) in_flight = 0;
            if (in_flight >= worker_window) {
                /* Window full: reap completion ring and nap briefly */
                uint32_t c_prod = *comp->producer;
                uint32_t c_cons = *comp->consumer;
                __sync_synchronize();
                if (c_prod != c_cons) {
                    *comp->consumer = c_prod;
                }
                sendto(w->xsk.fd, NULL, 0, MSG_DONTWAIT, NULL, 0);
                if (app->busy_wait) {
                    #if defined(__x86_64__) || defined(_M_X64)
                    __builtin_ia32_pause();
                    #endif
                } else {
                    struct timespec nap = { .tv_sec = 0, .tv_nsec = 2000 }; /* 2 us */
                    nanosleep(&nap, NULL);
                }
                continue;
            }

            uint32_t allowed = (uint32_t)(worker_window - in_flight);
            if ((uint32_t)to_send > allowed) to_send = (int)allowed;
        } else {
            if (interval_ns > 0) {
                uint64_t now = get_time_ns();
                if (app->busy_wait) {
                    while (get_time_ns() < next_send) {
                        #if defined(__x86_64__) || defined(_M_X64)
                        __builtin_ia32_pause();
                        #endif
                    }
                } else {
                    if (now < next_send) {
                        uint64_t diff = next_send - now;
                        if (diff > 2000000ULL) {
                            struct timespec ts = {
                                .tv_sec = 0,
                                .tv_nsec = (long)(diff - 1000000ULL)
                            };
                            nanosleep(&ts, NULL);
                        }
                        while (get_time_ns() < next_send) {
                            #if defined(__x86_64__) || defined(_M_X64)
                            __builtin_ia32_pause();
                            #endif
                        }
                    }
                }
                now = get_time_ns();
                if (next_send < now) {
                    next_send = now + interval_ns;
                } else {
                    next_send += interval_ns;
                }
            }
        }

        /* Always reap completion ring to prevent TX ring starvation */
        uint32_t c_prod = *comp->producer;
        uint32_t c_cons = *comp->consumer;
        __sync_synchronize();
        if (c_prod != c_cons) {
            *comp->consumer = c_prod;
        }

        /* Check TX ring capacity */
        uint32_t t_prod = *tx->producer;
        uint32_t t_cons = *tx->consumer;
        __sync_synchronize();

        uint32_t free_tx = tx->size - (t_prod - t_cons);
        if (free_tx < (uint32_t)to_send) {
            uint32_t c_prod = *comp->producer;
            uint32_t c_cons = *comp->consumer;
            __sync_synchronize();
            if (c_prod != c_cons) {
                *comp->consumer = c_prod;
            }
            sendto(w->xsk.fd, NULL, 0, MSG_DONTWAIT, NULL, 0);
            continue;
        }

        struct xdp_desc *desc_ring = (struct xdp_desc *)tx->ring;

        for (int i = 0; i < to_send; i++) {
            uint64_t f_addr = cur_frame * FRAME_SIZE;
            cur_frame++;
            if (cur_frame >= frame_start + frame_count)
                cur_frame = frame_start;

            uint8_t *pkt = (uint8_t *)umem + f_addr;

            int cur_pkt_len;
            if (g_num_trace_pkts > 0) {
                const TraceQueryPkt *tp = &g_trace_pkts[trace_idx];
                trace_idx += (uint32_t)app->num_clients;
                if (trace_idx >= g_num_trace_pkts)
                    trace_idx = (uint32_t)w->id;

                memcpy(pkt, tp->data, tp->len);
                cur_pkt_len = tp->len;
            } else {
                cur_pkt_len = w->frame_lens[cur_frame];
            }

            /* Bounded sport pool per worker: 256 ports each (total 1,536 across 6 workers) */
            /* Prevents Intel X710 ATR/Flow Director table exhaustion (16k limit) */
            uint16_t seq = (uint16_t)(w->tx_seq++ & app->worker_seq_mask);
            uint16_t sport_host = (uint16_t)(0x4000 + ((w->id & 0x1F) << 8) + (seq & 0xFF));
            uint16_t txid_host = (uint16_t)(((uint16_t)(w->id & app->worker_id_mask) << app->worker_shift) | seq);

            uint16_t new_sport = htons(sport_host);
            uint16_t new_txid  = htons(txid_host);

            struct udphdr *udp = (struct udphdr *)(pkt + 14 + 20);
            DnsHdr *dns = (DnsHdr *)(udp + 1);

            uint16_t old_sport = udp->source;
            uint16_t old_txid  = dns->txid;

            udp->source = new_sport;
            dns->txid   = new_txid;

            /* Incremental UDP checksum update */
            if (udp->check != 0) {
                uint16_t c = udp->check;
                c = csum_update16(c, old_sport, new_sport);
                c = csum_update16(c, old_txid,  new_txid);
                udp->check = (c == 0) ? 0xFFFF : c;
            }

            /* Record precise send timestamp per packet */
            uint64_t pkt_send_ns = get_time_ns();
            w->tx_timestamps[seq] = pkt_send_ns;
            int cur_ts_off = w->ts_offsets[cur_frame];
            if (cur_ts_off > 0) {
                memcpy(pkt + cur_ts_off, &pkt_send_ns, 8);
            }

            if (app->closed_loop) {
                uint32_t h_idx = w->pending_head & (MAX_WINDOW_TRACK - 1);
                w->pending_ring[h_idx].txid = seq;
                w->pending_ring[h_idx].send_ns = pkt_send_ns;
                w->pending_head++;
                __atomic_fetch_add(&w->in_flight_count, 1, __ATOMIC_RELAXED);
            }

            uint32_t slot = (t_prod + i) & tx->mask;
            desc_ring[slot].addr = f_addr;
            desc_ring[slot].len  = cur_pkt_len;
        }

        __sync_synchronize();
        *tx->producer = t_prod + to_send;

        uint64_t actual_send_ns = get_time_ns();
        for (int i = 0; i < to_send; i++) {
            uint16_t s = (uint16_t)((w->tx_seq - to_send + i) & app->worker_seq_mask);
            w->tx_timestamps[s] = actual_send_ns;
        }

        sendto(w->xsk.fd, NULL, 0, MSG_DONTWAIT, NULL, 0);

        w->tx_sent += to_send;
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Live Stats Reporting (1 second intervals, dnsperf format)          */
/* ------------------------------------------------------------------ */
static void *stats_worker(void *arg)
{
    LoadgenApp *app = (LoadgenApp *)arg;
    uint64_t last_tx = 0, last_rx = 0;
    int sec = 0;

    while (app->running) {
        sleep(1);
        if (!app->running) break;
        sec++;

        uint64_t tx = 0, rx = 0;
        for (int i = 0; i < app->num_clients; i++) {
            tx += app->workers[i].tx_sent;
            rx += app->workers[i].rx_received;
        }

        uint64_t delta_tx = tx - last_tx;
        uint64_t delta_rx = rx - last_rx;
        last_tx = tx;
        last_rx = rx;

        uint64_t lost = (tx > rx) ? (tx - rx) : 0;
        double loss_pct = (tx > 0) ? ((double)lost / tx * 100.0) : 0.0;

        /* Merge worker latency histograms (static to avoid stack overflow with 40MB) */
        static LatencyHist snap;
        lat_init(&snap);
        for (int i = 0; i < app->num_clients; i++) {
            for (int b = 0; b < LAT_BUCKETS; b++) {
                snap.counts[b] += app->workers[i].lat.counts[b];
            }
            snap.total += app->workers[i].lat.total;
            snap.sum_us += app->workers[i].lat.sum_us;
            if (app->workers[i].lat.min_us < snap.min_us)
                snap.min_us = app->workers[i].lat.min_us;
            if (app->workers[i].lat.max_us > snap.max_us)
                snap.max_us = app->workers[i].lat.max_us;
        }

        double mean_ms  = lat_mean(&snap);
        double stdev_ms = lat_stdev(&snap);
        double min_ms   = snap.total > 0 ? (double)snap.min_us / 1000.0 : 0.0;
        double max_ms   = (double)snap.max_us / 1000.0;
        double p50      = lat_percentile(&snap, 50.0);
        double p90      = lat_percentile(&snap, 90.0);
        double p95      = lat_percentile(&snap, 95.0);
        double p99      = lat_percentile(&snap, 99.0);
        double p999     = lat_percentile(&snap, 99.9);

        if (!app->csv_output) printf("[%d s] Queries sent: %lu, Queries completed: %lu, Queries lost: %lu (%.2f%%)\n",
               sec, tx, rx, lost, loss_pct);
        if (!app->csv_output) printf("  QPS Atual (TX): %lu q/s  |  RX: %lu q/s\n", delta_tx, delta_rx);
        if (snap.total > 0) {
            if (!app->csv_output) printf("  [Latencia] mean: %.3f ms, min: %.3f ms, max: %.3f ms, stdev: %.3f ms\n",
                   mean_ms, min_ms, max_ms, stdev_ms);
            if (!app->csv_output) printf("  [Latencia] p50: %.3f ms, p90: %.3f ms, p95: %.3f ms, p99: %.3f ms, p99.9: %.3f ms\n",
                   p50, p90, p95, p99, p999);
        }
        fflush(stdout);
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Final Summary (Identical to dnsperf)                               */
/* ------------------------------------------------------------------ */
static void print_final_dnsperf_summary(LoadgenApp *app, double duration)
{
    uint64_t tx = 0, rx = 0;
    for (int i = 0; i < app->num_clients; i++) {
        tx += app->workers[i].tx_sent;
        rx += app->workers[i].rx_received;
    }

    uint64_t lost = (tx > rx) ? (tx - rx) : 0;
    double loss_pct = (tx > 0) ? ((double)lost / tx * 100.0) : 0.0;
    double qps = (duration > 0) ? ((double)rx / duration) : 0.0;

    static LatencyHist snap;
    lat_init(&snap);
    for (int i = 0; i < app->num_clients; i++) {
        for (int b = 0; b < LAT_BUCKETS; b++) {
            snap.counts[b] += app->workers[i].lat.counts[b];
        }
        snap.total += app->workers[i].lat.total;
        snap.sum_us += app->workers[i].lat.sum_us;
        if (app->workers[i].lat.min_us < snap.min_us)
            snap.min_us = app->workers[i].lat.min_us;
        if (app->workers[i].lat.max_us > snap.max_us)
            snap.max_us = app->workers[i].lat.max_us;
    }

    uint64_t target_val = app->closed_loop ? (uint64_t)app->window_size : app->target_rate;
    if (app->csv_output) {
        printf("CSV:%lu,%lu,%.0f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.2f,%lu,%lu\n",
               tx, rx, qps,
               lat_mean(&snap),
               lat_percentile(&snap, 50.0),
               lat_percentile(&snap, 75.0),
               lat_percentile(&snap, 90.0),
               lat_percentile(&snap, 95.0),
               lat_percentile(&snap, 99.0),
               lat_percentile(&snap, 99.9),
               snap.total > 0 ? (double)snap.min_us / 1000.0 : 0.0,
               (double)snap.max_us / 1000.0,
               lat_stdev(&snap),
               loss_pct,
               lost,
               target_val);
        return;
    }
    printf("\n");
    printf("Statistics:\n\n");
    if (app->closed_loop)
        printf("  Operating Mode:       Closed-Loop (Window W=%d, Timeout=%d ms)\n", app->window_size, app->timeout_ms);
    else
        printf("  Operating Mode:       Open-Loop\n");
    printf("  Queries sent:         %lu\n", tx);
    printf("  Queries completed:    %lu (%.2f%%)\n", rx, (tx > 0) ? ((double)rx / tx * 100.0) : 0.0);
    printf("  Queries lost:         %lu (%.2f%%)\n", lost, loss_pct);
    printf("\n");
    printf("  Response latency (all times in milliseconds):\n");
    printf("    Average:         %.3f\n", lat_mean(&snap));
    printf("    Min:             %.3f\n", snap.total > 0 ? (double)snap.min_us / 1000.0 : 0.0);
    printf("    Max:             %.3f\n", (double)snap.max_us / 1000.0);
    printf("    Std Dev:         %.3f\n", lat_stdev(&snap));
    printf("\n");
    printf("    50th percentile: %.3f\n", lat_percentile(&snap, 50.0));
    printf("    90th percentile: %.3f\n", lat_percentile(&snap, 90.0));
    printf("    95th percentile: %.3f\n", lat_percentile(&snap, 95.0));
    printf("    99th percentile: %.3f\n", lat_percentile(&snap, 99.0));
    printf("  99.9th percentile: %.3f\n", lat_percentile(&snap, 99.9));

    static LatencyHist snap_hw, snap_drv, snap_usr, snap_miss;
    lat_init(&snap_hw);
    lat_init(&snap_drv);
    lat_init(&snap_usr);
    lat_init(&snap_miss);
    for (int i = 0; i < app->num_clients; i++) {
        for (int b = 0; b < LAT_BUCKETS; b++) {
            snap_hw.counts[b] += app->workers[i].lat_hw.counts[b];
            snap_drv.counts[b] += app->workers[i].lat_drv.counts[b];
            snap_usr.counts[b] += app->workers[i].lat_usr.counts[b];
            snap_miss.counts[b] += app->workers[i].lat_miss.counts[b];
        }
        snap_hw.total += app->workers[i].lat_hw.total;
        snap_drv.total += app->workers[i].lat_drv.total;
        snap_usr.total += app->workers[i].lat_usr.total;
        snap_miss.total += app->workers[i].lat_miss.total;
    }
    uint64_t count_gt_1ms = 0;
    uint64_t count_gt_5ms = 0;
    for (int b = 1000; b < LAT_BUCKETS; b++) count_gt_1ms += snap_hw.counts[b];
    for (int b = 5000; b < LAT_BUCKETS; b++) count_gt_5ms += snap_hw.counts[b];
    
    uint64_t c_under_100us = 0, c_100_1ms = 0, c_1_5ms = 0, c_5_10ms = 0, c_gt_10ms = 0;
    for (int b = 0; b < LAT_BUCKETS; b++) {
        uint64_t c = snap_hw.counts[b];
        if (b < 100) c_under_100us += c;
        else if (b < 1000) c_100_1ms += c;
        else if (b < 5000) c_1_5ms += c;
        else if (b < 10000) c_5_10ms += c;
        else c_gt_10ms += c;
    }
    printf("    [DISTRIBUTION HW] <100us: %lu (%.2f%%) | 100us-1ms: %lu (%.2f%%) | 1-5ms: %lu (%.2f%%) | 5-10ms: %lu (%.2f%%) | >10ms: %lu (%.2f%%)\n",
           c_under_100us, (double)c_under_100us/snap_hw.total*100,
           c_100_1ms, (double)c_100_1ms/snap_hw.total*100,
           c_1_5ms, (double)c_1_5ms/snap_hw.total*100,
           c_5_10ms, (double)c_5_10ms/snap_hw.total*100,
           c_gt_10ms, (double)c_gt_10ms/snap_hw.total*100);
printf("    [HW Diagnostic] Total queries: %lu | >1ms: %lu (%.4f%%) | >5ms: %lu (%.4f%%)\n",
           snap_hw.total, count_gt_1ms, (double)count_gt_1ms / snap_hw.total * 100.0,
           count_gt_5ms, (double)count_gt_5ms / snap_hw.total * 100.0);
    printf("    [HW Hits] Total: %lu | p50: %.3f ms | p99: %.3f ms | p99.9: %.3f ms\n",
           snap_hw.total, lat_percentile(&snap_hw, 50.0), lat_percentile(&snap_hw, 99.0), lat_percentile(&snap_hw, 99.9));
    printf("    [Driver Hits] Total: %lu | p50: %.3f ms | p99: %.3f ms | p99.9: %.3f ms\n",
           snap_drv.total, lat_percentile(&snap_drv, 50.0), lat_percentile(&snap_drv, 99.0), lat_percentile(&snap_drv, 99.9));
    printf("    [Userspace Hits] Total: %lu | p50: %.3f ms | p99: %.3f ms | p99.9: %.3f ms\n",
           snap_usr.total, lat_percentile(&snap_usr, 50.0), lat_percentile(&snap_usr, 99.0), lat_percentile(&snap_usr, 99.9));
    printf("    [Host Misses] Total: %lu | p50: %.3f ms | p99: %.3f ms | p99.9: %.3f ms\n",
           snap_miss.total, lat_percentile(&snap_miss, 50.0), lat_percentile(&snap_miss, 99.0), lat_percentile(&snap_miss, 99.9));
    printf("\n");
    printf("  DNS Query Throughput: %.0f qps\n\n", qps);
}

/* ------------------------------------------------------------------ */
/* Networking Helpers (MAC, IP, ARP)                                 */
/* ------------------------------------------------------------------ */
static int resolve_dst_mac(const char *ifname, const char *server_ip, uint8_t dst_mac[6])
{
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ping -c 1 -W 1 -I %s %s >/dev/null 2>&1", ifname, server_ip);
    system(cmd);

    snprintf(cmd, sizeof(cmd), "ip neigh show %s 2>/dev/null", server_ip);
    FILE *f = popen(cmd, "r");
    if (!f) return -1;
    char line[256] = {0};
    if (!fgets(line, sizeof(line), f)) { pclose(f); return -1; }
    pclose(f);

    char *ll = strstr(line, "lladdr");
    if (!ll) return -1;

    unsigned int m[6];
    if (sscanf(ll + 7, "%x:%x:%x:%x:%x:%x",
               &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6)
        return -1;

    for (int i = 0; i < 6; i++) dst_mac[i] = (uint8_t)m[i];
    return 0;
}

static int get_interface_mac(const char *ifname, uint8_t mac[6])
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct ifreq ifr;
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
        close(fd);
        return -1;
    }
    memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
    close(fd);
    return 0;
}

static int get_interface_ip(const char *ifname, uint32_t *ip_be)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct ifreq ifr;
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    ifr.ifr_addr.sa_family = AF_INET;
    if (ioctl(fd, SIOCGIFADDR, &ifr) < 0) {
        close(fd);
        return -1;
    }
    *ip_be = ((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr.s_addr;
    close(fd);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Command-line Options                                               */
/* ------------------------------------------------------------------ */
static void print_usage(const char *prog)
{
    printf("Uso: %s [opções]\n\n", prog);
    printf("Opções principais:\n");
    printf("  -c, --clients   <num>     Número de clientes / threads worker (padrão: %d)\n", DEFAULT_CLIENTS);
    printf("  -i, --interface <iface>   Interface de rede cliente (padrão: %s)\n", DEFAULT_IFACE);
    printf("  -s, --server    <ip>      IP do servidor DNS alvo (padrão: %s)\n", DEFAULT_SERVER_IP);
    printf("  -d, --duration  <seg>     Duração do teste em segundos (padrão: %d)\n", DEFAULT_DURATION);
    printf("  -r, --rate      <qps>     Taxa alvo total em QPS (0 = ilimitado, padrão: %d)\n", DEFAULT_RATE);
    printf("  -W, --window    <num>     Modo Closed-Loop: janela de queries in-flight (desativa rate fixo)\n");
    printf("      --timeout   <ms>      Timeout para query in-flight no closed-loop (padrão: 500 ms)\n");
    printf("  -q, --domain    <nome>    Nome de domínio a consultar (padrão: %s)\n", DEFAULT_DOMAIN);
    printf("  -f, --file      <arquivo> Arquivo de queries DNS (formato dnsperf)\n");
    printf("  -b, --batch     <num>     Tamanho do lote por envio/recepção (padrão: %d)\n", DEFAULT_BATCH);
    printf("      --busy-wait, --spin   Modo Busy-Wait: rotação ativa sem dormir para máxima precisão de latência\n");
    printf("  -m, --dst-mac   <mac>     MAC de destino (auto-detectado via ARP se omitido)\n");
    printf("  -h, --help                Exibe este menu de ajuda\n");
}

/* ------------------------------------------------------------------ */
/* Main Control Plane                                                 */
/* ------------------------------------------------------------------ */
int main(int argc, char *argv[])
{
    memset(&g_app, 0, sizeof(g_app));
    g_app.running       = true;
    g_app.flow_rule_id  = -1;
    g_app.duration_s    = DEFAULT_DURATION;
    g_app.target_rate   = DEFAULT_RATE;
    g_app.batch_size    = DEFAULT_BATCH;
    g_app.num_clients   = DEFAULT_CLIENTS;
    g_app.timeout_ms    = 500;
    strncpy(g_app.ifname,    DEFAULT_IFACE,     IFNAMSIZ - 1);
    strncpy(g_app.server_ip, DEFAULT_SERVER_IP, 63);
    strncpy(g_app.domain,    DEFAULT_DOMAIN,    255);

    char custom_dst_mac[64] = "";

    static struct option long_opts[] = {
        {"clients",     required_argument, 0, 'c'},
        {"interface",   required_argument, 0, 'i'},
        {"server",      required_argument, 0, 's'},
        {"duration",    required_argument, 0, 'd'},
        {"rate",        required_argument, 0, 'r'},
        {"domain",      required_argument, 0, 'q'},
        {"file",        required_argument, 0, 'f'},
        {"batch",       required_argument, 0, 'b'},
        {"csv",         no_argument,       0, 1001},
        {"warmup",      required_argument, 0, 'w'},
        {"busy-wait",   no_argument,       0, 1003},
        {"spin",        no_argument,       0, 1003},
        {"dst-mac",     required_argument, 0, 'm'},
        {"window",      required_argument, 0, 'W'},
        {"closed-loop", required_argument, 0, 'W'},
        {"timeout",     required_argument, 0, 1002},
        {"ednsopt",     required_argument, 0, 1004},
        {"help",        no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "c:i:s:d:r:q:f:b:m:W:w:h", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'c': g_app.num_clients = atoi(optarg); break;
        case 'i': strncpy(g_app.ifname, optarg, IFNAMSIZ - 1); break;
        case 's': strncpy(g_app.server_ip, optarg, 63); break;
        case 'd': g_app.duration_s = atoi(optarg); break;
        case 'w': g_app.warmup_s = atoi(optarg); break;
        case 'r': g_app.target_rate = (uint64_t)atoll(optarg); break;
        case 'q': strncpy(g_app.domain, optarg, 255); break;
        case 'f': strncpy(g_app.trace_file, optarg, 255); break;
        case 'b': g_app.batch_size = atoi(optarg); break;
        case 1001: g_app.csv_output = true; break;
        case 1003: g_app.busy_wait = true; break;
        case 1004: /* EDNS option accepted for full script parity with dnspyre/dnsperf */ break;
        case 'm': strncpy(custom_dst_mac, optarg, 63); break;
        case 'W':
            g_app.closed_loop = true;
            g_app.window_size = atoi(optarg);
            break;
        case 1002:
            g_app.timeout_ms = atoi(optarg);
            break;
        case 'h': print_usage(argv[0]); return 0;
        default:  print_usage(argv[0]); return 1;
        }
    }

    if (g_app.num_clients < 1) g_app.num_clients = 1;
    if (g_app.num_clients > MAX_WORKERS) g_app.num_clients = MAX_WORKERS;

    int worker_bits = 0;
    while ((1 << worker_bits) < g_app.num_clients && worker_bits < 8) {
        worker_bits++;
    }
    g_app.worker_shift = 16 - worker_bits;
    g_app.worker_seq_mask = (g_app.worker_shift < 16) ? ((1 << g_app.worker_shift) - 1) : 0xFFFF;
    g_app.worker_id_mask = (1 << worker_bits) - 1;

    signal(SIGINT,  sig_handler);
    signal(SIGTERM, sig_handler);

    printf("=================================================================\n");
    printf("   XDNSPERF: Multi-Core High-Performance DNS Load Generator     \n");
    printf("=================================================================\n");
    printf("Interface:  %s\n", g_app.ifname);
    printf("Alvo:       %s:53\n", g_app.server_ip);
    printf("Domínio:    %s (Tipo A)\n", g_app.domain);
    printf("Duração:    %d s\n", g_app.duration_s);
    printf("Clientes:   %d workers (threads concorrentes)\n", g_app.num_clients);
    if (g_app.closed_loop) {
        printf("Modo:       CLOSED-LOOP (Janela Total W=%d, %d por worker, Timeout=%d ms)\n",
               g_app.window_size, g_app.window_size / g_app.num_clients, g_app.timeout_ms);
    } else {
        printf("Modo:       OPEN-LOOP\n");
        if (g_app.target_rate == 0)
            printf("Taxa Alvo:  Ilimitada (Line Rate)\n");
        else
            printf("Taxa Alvo:  %lu QPS (%lu QPS por worker)\n",
                   g_app.target_rate, g_app.target_rate / g_app.num_clients);
    }

    g_app.ifindex = if_nametoindex(g_app.ifname);
    if (!g_app.ifindex) {
        fprintf(stderr, "Erro: interface '%s' não encontrada.\n", g_app.ifname);
        return 1;
    }

    struct rlimit rlim = { RLIM_INFINITY, RLIM_INFINITY };
    setrlimit(RLIMIT_MEMLOCK, &rlim);

    /* Resolve IPs & MACs */
    if (get_interface_mac(g_app.ifname, g_app.src_mac) < 0) {
        fprintf(stderr, "Erro ao obter MAC da interface %s\n", g_app.ifname);
        return 1;
    }
    if (get_interface_ip(g_app.ifname, &g_app.src_ip) < 0) {
        fprintf(stderr, "Erro ao obter IP da interface %s\n", g_app.ifname);
        return 1;
    }
    inet_pton(AF_INET, g_app.server_ip, &g_app.dst_ip);

    if (strlen(custom_dst_mac) > 0) {
        unsigned int m[6];
        if (sscanf(custom_dst_mac, "%x:%x:%x:%x:%x:%x",
                   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) == 6) {
            for (int i = 0; i < 6; i++) g_app.dst_mac[i] = (uint8_t)m[i];
        }
    } else {
        printf("Resolvendo MAC de destino via ARP...\n");
        if (resolve_dst_mac(g_app.ifname, g_app.server_ip, g_app.dst_mac) < 0) {
            fprintf(stderr, "Erro ao resolver MAC para %s. Forneça via --dst-mac.\n", g_app.server_ip);
            return 1;
        }
    }

    printf("MAC Src:    %02x:%02x:%02x:%02x:%02x:%02x\n",
           g_app.src_mac[0], g_app.src_mac[1], g_app.src_mac[2],
           g_app.src_mac[3], g_app.src_mac[4], g_app.src_mac[5]);
    printf("MAC Dst:    %02x:%02x:%02x:%02x:%02x:%02x\n",
           g_app.dst_mac[0], g_app.dst_mac[1], g_app.dst_mac[2],
           g_app.dst_mac[3], g_app.dst_mac[4], g_app.dst_mac[5]);

    /* Build base DNS packet */
    g_app.template_len = build_dns_query_packet(g_app.template_buf, sizeof(g_app.template_buf),
                                                g_app.src_mac, g_app.dst_mac,
                                                g_app.src_ip, g_app.dst_ip,
                                                55555, g_app.domain, &g_app.ts_offset);
    if (g_app.template_len < 0) {
        fprintf(stderr, "Erro ao construir template do pacote DNS.\n");
        return 1;
    }

    /* Load eBPF Skeleton */
    g_app.skel = loadgen_bpf__open_and_load();
    if (!g_app.skel) {
        fprintf(stderr, "Erro ao carregar eBPF skeleton.\n");
        return 1;
    }

    g_app.prog_recv_fd = bpf_program__fd(g_app.skel->progs.dns_receiver);
    g_app.xsk_map_fd   = bpf_map__fd(g_app.skel->maps.xsk_map);

    /* Attach dns_receiver to physical NIC ingress (prefer Native Driver mode) */
    g_app.attach_flags = XDP_FLAGS_DRV_MODE;
    if (bpf_xdp_attach(g_app.ifindex, g_app.prog_recv_fd, g_app.attach_flags, NULL) < 0) {
        printf("Aviso: Falha ao anexar em DRV_MODE (%s). Tentando SKB_MODE (Generic)...\n", strerror(errno));
        g_app.attach_flags = XDP_FLAGS_SKB_MODE;
        if (bpf_xdp_attach(g_app.ifindex, g_app.prog_recv_fd, g_app.attach_flags, NULL) < 0) {
            perror("bpf_xdp_attach(dns_receiver)");
            loadgen_bpf__destroy(g_app.skel);
            return 1;
        }
        printf("eBPF XDP dns_receiver anexado em SKB_MODE (Generic) a %s (ifindex=%d).\n",
               g_app.ifname, g_app.ifindex);
    } else {
        printf("eBPF XDP dns_receiver anexado com sucesso em DRV_MODE (Native Driver) a %s (ifindex=%d).\n",
               g_app.ifname, g_app.ifindex);
    }

    /* Load trace file if provided */
    if (strlen(g_app.trace_file) > 0) {
        if (load_trace_file(&g_app, g_app.trace_file) < 0) {
            fprintf(stderr, "Erro ao carregar arquivo de trace %s\n", g_app.trace_file);
            return 1;
        }
    }

    /* Initialize workers */
    printf("Inicializando %d workers AF_XDP...\n", g_app.num_clients);
    for (int i = 0; i < g_app.num_clients; i++) {
        XskWorker *w = &g_app.workers[i];
        w->id = i;
        w->queue_id = i; /* 1:1 mapping with hardware RSS queues */
        w->app = &g_app;

        if (init_xsk_worker(w) < 0) {
            fprintf(stderr, "Falha ao inicializar worker %d (fila %d)\n", i, w->queue_id);
            bpf_xdp_attach(g_app.ifindex, -1, g_app.attach_flags, NULL);
            loadgen_bpf__destroy(g_app.skel);
            return 1;
        }
    }
    printf("Todos os %d workers AF_XDP foram inicializados com sucesso.\n", g_app.num_clients);

    /* Setup flow steering / RSS */
    setup_flow_steering(&g_app);

    /* Launch Worker Threads */
    for (int i = 0; i < g_app.num_clients; i++) {
        XskWorker *w = &g_app.workers[i];
        pthread_create(&w->rx_tid, NULL, rx_worker, w);
        pthread_create(&w->tx_tid, NULL, tx_worker, w);
    }

    if (g_app.warmup_s > 0) {
        printf("[Warmup] Executando warmup ativo de %d segundos...\n", g_app.warmup_s);
        sleep(g_app.warmup_s);
        for (int i = 0; i < g_app.num_clients; i++) {
            memset((void *)g_app.workers[i].tx_timestamps, 0, sizeof(g_app.workers[i].tx_timestamps));
            lat_init(&g_app.workers[i].lat);
            lat_init(&g_app.workers[i].lat_hw);
            lat_init(&g_app.workers[i].lat_drv);
            lat_init(&g_app.workers[i].lat_usr);
            lat_init(&g_app.workers[i].lat_miss);
            g_app.workers[i].tx_sent = 0;
            g_app.workers[i].rx_received = 0;
            g_app.workers[i].timeouts = 0;
            g_app.workers[i].in_flight_count = 0;
            g_app.workers[i].pending_head = 0;
            g_app.workers[i].pending_tail = 0;
        }
        printf("[Warmup] Concluido! Iniciando medicao oficial (%d s)...\n\n", g_app.duration_s);
    }

    pthread_t th_stats;
    pthread_create(&th_stats, NULL, stats_worker, &g_app);

    printf("\nIniciando medicao oficial de carga...\n\n");
    struct timespec t_start, t_end;
    clock_gettime(CLOCK_MONOTONIC, &t_start);
    if (g_app.duration_s > 0) {
        sleep(g_app.duration_s);
        g_app.running = false;
    } else {
        while (g_app.running) pause();
    }

    clock_gettime(CLOCK_MONOTONIC, &t_end);
    double elapsed = (t_end.tv_sec - t_start.tv_sec) +
                     (t_end.tv_nsec - t_start.tv_nsec) / 1e9;

    /* Await worker threads */
    for (int i = 0; i < g_app.num_clients; i++) {
        pthread_join(g_app.workers[i].tx_tid, NULL);
        pthread_join(g_app.workers[i].rx_tid, NULL);
    }
    pthread_join(th_stats, NULL);

    /* Final Output */
    print_final_dnsperf_summary(&g_app, elapsed);

    /* Cleanup */
    cleanup_flow_steering(&g_app);
    bpf_xdp_attach(g_app.ifindex, -1, g_app.attach_flags, NULL);

    for (int i = 0; i < g_app.num_clients; i++) {
        close(g_app.workers[i].xsk.fd);
        munmap(g_app.workers[i].xsk.umem_area, g_app.workers[i].xsk.umem_size);
    }

    loadgen_bpf__destroy(g_app.skel);

    printf("Teste concluído.\n");
    return 0;
}
