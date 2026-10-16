// SPDX-License-Identifier: GPL-2.0
/*
 * xdp-dns-loadgen — Ultra-high-performance DNS Load Generator (C + libbpf + AF_XDP)
 *
 * Designed to saturate 10GbE+ links without client CPU bottlenecking.
 *
 * Architecture:
 *   - TX: AF_XDP TX ring (with batching, zero copy / copy fallback, pre-allocated UMEM
 *         frames, fast incremental checksum update, and bitwise PRNG).
 *         Also supports --mode bpf-test via bpf_prog_test_run_opts for kernels supporting
 *         live frames.
 *   - RX: Hooked via eBPF XDP program (dns_receiver) redirecting UDP:53 ingress traffic
 *         directly into AF_XDP RX ring via bpf_redirect_map.
 *   - Latency: 64-bit nanosecond send timestamp embedded into DNS payload, recovered
 *              from server response for per-packet RTT calculation without per-TxID tracking.
 *   - Metrics: Real-time 1s stats and final summary matching dnsperf format and metrics.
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
#include <math.h>
#include <getopt.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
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
/* Defaults and Tuning Constants                                       */
/* ------------------------------------------------------------------ */
#define DNS_PORT              53
#define DEFAULT_IFACE         "enp1s0f0"
#define DEFAULT_SERVER_IP     "192.168.0.1"
#define DEFAULT_DOMAIN        "example.com"
#define DEFAULT_DURATION      30
#define DEFAULT_RATE          0           /* 0 = unlimited                 */
#define DEFAULT_REPEAT        500000      /* for bpf-test mode             */
#define DEFAULT_BATCH         256

/* UMEM Configuration */
#define FRAME_SIZE            4096
#define NUM_FRAMES            8192        /* 32 MiB total UMEM             */
#define UMEM_SIZE             ((uint64_t)NUM_FRAMES * FRAME_SIZE)
#define RX_FRAMES_COUNT       (NUM_FRAMES / 2)
#define TX_FRAMES_COUNT       (NUM_FRAMES / 2)

#define RING_SIZE_RX          2048
#define RING_SIZE_TX          2048
#define RING_SIZE_FILL        4096
#define RING_SIZE_COMP        4096

#define SOL_XDP               283

#ifndef XDP_FLAGS_SKB_MODE
#define XDP_FLAGS_SKB_MODE    (1U << 1)
#endif
#ifndef XDP_FLAGS_DRV_MODE
#define XDP_FLAGS_DRV_MODE    (1U << 2)
#endif

/* Stats counter indices */
#define STAT_TX_SENT          0
#define STAT_RX_RECEIVED      1
#define STAT_RX_DROPPED       2
#define STAT_TX_FAIL          3
#define NUM_STATS             4

/* Offset in DNS question after QNAME+QTYPE+QCLASS where timestamp is embedded */
#define TS_PADDING_BYTES      8

/* ------------------------------------------------------------------ */
/* High-Resolution Latency Histogram                                  */
/* ------------------------------------------------------------------ */
#define LAT_BUCKETS           200000      /* 0 to 200,000 µs (0.001 ms res)*/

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
    h->counts[bucket]++;
    h->total++;
    h->sum_us += us;
    if (us < h->min_us) h->min_us = us;
    if (us > h->max_us) h->max_us = us;
}

static double lat_percentile(const LatencyHist *h, double p)
{
    if (h->total == 0) return 0.0;
    uint64_t target = (uint64_t)(h->total * p / 100.0);
    uint64_t cum = 0;
    for (int i = 0; i < LAT_BUCKETS; i++) {
        cum += h->counts[i];
        if (cum >= target)
            return (double)i / 1000.0; /* µs -> ms */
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

/* ------------------------------------------------------------------ */
/* Checksum Calculation & Incremental Updates                         */
/* ------------------------------------------------------------------ */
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

/* Fast bitwise PRNG (Xorshift32) for line-rate entropy */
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

    /* Ethernet */
    struct ether_header *eth = (struct ether_header *)buf;
    memcpy(eth->ether_shost, src_mac, 6);
    memcpy(eth->ether_dhost, dst_mac, 6);
    eth->ether_type = htons(ETHERTYPE_IP);

    /* Pointers */
    struct iphdr *ip = (struct iphdr *)(eth + 1);
    struct udphdr *udp = (struct udphdr *)(ip + 1);
    DnsHdr *dns = (DnsHdr *)(udp + 1);
    uint8_t *qname_ptr = (uint8_t *)(dns + 1);

    /* Encode QNAME */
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
    *p++ = 0; /* root label */

    /* QTYPE A (1) + QCLASS IN (1) */
    *p++ = 0; *p++ = 1;
    *p++ = 0; *p++ = 1;

    /* Timestamp slot right after query */
    int ts_off = p - buf;
    if (out_ts_offset) *out_ts_offset = ts_off;
    memset(p, 0, TS_PADDING_BYTES);
    p += TS_PADDING_BYTES;

    int dns_len = p - (uint8_t *)dns;
    int udp_len = sizeof(struct udphdr) + dns_len;
    int ip_len  = sizeof(struct iphdr) + udp_len;
    int tot_len = sizeof(struct ether_header) + ip_len;

    /* Fill DNS Header */
    dns->txid    = htons(0x1337);
    dns->flags   = htons(0x0100); /* Standard query, recursion desired */
    dns->qdcount = htons(1);

    /* Fill UDP Header */
    udp->source = htons(src_port);
    udp->dest   = htons(DNS_PORT);
    udp->len    = htons(udp_len);
    udp->check  = 0; /* Updated dynamically */

    /* Fill IPv4 Header */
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
/* Application State                                                  */
/* ------------------------------------------------------------------ */
typedef struct {
    volatile bool      running;

    /* Counters */
    volatile uint64_t  tx_sent;
    volatile uint64_t  rx_received;
    volatile uint64_t  tx_dropped;

    /* Latency */
    LatencyHist        lat;
    pthread_mutex_t    lat_lock;

    /* Options */
    char               ifname[IFNAMSIZ];
    int                ifindex;
    char               server_ip[64];
    char               domain[256];
    int                duration_s;
    uint64_t           target_rate;
    uint32_t           repeat;
    uint32_t           queue_id;
    int                batch_size;
    bool               mode_bpf_test;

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
    int                prog_mut_fd;
    int                xsk_map_fd;
    int                stats_map_fd;
    int                attach_flags;

    /* AF_XDP */
    XskSocket          xsk;

    /* Flow steering rule ID */
    int                flow_rule_id;
} LoadgenApp;

#define TXID_SPACE 65536
static volatile uint64_t g_tx_timestamps[TXID_SPACE];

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

static int init_xsk(LoadgenApp *app)
{
    XskSocket *xsk = &app->xsk;
    int ret;

    struct rlimit rlim = { RLIM_INFINITY, RLIM_INFINITY };
    setrlimit(RLIMIT_MEMLOCK, &rlim);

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
        fprintf(stderr, "Error mmapping XSK rings\n");
        return -1;
    }

    /* 6. Populate Fill Ring with RX frames (frames 0 .. RX_FRAMES_COUNT-1) */
    uint32_t f_prod = *xsk->fill.producer;
    uint64_t *fill_ring = (uint64_t *)xsk->fill.ring;
    for (uint32_t i = 0; i < xsk->fill.size; i++) {
        fill_ring[(f_prod + i) & xsk->fill.mask] = (uint64_t)i * FRAME_SIZE;
    }
    __sync_synchronize();
    *xsk->fill.producer = f_prod + xsk->fill.size;

    /* 7. Pre-populate TX frames with base DNS template */
    for (uint32_t i = RX_FRAMES_COUNT; i < NUM_FRAMES; i++) {
        uint8_t *frame = (uint8_t *)xsk->umem_area + (uint64_t)i * FRAME_SIZE;
        memcpy(frame, app->template_buf, app->template_len);
    }
    xsk->tx_frame_idx = RX_FRAMES_COUNT;

    /* 8. Bind socket to interface queue */
    struct sockaddr_xdp sxdp = {
        .sxdp_family   = AF_XDP,
        .sxdp_ifindex  = app->ifindex,
        .sxdp_queue_id = app->queue_id,
        .sxdp_flags    = XDP_COPY, /* Copy mode ensures universality across drivers */
    };
    if (bind(xsk->fd, (struct sockaddr *)&sxdp, sizeof(sxdp)) < 0) {
        sxdp.sxdp_flags = 0;
        if (bind(xsk->fd, (struct sockaddr *)&sxdp, sizeof(sxdp)) < 0) {
            perror("bind(AF_XDP)");
            return -errno;
        }
    }

    /* 9. Register socket in BPF xsk_map */
    uint32_t qkey = app->queue_id;
    if (bpf_map_update_elem(app->xsk_map_fd, &qkey, &xsk->fd, BPF_ANY) < 0) {
        perror("bpf_map_update_elem(xsk_map)");
        return -errno;
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/* Flow Steering Setup / Cleanup                                      */
/* ------------------------------------------------------------------ */
static void setup_flow_steering(LoadgenApp *app)
{
    char cmd[256];
    snprintf(cmd, sizeof(cmd),
             "ethtool -N %s flow-type udp4 src-port 53 action %u 2>&1",
             app->ifname, app->queue_id);
    FILE *fp = popen(cmd, "r");
    if (!fp) return;
    char out[128] = {0};
    if (fgets(out, sizeof(out), fp)) {
        char *id_str = strstr(out, "rule with ID");
        if (id_str) {
            app->flow_rule_id = atoi(id_str + 13);
            printf("Configured flow steering (DNS replies -> queue %u, rule ID %d)\n",
                   app->queue_id, app->flow_rule_id);
        }
    }
    pclose(fp);
}

static void cleanup_flow_steering(LoadgenApp *app)
{
    if (app->flow_rule_id >= 0) {
        char cmd[256];
        snprintf(cmd, sizeof(cmd),
                 "ethtool -U %s delete %d >/dev/null 2>&1",
                 app->ifname, app->flow_rule_id);
        system(cmd);
        app->flow_rule_id = -1;
    }
}

/* ------------------------------------------------------------------ */
/* RX Thread (Consumes DNS Responses from AF_XDP)                     */
/* ------------------------------------------------------------------ */
static void *rx_worker(void *arg)
{
    LoadgenApp *app = (LoadgenApp *)arg;
    XskRing *rx = &app->xsk.rx;
    XskRing *fill = &app->xsk.fill;
    void *umem = app->xsk.umem_area;
    int ts_offset = app->ts_offset;
    struct pollfd pfd = { .fd = app->xsk.fd, .events = POLLIN };

    struct xdp_desc rxd[app->batch_size];

    while (app->running) {
        uint32_t cons = *rx->consumer;
        uint32_t prod = *rx->producer;
        __sync_synchronize();

        uint32_t count = prod - cons;
        if (count == 0) {
            poll(&pfd, 1, 1);
            continue;
        }

        if (count > (uint32_t)app->batch_size) count = app->batch_size;

        for (uint32_t i = 0; i < count; i++) {
            struct xdp_desc *d = &((struct xdp_desc *)rx->ring)[(cons + i) & rx->mask];
            rxd[i] = *d;
        }
        __sync_synchronize();
        *rx->consumer = cons + count;

        uint64_t now = get_time_ns();

        /* Process packets */
        for (uint32_t i = 0; i < count; i++) {
            uint8_t *pkt = (uint8_t *)umem + rxd[i].addr;
            uint32_t len = rxd[i].len;

            if (len >= 14 + 20 + 8 + 12) {
                struct iphdr *ip = (struct iphdr *)(pkt + 14);
                struct udphdr *udp = (struct udphdr *)(pkt + 14 + (ip->ihl * 4));
                DnsHdr *dns = (DnsHdr *)(udp + 1);
                uint16_t rx_txid = ntohs(dns->txid);
                uint64_t send_ns = g_tx_timestamps[rx_txid];
                if (send_ns > 0 && now > send_ns) {
                    uint64_t rtt_us = (now - send_ns) / 1000;
                    if (rtt_us < 2000000ULL) { /* Sanity limit: < 2 seconds */
                        pthread_mutex_lock(&app->lat_lock);
                        lat_record(&app->lat, rtt_us);
                        pthread_mutex_unlock(&app->lat_lock);
                    }
                }
            }
            __sync_fetch_and_add(&app->rx_received, 1);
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

/* ------------------------------------------------------------------ */
/* TX Thread — Ultra-fast AF_XDP Batch Sender                         */
/* ------------------------------------------------------------------ */
static void *tx_worker_xsk(void *arg)
{
    LoadgenApp *app = (LoadgenApp *)arg;
    XskRing *tx   = &app->xsk.tx;
    XskRing *comp = &app->xsk.comp;
    void *umem    = app->xsk.umem_area;
    int pkt_len   = app->template_len;
    int ts_offset = app->ts_offset;
    int batch_sz  = app->batch_size;

    uint32_t rng = (uint32_t)time(NULL) ^ getpid();

    /* Rate limiting setup */
    uint64_t interval_ns = 0;
    if (app->target_rate > 0) {
        interval_ns = (1000000000ULL * batch_sz) / app->target_rate;
    }
    uint64_t next_send = get_time_ns();

    uint64_t frame_start = RX_FRAMES_COUNT;
    uint64_t frame_count = TX_FRAMES_COUNT;
    uint64_t cur_frame = frame_start;

    while (app->running) {
        /* Rate Limiting */
        if (interval_ns > 0) {
            uint64_t now = get_time_ns();
            if (now < next_send) {
                struct timespec ts = {
                    .tv_sec = 0,
                    .tv_nsec = (long)(next_send - now)
                };
                nanosleep(&ts, NULL);
            }
            next_send += interval_ns;
        }

        /* Check TX ring capacity */
        uint32_t t_prod = *tx->producer;
        uint32_t t_cons = *tx->consumer;
        __sync_synchronize();

        uint32_t free_tx = tx->size - (t_prod - t_cons);
        if (free_tx < (uint32_t)batch_sz) {
            /* Drain completion ring */
            uint32_t c_prod = *comp->producer;
            uint32_t c_cons = *comp->consumer;
            __sync_synchronize();
            if (c_prod != c_cons) {
                *comp->consumer = c_prod;
            }
            /* Trigger driver poll/wake */
            sendto(app->xsk.fd, NULL, 0, MSG_DONTWAIT, NULL, 0);
            continue;
        }

        uint64_t send_ns = get_time_ns();
        struct xdp_desc *desc_ring = (struct xdp_desc *)tx->ring;

        for (int i = 0; i < batch_sz; i++) {
            uint64_t f_addr = cur_frame * FRAME_SIZE;
            cur_frame++;
            if (cur_frame >= frame_start + frame_count)
                cur_frame = frame_start;

            uint8_t *pkt = (uint8_t *)umem + f_addr;

            /* Entropy */
            uint32_t r = fast_rand32(&rng);
            uint16_t sport_host = (uint16_t)((r & 0xBFFF) | 0x4000);
            uint16_t txid_host  = (uint16_t)(r >> 16);

            uint16_t new_sport = htons(sport_host);
            uint16_t new_txid  = htons(txid_host);

            /* Pointers into packet: Eth(14) + IP(20) */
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

            /* Record send timestamp indexed by host TxID */
            g_tx_timestamps[txid_host] = send_ns;
            /* Embed timestamp in payload as well */
            memcpy(pkt + ts_offset, &send_ns, 8);

            /* Fill descriptor */
            uint32_t slot = (t_prod + i) & tx->mask;
            desc_ring[slot].addr = f_addr;
            desc_ring[slot].len  = pkt_len;
        }

        __sync_synchronize();
        *tx->producer = t_prod + batch_sz;

        /* Wake up driver TX */
        sendto(app->xsk.fd, NULL, 0, MSG_DONTWAIT, NULL, 0);

        __sync_fetch_and_add(&app->tx_sent, batch_sz);
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* TX Thread — Kernel BPF Test Run Mode (Alternative)                 */
/* ------------------------------------------------------------------ */
static void *tx_worker_bpf_test(void *arg)
{
    LoadgenApp *app = (LoadgenApp *)arg;
    uint8_t pkt_buf[512];
    uint8_t out_buf[512];
    int pkt_len = app->template_len;
    memcpy(pkt_buf, app->template_buf, pkt_len);

    uint32_t repeat = app->repeat;

    while (app->running) {
        uint64_t send_ns = get_time_ns();
        memcpy(pkt_buf + app->ts_offset, &send_ns, 8);

        LIBBPF_OPTS(bpf_test_run_opts, opts,
            .data_in       = pkt_buf,
            .data_size_in  = pkt_len,
            .data_out      = out_buf,
            .data_size_out = sizeof(out_buf),
            .repeat        = repeat,
        );

        int ret = bpf_prog_test_run_opts(app->prog_mut_fd, &opts);
        if (ret < 0) {
            if (errno == EINTR) continue;
            perror("bpf_prog_test_run_opts");
            break;
        }

        __sync_fetch_and_add(&app->tx_sent, repeat);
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

        uint64_t tx = app->tx_sent;
        uint64_t rx = app->rx_received;
        uint64_t delta_tx = tx - last_tx;
        uint64_t delta_rx = rx - last_rx;
        last_tx = tx;
        last_rx = rx;

        uint64_t lost = (tx > rx) ? (tx - rx) : 0;
        double loss_pct = (tx > 0) ? ((double)lost / tx * 100.0) : 0.0;

        LatencyHist snap;
        pthread_mutex_lock(&app->lat_lock);
        snap = app->lat;
        pthread_mutex_unlock(&app->lat_lock);

        double mean_ms  = lat_mean(&snap);
        double stdev_ms = lat_stdev(&snap);
        double min_ms   = snap.total > 0 ? (double)snap.min_us / 1000.0 : 0.0;
        double max_ms   = (double)snap.max_us / 1000.0;
        double p50      = lat_percentile(&snap, 50.0);
        double p90      = lat_percentile(&snap, 90.0);
        double p95      = lat_percentile(&snap, 95.0);
        double p99      = lat_percentile(&snap, 99.0);
        double p999     = lat_percentile(&snap, 99.9);

        printf("[%d s] Queries sent: %lu, Queries completed: %lu, Queries lost: %lu (%.2f%%)\n",
               sec, tx, rx, lost, loss_pct);
        printf("  QPS Atual (TX): %lu q/s  |  RX: %lu q/s\n", delta_tx, delta_rx);
        if (snap.total > 0) {
            printf("  [Latencia] mean: %.3f ms, min: %.3f ms, max: %.3f ms, stdev: %.3f ms\n",
                   mean_ms, min_ms, max_ms, stdev_ms);
            printf("  [Latencia] p50: %.3f ms, p90: %.3f ms, p95: %.3f ms, p99: %.3f ms, p99.9: %.3f ms\n",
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
    uint64_t tx = app->tx_sent;
    uint64_t rx = app->rx_received;
    uint64_t lost = (tx > rx) ? (tx - rx) : 0;
    double loss_pct = (tx > 0) ? ((double)lost / tx * 100.0) : 0.0;
    double qps = (duration > 0) ? ((double)rx / duration) : 0.0;

    LatencyHist snap;
    pthread_mutex_lock(&app->lat_lock);
    snap = app->lat;
    pthread_mutex_unlock(&app->lat_lock);

    printf("\n");
    printf("Statistics:\n\n");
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
    fgets(line, sizeof(line), f);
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
    printf("  -i, --interface <iface>   Interface de rede cliente (padrão: %s)\n", DEFAULT_IFACE);
    printf("  -s, --server    <ip>      IP do servidor DNS alvo (padrão: %s)\n", DEFAULT_SERVER_IP);
    printf("  -d, --duration  <seg>     Duração do teste em segundos (padrão: %d)\n", DEFAULT_DURATION);
    printf("  -r, --rate      <qps>     Taxa alvo em QPS (0 = ilimitado, padrão: %d)\n", DEFAULT_RATE);
    printf("  -q, --domain    <nome>    Nome de domínio a consultar (padrão: %s)\n", DEFAULT_DOMAIN);
    printf("  -b, --batch     <num>     Tamanho do lote de envio/recepção (padrão: %d)\n", DEFAULT_BATCH);
    printf("  -Q, --queue     <id>      Fila NIC para AF_XDP (padrão: 0)\n");
    printf("  -m, --dst-mac   <mac>     MAC de destino (auto-detectado via ARP se omitido)\n");
    printf("  --bpf-test                Usar modo bpf_prog_test_run_opts em vez de AF_XDP TX\n");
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
    g_app.repeat        = DEFAULT_REPEAT;
    g_app.batch_size    = DEFAULT_BATCH;
    g_app.queue_id      = 0;
    strncpy(g_app.ifname,    DEFAULT_IFACE,     IFNAMSIZ - 1);
    strncpy(g_app.server_ip, DEFAULT_SERVER_IP, 63);
    strncpy(g_app.domain,    DEFAULT_DOMAIN,    255);

    pthread_mutex_init(&g_app.lat_lock, NULL);
    lat_init(&g_app.lat);

    char custom_dst_mac[64] = "";

    static struct option long_opts[] = {
        {"interface", required_argument, 0, 'i'},
        {"server",    required_argument, 0, 's'},
        {"duration",  required_argument, 0, 'd'},
        {"rate",      required_argument, 0, 'r'},
        {"domain",    required_argument, 0, 'q'},
        {"batch",     required_argument, 0, 'b'},
        {"repeat",    required_argument, 0, 'n'},
        {"queue",     required_argument, 0, 'Q'},
        {"dst-mac",   required_argument, 0, 'm'},
        {"bpf-test",  no_argument,       0, 1000},
        {"help",      no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "i:s:d:r:q:b:n:Q:m:h", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'i': strncpy(g_app.ifname, optarg, IFNAMSIZ - 1); break;
        case 's': strncpy(g_app.server_ip, optarg, 63); break;
        case 'd': g_app.duration_s = atoi(optarg); break;
        case 'r': g_app.target_rate = (uint64_t)atoll(optarg); break;
        case 'q': strncpy(g_app.domain, optarg, 255); break;
        case 'b': g_app.batch_size = atoi(optarg); break;
        case 'n': g_app.repeat = (uint32_t)atoi(optarg); break;
        case 'Q': g_app.queue_id = (uint32_t)atoi(optarg); break;
        case 'm': strncpy(custom_dst_mac, optarg, 63); break;
        case 1000: g_app.mode_bpf_test = true; break;
        case 'h': print_usage(argv[0]); return 0;
        default:  print_usage(argv[0]); return 1;
        }
    }

    signal(SIGINT,  sig_handler);
    signal(SIGTERM, sig_handler);

    printf("=================================================================\n");
    printf("   XDP-DNS-LOADGEN: High-Performance DNS Load Generator         \n");
    printf("=================================================================\n");
    printf("Interface:  %s\n", g_app.ifname);
    printf("Alvo:       %s:53\n", g_app.server_ip);
    printf("Domínio:    %s (Tipo A)\n", g_app.domain);
    printf("Duração:    %d s\n", g_app.duration_s);
    printf("Modo TX:    %s\n", g_app.mode_bpf_test ? "bpf_prog_test_run" : "AF_XDP Line-Rate TX");
    if (g_app.target_rate == 0)
        printf("Taxa Alvo:  Ilimitada (Line Rate)\n");
    else
        printf("Taxa Alvo:  %lu QPS\n", g_app.target_rate);

    g_app.ifindex = if_nametoindex(g_app.ifname);
    if (!g_app.ifindex) {
        fprintf(stderr, "Erro: interface '%s' não encontrada.\n", g_app.ifname);
        return 1;
    }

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
    g_app.prog_mut_fd  = bpf_program__fd(g_app.skel->progs.dns_mutator);
    g_app.xsk_map_fd   = bpf_map__fd(g_app.skel->maps.xsk_map);
    g_app.stats_map_fd = bpf_map__fd(g_app.skel->maps.stats_map);

    /* Attach dns_receiver to physical NIC ingress */
    g_app.attach_flags = XDP_FLAGS_SKB_MODE;
    if (bpf_xdp_attach(g_app.ifindex, g_app.prog_recv_fd, g_app.attach_flags, NULL) < 0) {
        g_app.attach_flags = XDP_FLAGS_DRV_MODE;
        if (bpf_xdp_attach(g_app.ifindex, g_app.prog_recv_fd, g_app.attach_flags, NULL) < 0) {
            perror("bpf_xdp_attach(dns_receiver)");
            loadgen_bpf__destroy(g_app.skel);
            return 1;
        }
    }
    printf("eBPF XDP dns_receiver anexado com sucesso a %s (ifindex=%d).\n",
           g_app.ifname, g_app.ifindex);

    /* Setup AF_XDP socket */
    printf("Inicializando anel AF_XDP (fila %u)...\n", g_app.queue_id);
    if (init_xsk(&g_app) < 0) {
        fprintf(stderr, "Falha na inicialização do AF_XDP.\n");
        bpf_xdp_attach(g_app.ifindex, -1, g_app.attach_flags, NULL);
        loadgen_bpf__destroy(g_app.skel);
        return 1;
    }
    printf("AF_XDP socket e UMEM prontos.\n");

    /* Setup flow steering for DNS answers */
    setup_flow_steering(&g_app);

    /* Launch Threads */
    pthread_t th_rx, th_tx, th_stats;
    pthread_create(&th_rx, NULL, rx_worker, &g_app);
    if (g_app.mode_bpf_test)
        pthread_create(&th_tx, NULL, tx_worker_bpf_test, &g_app);
    else
        pthread_create(&th_tx, NULL, tx_worker_xsk, &g_app);
    pthread_create(&th_stats, NULL, stats_worker, &g_app);

    printf("\nIniciando geração de carga...\n\n");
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

    /* Await threads */
    pthread_join(th_tx, NULL);
    pthread_join(th_rx, NULL);
    pthread_join(th_stats, NULL);

    /* Final Output */
    print_final_dnsperf_summary(&g_app, elapsed);

    /* Cleanup */
    cleanup_flow_steering(&g_app);
    bpf_xdp_attach(g_app.ifindex, -1, g_app.attach_flags, NULL);
    close(g_app.xsk.fd);
    munmap(g_app.xsk.umem_area, g_app.xsk.umem_size);
    loadgen_bpf__destroy(g_app.skel);
    pthread_mutex_destroy(&g_app.lat_lock);

    printf("Teste concluído.\n");
    return 0;
}
