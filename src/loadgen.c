// SPDX-License-Identifier: GPL-2.0
/*
 * xdp-dns-loadgen — User-space control plane
 *
 * Architecture:
 *   TX: bpf_prog_test_run_opts() drives the dns_mutator XDP program in-kernel.
 *       Each call generates `repeat` packets at near-line-rate with no
 *       user→kernel context switch per packet.
 *
 *   RX: AF_XDP socket (zero-copy when NIC supports it, copy-mode fallback).
 *       The dns_receiver XDP program redirects DNS responses (src-port 53)
 *       into the XSK ring. We batch-read the ring here.
 *
 *   Latency: A 64-bit send timestamp (ns) is embedded at a fixed offset in
 *       the DNS query additional data section (after the QNAME+QTYPE+QCLASS).
 *       The server echoes back the payload as-is (for most resolvers / our
 *       mock_dns_server), so we read it from the response.
 *
 *   Stats: printed every second in dnsperf-compatible format.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <pthread.h>
#include <math.h>
#include <getopt.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/bpf.h>
#include <linux/if_xdp.h>
#include <poll.h>
/* XDP flags — defined in <linux/if_link.h> but may be missing */
#ifndef XDP_FLAGS_SKB_MODE
#define XDP_FLAGS_SKB_MODE  (1U << 1)
#endif
#ifndef XDP_FLAGS_DRV_MODE
#define XDP_FLAGS_DRV_MODE  (1U << 2)
#endif

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

/* Generated skeleton — produced by: bpftool gen skeleton obj/loadgen.bpf.o */
#include "loadgen.skel.h"

/* ------------------------------------------------------------------ */
/* Constants                                                            */
/* ------------------------------------------------------------------ */
#define DNS_PORT           53
#define DEFAULT_IFACE      "enp1s0f0"
#define DEFAULT_SERVER_IP  "192.168.0.1"
#define DEFAULT_DOMAIN     "example.com"
#define DEFAULT_DURATION   30          /* seconds                       */
#define DEFAULT_REPEAT     500000      /* packets per bpf_test_run call */
#define DEFAULT_RATE       0           /* 0 = unlimited                 */

/* AF_XDP / UMEM */
#define UMEM_SIZE          (64 * 1024 * 1024)  /* 64 MiB UMEM           */
#define FRAME_SIZE         4096  /* XSK_UMEM__DEFAULT_FRAME_SIZE */
#define NUM_FRAMES         (UMEM_SIZE / FRAME_SIZE)
#define RX_RING_SIZE       2048
#define FILL_RING_SIZE     4096
#define BATCH_SIZE         256

/* Stats indices (mirror loadgen.bpf.c) */
#define STAT_TX_SENT      0
#define STAT_RX_RECEIVED  1
#define STAT_RX_DROPPED   2
#define STAT_TX_FAIL      3
#define NUM_STATS         4

/* DNS payload offset where we embed the send timestamp (after fixed DNS hdr +
 * QNAME for "example.com" style + QTYPE + QCLASS = 12+13+4 = 29 bytes).
 * We put it in the ADDITIONAL section as raw bytes (the server ignores it or
 * echoes it back; we just need it present in the response payload).
 * Using a fixed offset simplifies extraction from raw packets. */
#define TS_OFFSET_IN_DNS   29   /* bytes from start of DNS header */

/* ------------------------------------------------------------------ */
/* Latency histogram (lock-free per-thread, merged on print)           */
/* ------------------------------------------------------------------ */
#define LAT_HIST_BUCKETS  100000   /* 0–100 000 µs (0.001 ms resolution) */

typedef struct {
    uint64_t counts[LAT_HIST_BUCKETS];
    uint64_t total_samples;
    uint64_t sum_us;           /* sum for mean calculation             */
    uint64_t min_us;
    uint64_t max_us;
} LatHist;

static void lathist_init(LatHist *h)
{
    memset(h, 0, sizeof(*h));
    h->min_us = UINT64_MAX;
}

static void lathist_add(LatHist *h, uint64_t us)
{
    uint64_t bucket = us < LAT_HIST_BUCKETS ? us : LAT_HIST_BUCKETS - 1;
    h->counts[bucket]++;
    h->total_samples++;
    h->sum_us += us;
    if (us < h->min_us) h->min_us = us;
    if (us > h->max_us) h->max_us = us;
}

/* Compute percentile p (0–100.0) from histogram */
static double lathist_percentile(const LatHist *h, double p)
{
    if (h->total_samples == 0) return 0.0;
    uint64_t target = (uint64_t)(h->total_samples * p / 100.0);
    uint64_t cum = 0;
    for (int i = 0; i < LAT_HIST_BUCKETS; i++) {
        cum += h->counts[i];
        if (cum > target)
            return (double)i / 1000.0;  /* µs → ms */
    }
    return (double)(LAT_HIST_BUCKETS - 1) / 1000.0;
}

static double lathist_mean_ms(const LatHist *h)
{
    if (h->total_samples == 0) return 0.0;
    return (double)h->sum_us / h->total_samples / 1000.0;
}

static double lathist_stdev_ms(const LatHist *h)
{
    /* Welford-free approximation: use bucket midpoints */
    if (h->total_samples < 2) return 0.0;
    double mean_us = (double)h->sum_us / h->total_samples;
    double var = 0.0;
    for (int i = 0; i < LAT_HIST_BUCKETS; i++) {
        if (h->counts[i] == 0) continue;
        double diff = (double)i - mean_us;
        var += h->counts[i] * diff * diff;
    }
    return sqrt(var / h->total_samples) / 1000.0; /* µs → ms */
}

/* ------------------------------------------------------------------ */
/* AF_XDP raw ring accessors (no libxdp dependency)                    */
/* ------------------------------------------------------------------ */

/* Mirrors struct xdp_ring_offset from <linux/if_xdp.h> */
typedef struct {
    uint8_t  *map;      /* mmap base for this ring */
    uint64_t  map_size;
    uint32_t *producer;
    uint32_t *consumer;
    uint32_t *flags;
    void     *ring;     /* ring array start        */
    uint32_t  size;     /* number of entries       */
    uint32_t  mask;     /* size - 1                */
} XskRing;

typedef struct {
    int      fd;
    void    *umem_area;
    uint64_t umem_size;
    int      umem_fd;   /* separate umem fd if needed; usually same as sock */

    XskRing  fill;
    XskRing  rx;

    /* next free frame address in umem (bumped on allocation) */
    uint64_t frame_free_head;
} XskSocket;

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

/* ------------------------------------------------------------------ */
/* Packet template                                                      */
/* ------------------------------------------------------------------ */

/* Raw packet buffer (Ethernet + IP + UDP + DNS) */
typedef struct __attribute__((packed)) {
    /* Ethernet */
    uint8_t  dst_mac[6];
    uint8_t  src_mac[6];
    uint16_t ethertype;         /* 0x0800 */
    /* IPv4 */
    uint8_t  ip_vhl;            /* 0x45   */
    uint8_t  ip_tos;
    uint16_t ip_tot_len;
    uint16_t ip_id;
    uint16_t ip_frag;
    uint8_t  ip_ttl;
    uint8_t  ip_proto;          /* 17 UDP */
    uint16_t ip_csum;
    uint32_t ip_src;
    uint32_t ip_dst;
    /* UDP */
    uint16_t udp_sport;
    uint16_t udp_dport;         /* 53 */
    uint16_t udp_len;
    uint16_t udp_csum;
    /* DNS header */
    uint16_t dns_txid;
    uint16_t dns_flags;         /* standard query */
    uint16_t dns_qdcount;       /* 1              */
    uint16_t dns_ancount;       /* 0              */
    uint16_t dns_nscount;       /* 0              */
    uint16_t dns_arcount;       /* 1 (OPT/extra)  */
    /* DNS question: QNAME + QTYPE + QCLASS (variable, max 255 bytes) */
    uint8_t  dns_payload[256];
} PktTemplate;

/* Build a DNS query template for `domain`, type A.
 * Returns total packet length. */
static int build_packet(PktTemplate *pkt,
                        const uint8_t src_mac[6],
                        const uint8_t dst_mac[6],
                        uint32_t src_ip, uint32_t dst_ip,
                        uint16_t src_port,
                        const char *domain)
{
    memset(pkt, 0, sizeof(*pkt));

    /* --- Ethernet --- */
    memcpy(pkt->dst_mac, dst_mac, 6);
    memcpy(pkt->src_mac, src_mac, 6);
    pkt->ethertype = htons(ETH_P_IP);

    /* --- DNS QNAME encoding --- */
    uint8_t *p = pkt->dns_payload;
    int qname_len = 0;
    {
        char tmp[256];
        strncpy(tmp, domain, 255);
        tmp[255] = 0;
        char *tok = strtok(tmp, ".");
        while (tok) {
            int l = strlen(tok);
            if (l > 63) l = 63;
            *p++ = (uint8_t)l;
            memcpy(p, tok, l);
            p += l;
            qname_len += l + 1;
            tok = strtok(NULL, ".");
        }
        *p++ = 0;  /* root label */
        qname_len++;
    }
    /* QTYPE A (1) + QCLASS IN (1) */
    *p++ = 0; *p++ = 1;  /* QTYPE  */
    *p++ = 0; *p++ = 1;  /* QCLASS */
    qname_len += 4;

    /* Embed send timestamp (8 bytes) right after QNAME+QTYPE+QCLASS */
    /* We leave it zero here; the eBPF mutator doesn't touch it,
     * and we overwrite it before each bpf_prog_test_run call */
    /* (populated in TX loop via direct buffer access)            */
    memset(p, 0, 8);
    p += 8;
    qname_len += 8;

    int dns_payload_len = qname_len;
    int dns_total_len   = 12 + dns_payload_len;  /* DNS hdr + payload */
    int udp_total_len   = 8  + dns_total_len;
    int ip_total_len    = 20 + udp_total_len;

    /* --- DNS header --- */
    pkt->dns_txid    = htons(0x1234);  /* mutator will randomise */
    pkt->dns_flags   = htons(0x0100);  /* recursion desired       */
    pkt->dns_qdcount = htons(1);
    pkt->dns_arcount = htons(0);       /* no OPT to keep it simple */

    /* --- UDP header --- */
    pkt->udp_sport = htons(src_port);  /* mutator will randomise  */
    pkt->udp_dport = htons(DNS_PORT);
    pkt->udp_len   = htons((uint16_t)udp_total_len);
    pkt->udp_csum  = 0;  /* disable checksum (IPv4 UDP optional) */

    /* --- IPv4 header --- */
    pkt->ip_vhl     = 0x45;
    pkt->ip_tos     = 0;
    pkt->ip_tot_len = htons((uint16_t)ip_total_len);
    pkt->ip_id      = htons(0x1337);
    pkt->ip_frag    = 0;
    pkt->ip_ttl     = 64;
    pkt->ip_proto   = IPPROTO_UDP;
    pkt->ip_src     = src_ip;
    pkt->ip_dst     = dst_ip;

    /* IPv4 header checksum */
    uint32_t csum = 0;
    uint16_t *hw = (uint16_t *)&pkt->ip_vhl;
    for (int i = 0; i < 10; i++) csum += ntohs(hw[i]);
    while (csum >> 16) csum = (csum & 0xffff) + (csum >> 16);
    pkt->ip_csum = htons((uint16_t)~csum);

    int total_pkt_len = sizeof(struct ethhdr) + ip_total_len;
    return total_pkt_len;
}

/* ------------------------------------------------------------------ */
/* Global state                                                         */
/* ------------------------------------------------------------------ */
static volatile int g_running = 1;

typedef struct {
    /* Atomic counters updated by TX/RX threads */
    volatile uint64_t tx_sent;
    volatile uint64_t rx_received;

    /* Latency histogram (RX thread writes, stats thread reads snapshot) */
    LatHist lat;
    pthread_mutex_t lat_mutex;

    /* Config */
    int         duration_s;
    uint64_t    target_rate;   /* packets/s, 0 = unlimited */
    uint32_t    repeat;        /* bpf_test_run repeat count */

    /* BPF objects */
    struct loadgen_bpf *skel;
    int         prog_mutator_fd;
    int         stats_map_fd;
    int         xsk_map_fd;

    /* XSK socket */
    XskSocket   xsk;

    /* Interface */
    char        ifname[IFNAMSIZ];
    int         ifindex;
    uint32_t    queue_id;

    /* Packet template */
    PktTemplate pkt_tmpl;
    int         pkt_len;
    /* Offset of the embedded timestamp within the raw packet */
    int         ts_offset;     /* bytes from start of packet */

} AppState;

static AppState g_state;

/* ------------------------------------------------------------------ */
/* Signal handler                                                       */
/* ------------------------------------------------------------------ */
static void sig_handler(int sig)
{
    (void)sig;
    g_running = 0;
}

/* ------------------------------------------------------------------ */
/* AF_XDP socket setup (raw, no libxdp)                               */
/* ------------------------------------------------------------------ */
static int xsk_mmap_ring(int fd, int opt, XskRing *ring, uint32_t size)
{
    struct xdp_ring_offset off;
    struct xdp_mmap_offsets mmap_off;
    socklen_t optlen = sizeof(mmap_off);

    if (getsockopt(fd, SOL_XDP, XDP_MMAP_OFFSETS, &mmap_off, &optlen) < 0)
        return -errno;

    uint64_t map_size;

    switch (opt) {
    case XDP_UMEM_FILL_RING:
        off = mmap_off.fr;
        map_size = off.desc + size * sizeof(uint64_t);
        break;
    case XDP_RX_RING:
        off = mmap_off.rx;
        map_size = off.desc + size * sizeof(struct xdp_desc);
        break;
    default:
        return -EINVAL;
    }

    void *map = mmap(NULL, map_size, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_POPULATE, fd,
                     (opt == XDP_UMEM_FILL_RING) ? XDP_UMEM_PGOFF_FILL_RING
                                                 : XDP_PGOFF_RX_RING);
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

static int setup_xsk(XskSocket *xsk, const char *ifname,
                     uint32_t queue_id, int xsk_map_fd)
{
    int ret;
    struct rlimit rlim = { RLIM_INFINITY, RLIM_INFINITY };
    setrlimit(RLIMIT_MEMLOCK, &rlim);

    /* 1. Create AF_XDP socket */
    xsk->fd = socket(AF_XDP, SOCK_RAW, 0);
    if (xsk->fd < 0) { perror("socket AF_XDP"); return -errno; }

    /* 2. Allocate UMEM */
    xsk->umem_size = UMEM_SIZE;
    xsk->umem_area = mmap(NULL, xsk->umem_size,
                          PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB, -1, 0);
    if (xsk->umem_area == MAP_FAILED) {
        /* Fallback: normal pages */
        xsk->umem_area = mmap(NULL, xsk->umem_size,
                              PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (xsk->umem_area == MAP_FAILED) {
            perror("mmap UMEM"); return -errno;
        }
    }
    xsk->frame_free_head = 0;

    /* 3. Register UMEM */
    struct xdp_umem_reg umem_reg = {
        .addr      = (uint64_t)xsk->umem_area,
        .len       = xsk->umem_size,
        .chunk_size = FRAME_SIZE,
        .headroom  = 0,
        .flags     = 0,
    };
    ret = setsockopt(xsk->fd, SOL_XDP, XDP_UMEM_REG,
                     &umem_reg, sizeof(umem_reg));
    if (ret < 0) { perror("XDP_UMEM_REG"); return -errno; }

    /* 4. Set ring sizes */
    uint32_t fill_size = FILL_RING_SIZE;
    uint32_t rx_size   = RX_RING_SIZE;
    ret = setsockopt(xsk->fd, SOL_XDP, XDP_UMEM_FILL_RING,
                     &fill_size, sizeof(fill_size));
    if (ret < 0) { perror("XDP_UMEM_FILL_RING size"); return -errno; }
    ret = setsockopt(xsk->fd, SOL_XDP, XDP_RX_RING,
                     &rx_size, sizeof(rx_size));
    if (ret < 0) { perror("XDP_RX_RING size"); return -errno; }

    /* 5. mmap rings */
    ret = xsk_mmap_ring(xsk->fd, XDP_UMEM_FILL_RING, &xsk->fill, fill_size);
    if (ret < 0) { fprintf(stderr, "mmap fill ring: %s\n", strerror(-ret)); return ret; }

    ret = xsk_mmap_ring(xsk->fd, XDP_RX_RING, &xsk->rx, rx_size);
    if (ret < 0) { fprintf(stderr, "mmap rx ring: %s\n", strerror(-ret)); return ret; }

    /* 6. Pre-populate fill ring with all frames */
    {
        uint32_t prod_idx = *xsk->fill.producer;
        uint32_t n        = xsk->fill.size;
        uint64_t *ring    = xsk->fill.ring;
        for (uint32_t i = 0; i < n; i++) {
            ring[(prod_idx + i) & xsk->fill.mask] =
                xsk->frame_free_head + (uint64_t)i * FRAME_SIZE;
        }
        __sync_synchronize();
        *xsk->fill.producer = prod_idx + n;
        xsk->frame_free_head += (uint64_t)n * FRAME_SIZE;
    }

    /* 7. Bind to the NIC queue */
    struct sockaddr_xdp sxdp = {
        .sxdp_family   = AF_XDP,
        .sxdp_ifindex  = if_nametoindex(ifname),
        .sxdp_queue_id = queue_id,
        .sxdp_flags    = XDP_COPY,  /* copy-mode: works with any driver */
    };
    ret = bind(xsk->fd, (struct sockaddr *)&sxdp, sizeof(sxdp));
    if (ret < 0) { perror("bind XSK"); return -errno; }

    /* 8. Insert into XSK map (key = queue_id) */
    uint32_t key = queue_id;
    ret = bpf_map_update_elem(xsk_map_fd, &key, &xsk->fd, BPF_ANY);
    if (ret < 0) { perror("xsk_map update"); return -errno; }

    return 0;
}

/* ------------------------------------------------------------------ */
/* RX thread: drains AF_XDP ring, counts responses + latency          */
/* ------------------------------------------------------------------ */
static void *rx_thread(void *arg)
{
    AppState *st  = (AppState *)arg;
    XskRing  *rx  = &st->xsk.rx;
    XskRing  *fill = &st->xsk.fill;
    void     *umem = st->xsk.umem_area;
    int       ts_offset = st->ts_offset;

    struct xdp_desc descs[BATCH_SIZE];

    while (g_running) {
        uint32_t cons = *rx->consumer;
        uint32_t prod = *rx->producer;
        __sync_synchronize();

        uint32_t avail = prod - cons;
        if (avail == 0) {
            /* Poll with a short sleep to avoid spinning on empty ring */
            struct pollfd pfd = { .fd = st->xsk.fd, .events = POLLIN };
            poll(&pfd, 1, 1);
            continue;
        }

        if (avail > BATCH_SIZE) avail = BATCH_SIZE;

        for (uint32_t i = 0; i < avail; i++) {
            struct xdp_desc *d = &((struct xdp_desc *)rx->ring)[(cons + i) & rx->mask];
            descs[i] = *d;
        }
        __sync_synchronize();
        *rx->consumer = cons + avail;

        uint64_t now = now_ns();

        for (uint32_t i = 0; i < avail; i++) {
            uint8_t *pkt = (uint8_t *)umem + descs[i].addr;
            uint32_t len = descs[i].len;

            /* Try to extract embedded timestamp */
            if ((int)len > ts_offset + 8) {
                uint64_t send_ns;
                memcpy(&send_ns, pkt + ts_offset, 8);
                if (send_ns != 0 && send_ns < now) {
                    uint64_t lat_us = (now - send_ns) / 1000;
                    pthread_mutex_lock(&st->lat_mutex);
                    lathist_add(&st->lat, lat_us);
                    pthread_mutex_unlock(&st->lat_mutex);
                }
            }

            __sync_fetch_and_add(&st->rx_received, 1);
        }

        /* Recycle frames back to fill ring */
        uint32_t fill_prod = *fill->producer;
        uint64_t *fill_ring = fill->ring;
        for (uint32_t i = 0; i < avail; i++) {
            fill_ring[(fill_prod + i) & fill->mask] =
                descs[i].addr & ~((uint64_t)(FRAME_SIZE - 1));
        }
        __sync_synchronize();
        *fill->producer = fill_prod + avail;
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* TX thread: bpf_prog_test_run loop                                   */
/* ------------------------------------------------------------------ */
static void *tx_thread(void *arg)
{
    AppState *st = (AppState *)arg;

    /* Local copy of template */
    static uint8_t pkt_buf[2048];
    int pkt_len = st->pkt_len;
    memcpy(pkt_buf, &st->pkt_tmpl, pkt_len);

    uint32_t repeat = st->repeat;
    uint64_t target_rate = st->target_rate;

    /* For rate limiting: tokens per ns */
    uint64_t interval_ns = 0;
    if (target_rate > 0) {
        interval_ns = 1000000000ULL / target_rate;
    }

    uint64_t next_send_ns = now_ns();

    while (g_running) {
        /* Rate limiting */
        if (interval_ns > 0) {
            uint64_t now = now_ns();
            if (now < next_send_ns) {
                struct timespec ts = {
                    .tv_sec  = 0,
                    .tv_nsec = (long)(next_send_ns - now),
                };
                nanosleep(&ts, NULL);
            }
            next_send_ns += interval_ns * repeat;
        }

        /* Embed current timestamp into packet */
        uint64_t send_ts = now_ns();
        if (st->ts_offset > 0 && st->ts_offset + 8 <= pkt_len) {
            memcpy(pkt_buf + st->ts_offset, &send_ts, 8);
        }

        /* Run the XDP mutator in-kernel */
        uint8_t out_buf[2048];
        uint32_t out_size = sizeof(out_buf);

        LIBBPF_OPTS(bpf_test_run_opts, opts,
            .data_in      = pkt_buf,
            .data_size_in = pkt_len,
            .data_out     = out_buf,
            .data_size_out = out_size,
            .repeat       = repeat,
        );

        int ret = bpf_prog_test_run_opts(st->prog_mutator_fd, &opts);
        if (ret < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "[TX] bpf_prog_test_run_opts error: %s\n",
                    strerror(errno));
            break;
        }

        __sync_fetch_and_add(&st->tx_sent, (uint64_t)repeat);
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Stats thread: print metrics every second                             */
/* ------------------------------------------------------------------ */
static void *stats_thread(void *arg)
{
    AppState *st = (AppState *)arg;

    uint64_t prev_tx  = 0;
    uint64_t prev_rx  = 0;
    int      interval = 0;

    while (g_running) {
        sleep(1);
        interval++;

        uint64_t tx_now = st->tx_sent;
        uint64_t rx_now = st->rx_received;
        uint64_t tx_delta = tx_now - prev_tx;
        uint64_t rx_delta = rx_now - prev_rx;
        prev_tx = tx_now;
        prev_rx = rx_now;

        uint64_t lost    = tx_now > rx_now ? tx_now - rx_now : 0;
        double   loss_pct = tx_now > 0
                          ? (double)lost / tx_now * 100.0
                          : 0.0;

        /* Snapshot latency histogram */
        LatHist snap;
        pthread_mutex_lock(&st->lat_mutex);
        snap = st->lat;
        pthread_mutex_unlock(&st->lat_mutex);

        double mean_ms  = lathist_mean_ms(&snap);
        double stdev_ms = lathist_stdev_ms(&snap);
        double min_ms   = snap.total_samples > 0
                        ? (double)snap.min_us / 1000.0 : 0.0;
        double max_ms   = (double)snap.max_us / 1000.0;
        double p50      = lathist_percentile(&snap, 50.0);
        double p90      = lathist_percentile(&snap, 90.0);
        double p95      = lathist_percentile(&snap, 95.0);
        double p99      = lathist_percentile(&snap, 99.0);
        double p999     = lathist_percentile(&snap, 99.9);

        printf("[%d s] Queries sent: %lu, Queries completed: %lu, "
               "Queries lost: %lu (%.2f%%)\n",
               interval, tx_now, rx_now, lost, loss_pct);
        printf("  QPS Atual (TX): %lu q/s  |  RX: %lu q/s\n",
               tx_delta, rx_delta);
        if (snap.total_samples > 0) {
            printf("  [Latencia] mean: %.3f ms, min: %.3f ms, max: %.3f ms, "
                   "stdev: %.3f ms\n",
                   mean_ms, min_ms, max_ms, stdev_ms);
            printf("  [Latencia] p50: %.3f ms, p90: %.3f ms, p95: %.3f ms, "
                   "p99: %.3f ms, p99.9: %.3f ms\n",
                   p50, p90, p95, p99, p999);
        }
        fflush(stdout);
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Read BPF stats map (sum across all CPUs)                            */
/* ------------------------------------------------------------------ */
static void read_bpf_stats(int stats_map_fd, uint64_t out[NUM_STATS])
{
    int ncpus = libbpf_num_possible_cpus();
    uint64_t *percpu = calloc(ncpus, sizeof(uint64_t));
    if (!percpu) return;

    for (int i = 0; i < NUM_STATS; i++) {
        uint32_t key = (uint32_t)i;
        if (bpf_map_lookup_elem(stats_map_fd, &key, percpu) == 0) {
            uint64_t sum = 0;
            for (int c = 0; c < ncpus; c++) sum += percpu[c];
            out[i] = sum;
        }
    }
    free(percpu);
}

/* ------------------------------------------------------------------ */
/* Print final summary (dnsperf-compatible format)                      */
/* ------------------------------------------------------------------ */
static void print_final_summary(AppState *st, double elapsed_s)
{
    uint64_t tx = st->tx_sent;
    uint64_t rx = st->rx_received;
    uint64_t lost = tx > rx ? tx - rx : 0;
    double loss_pct = tx > 0 ? (double)lost / tx * 100.0 : 0.0;

    LatHist snap;
    pthread_mutex_lock(&st->lat_mutex);
    snap = st->lat;
    pthread_mutex_unlock(&st->lat_mutex);

    double mean_ms  = lathist_mean_ms(&snap);
    double stdev_ms = lathist_stdev_ms(&snap);
    double min_ms   = snap.total_samples > 0
                    ? (double)snap.min_us / 1000.0 : 0.0;
    double max_ms   = (double)snap.max_us / 1000.0;
    double p50      = lathist_percentile(&snap, 50.0);
    double p90      = lathist_percentile(&snap, 90.0);
    double p95      = lathist_percentile(&snap, 95.0);
    double p99      = lathist_percentile(&snap, 99.0);
    double p999     = lathist_percentile(&snap, 99.9);

    /* Read kernel-side stats for cross-check */
    uint64_t bpf_stats[NUM_STATS] = {0};
    read_bpf_stats(st->stats_map_fd, bpf_stats);

    printf("\n");
    printf("Statistics:\n\n");
    printf("  Queries sent:      %lu\n", tx);
    printf("  Queries completed: %lu (%.2f%%)\n", rx,
           tx > 0 ? (double)rx / tx * 100.0 : 0.0);
    printf("  Queries lost:      %lu (%.2f%%)\n", lost, loss_pct);
    printf("\n");
    printf("  Response latency (all times in milliseconds):\n");
    printf("    Average:  %.3f\n", mean_ms);
    printf("    Min:      %.3f\n", min_ms);
    printf("    Max:      %.3f\n", max_ms);
    printf("    Std Dev:  %.3f\n", stdev_ms);
    printf("\n");
    printf("    50th percentile: %.3f\n", p50);
    printf("    90th percentile: %.3f\n", p90);
    printf("    95th percentile: %.3f\n", p95);
    printf("    99th percentile: %.3f\n", p99);
    printf("  99.9th percentile: %.3f\n", p999);
    printf("\n");
    printf("  DNS Query Throughput: %.0f qps\n", (double)tx / elapsed_s);
    printf("  [BPF] TX sent: %lu, RX received: %lu, TX fail: %lu\n",
           bpf_stats[STAT_TX_SENT], bpf_stats[STAT_RX_RECEIVED],
           bpf_stats[STAT_TX_FAIL]);
}

/* ------------------------------------------------------------------ */
/* Resolve server MAC via ARP (send gratuitous ARP and wait)           */
/* If resolution fails, user must provide MAC manually.                 */
/* ------------------------------------------------------------------ */
static int resolve_mac(const char *ifname, const char *server_ip,
                       uint8_t dst_mac[6])
{
    /* Try to read from ARP table */
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ip neigh show %s 2>/dev/null", server_ip);
    FILE *f = popen(cmd, "r");
    if (!f) return -1;
    char line[256] = {0};
    fgets(line, sizeof(line), f);
    pclose(f);

    /* Example: "192.168.0.1 dev enp1s0f0 lladdr 00:11:22:33:44:55 REACHABLE" */
    char *ll = strstr(line, "lladdr");
    if (!ll) {
        /* Trigger ARP by pinging */
        snprintf(cmd, sizeof(cmd),
                 "ping -c 1 -W 1 -I %s %s >/dev/null 2>&1", ifname, server_ip);
        system(cmd);
        /* Retry */
        snprintf(cmd, sizeof(cmd), "ip neigh show %s 2>/dev/null", server_ip);
        f = popen(cmd, "r");
        if (!f) return -1;
        memset(line, 0, sizeof(line));
        fgets(line, sizeof(line), f);
        pclose(f);
        ll = strstr(line, "lladdr");
        if (!ll) return -1;
    }

    unsigned int m[6];
    if (sscanf(ll + 7, "%x:%x:%x:%x:%x:%x",
               &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6)
        return -1;
    for (int i = 0; i < 6; i++) dst_mac[i] = (uint8_t)m[i];
    return 0;
}

/* ------------------------------------------------------------------ */
/* Get interface MAC address                                            */
/* ------------------------------------------------------------------ */
static int get_iface_mac(const char *ifname, uint8_t mac[6])
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -errno;
    struct ifreq ifr;
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
        close(fd);
        return -errno;
    }
    memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
    close(fd);
    return 0;
}

/* Get interface IPv4 address */
static int get_iface_ip(const char *ifname, uint32_t *ip_be)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -errno;
    struct ifreq ifr;
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    ifr.ifr_addr.sa_family = AF_INET;
    if (ioctl(fd, SIOCGIFADDR, &ifr) < 0) {
        close(fd);
        return -errno;
    }
    *ip_be = ((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr.s_addr;
    close(fd);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Usage                                                                */
/* ------------------------------------------------------------------ */
static void print_usage(const char *prog)
{
    printf("Uso: %s [opções]\n\n", prog);
    printf("  -i, --interface <iface>   Interface de rede (padrão: %s)\n", DEFAULT_IFACE);
    printf("  -s, --server    <ip>      IP do servidor DNS (padrão: %s)\n", DEFAULT_SERVER_IP);
    printf("  -d, --duration  <s>       Duração do teste em segundos (padrão: %d)\n", DEFAULT_DURATION);
    printf("  -r, --rate      <qps>     Taxa alvo em q/s (0=ilimitado, padrão: %d)\n", DEFAULT_RATE);
    printf("  -q, --domain    <nome>    Domínio a consultar (padrão: %s)\n", DEFAULT_DOMAIN);
    printf("  -t, --type      <tipo>    Tipo de query DNS (A|AAAA|MX, padrão: A)\n");
    printf("  -n, --repeat    <n>       Repetições por chamada bpf_test_run (padrão: %d)\n", DEFAULT_REPEAT);
    printf("  -Q, --queue     <id>      Fila XDP/AF_XDP (padrão: 0)\n");
    printf("  -m, --dst-mac   <mac>     MAC do servidor (auto-detectado se omitido)\n");
    printf("  -h, --help                Mostra esta ajuda\n");
}

/* ------------------------------------------------------------------ */
/* Main                                                                 */
/* ------------------------------------------------------------------ */
int main(int argc, char *argv[])
{
    /* Defaults */
    char ifname[IFNAMSIZ]    = DEFAULT_IFACE;
    char server_ip[64]       = DEFAULT_SERVER_IP;
    char domain[256]         = DEFAULT_DOMAIN;
    int  duration_s          = DEFAULT_DURATION;
    uint64_t target_rate     = DEFAULT_RATE;
    uint32_t repeat          = DEFAULT_REPEAT;
    uint32_t queue_id        = 0;
    char dst_mac_str[64]     = "";

    static struct option long_opts[] = {
        {"interface", required_argument, 0, 'i'},
        {"server",    required_argument, 0, 's'},
        {"duration",  required_argument, 0, 'd'},
        {"rate",      required_argument, 0, 'r'},
        {"domain",    required_argument, 0, 'q'},
        {"type",      required_argument, 0, 't'},
        {"repeat",    required_argument, 0, 'n'},
        {"queue",     required_argument, 0, 'Q'},
        {"dst-mac",   required_argument, 0, 'm'},
        {"help",      no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    int c;
    while ((c = getopt_long(argc, argv, "i:s:d:r:q:t:n:Q:m:h",
                            long_opts, NULL)) != -1) {
        switch (c) {
        case 'i': strncpy(ifname,     optarg, IFNAMSIZ - 1);  break;
        case 's': strncpy(server_ip,  optarg, 63);            break;
        case 'd': duration_s  = atoi(optarg);                 break;
        case 'r': target_rate = (uint64_t)atoll(optarg);      break;
        case 'q': strncpy(domain, optarg, 255);               break;
        case 't': /* TODO: AAAA/MX support */                 break;
        case 'n': repeat = (uint32_t)atoi(optarg);            break;
        case 'Q': queue_id = (uint32_t)atoi(optarg);          break;
        case 'm': strncpy(dst_mac_str, optarg, 63);           break;
        case 'h': print_usage(argv[0]); return 0;
        default:  print_usage(argv[0]); return 1;
        }
    }

    /* ---- Set up signal handling ---- */
    signal(SIGINT,  sig_handler);
    signal(SIGTERM, sig_handler);

    printf("=== xdp-dns-loadgen ===\n");
    printf("Interface: %s  |  Servidor: %s  |  Domínio: %s\n",
           ifname, server_ip, domain);
    printf("Duração: %d s  |  Taxa: %s  |  Repeat: %u\n",
           duration_s,
           target_rate == 0 ? "ilimitada" : "limitada",
           repeat);

    /* ---- Resolve source MAC / IP ---- */
    uint8_t src_mac[6], dst_mac[6];
    if (get_iface_mac(ifname, src_mac) < 0) {
        fprintf(stderr, "Erro: não foi possível obter MAC de %s\n", ifname);
        return 1;
    }

    if (strlen(dst_mac_str) > 0) {
        unsigned int m[6];
        if (sscanf(dst_mac_str, "%x:%x:%x:%x:%x:%x",
                   &m[0],&m[1],&m[2],&m[3],&m[4],&m[5]) != 6) {
            fprintf(stderr, "MAC inválido: %s\n", dst_mac_str);
            return 1;
        }
        for (int i = 0; i < 6; i++) dst_mac[i] = (uint8_t)m[i];
    } else {
        printf("Resolvendo MAC do servidor %s...\n", server_ip);
        if (resolve_mac(ifname, server_ip, dst_mac) < 0) {
            fprintf(stderr, "Erro: não foi possível resolver MAC de %s. "
                    "Use --dst-mac.\n", server_ip);
            return 1;
        }
    }

    printf("MAC src: %02x:%02x:%02x:%02x:%02x:%02x  |  "
           "MAC dst: %02x:%02x:%02x:%02x:%02x:%02x\n",
           src_mac[0], src_mac[1], src_mac[2],
           src_mac[3], src_mac[4], src_mac[5],
           dst_mac[0], dst_mac[1], dst_mac[2],
           dst_mac[3], dst_mac[4], dst_mac[5]);

    uint32_t src_ip_be = 0, dst_ip_be = 0;
    if (get_iface_ip(ifname, &src_ip_be) < 0) {
        fprintf(stderr, "Erro: não foi possível obter IP de %s\n", ifname);
        return 1;
    }
    inet_pton(AF_INET, server_ip, &dst_ip_be);

    /* ---- Build packet template ---- */
    memset(&g_state, 0, sizeof(g_state));
    pthread_mutex_init(&g_state.lat_mutex, NULL);
    lathist_init(&g_state.lat);

    g_state.pkt_len = build_packet(&g_state.pkt_tmpl,
                                   src_mac, dst_mac,
                                   src_ip_be, dst_ip_be,
                                   4321, domain);

    /* Timestamp offset = start of packet + ETH(14) + IP(20) + UDP(8) + DNS_HDR(12) + TS_OFFSET_IN_DNS */
    g_state.ts_offset = 14 + 20 + 8 + 12 + TS_OFFSET_IN_DNS;

    /* ---- Load BPF skeleton ---- */
    struct loadgen_bpf *skel = loadgen_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "Erro ao carregar BPF skeleton\n");
        return 1;
    }

    /* Attach dns_receiver to the physical NIC */
    int ifindex = if_nametoindex(ifname);
    if (!ifindex) {
        fprintf(stderr, "Interface %s não encontrada\n", ifname);
        return 1;
    }

    /* Use XDP generic mode (SKB) for maximum compatibility */
    int attach_flags = XDP_FLAGS_SKB_MODE;
    int prog_recv_fd = bpf_program__fd(skel->progs.dns_receiver);
    if (bpf_xdp_attach(ifindex, prog_recv_fd, attach_flags, NULL) < 0) {
        /* Try native mode if SKB fails */
        attach_flags = XDP_FLAGS_DRV_MODE;
        if (bpf_xdp_attach(ifindex, prog_recv_fd, attach_flags, NULL) < 0) {
            perror("bpf_xdp_attach");
            return 1;
        }
    }

    printf("Programa XDP dns_receiver anexado a %s (ifindex=%d)\n",
           ifname, ifindex);

    g_state.skel           = skel;
    g_state.prog_mutator_fd = bpf_program__fd(skel->progs.dns_mutator);
    g_state.stats_map_fd   = bpf_map__fd(skel->maps.stats_map);
    g_state.xsk_map_fd     = bpf_map__fd(skel->maps.xsk_map);
    g_state.duration_s     = duration_s;
    g_state.target_rate    = target_rate;
    g_state.repeat         = repeat;
    g_state.ifindex        = ifindex;
    g_state.queue_id       = queue_id;
    strncpy(g_state.ifname, ifname, IFNAMSIZ - 1);

    /* ---- Set up AF_XDP socket ---- */
    printf("Configurando AF_XDP socket (fila %u)...\n", queue_id);
    if (setup_xsk(&g_state.xsk, ifname, queue_id, g_state.xsk_map_fd) < 0) {
        fprintf(stderr, "Erro ao configurar AF_XDP socket\n");
        goto cleanup;
    }
    printf("AF_XDP socket pronto.\n");

    /* ---- Start threads ---- */
    pthread_t th_rx, th_tx, th_stats;
    pthread_create(&th_rx,    NULL, rx_thread,    &g_state);
    pthread_create(&th_tx,    NULL, tx_thread,    &g_state);
    pthread_create(&th_stats, NULL, stats_thread, &g_state);

    struct timespec start_ts, end_ts;
    clock_gettime(CLOCK_MONOTONIC, &start_ts);

    /* Wait for duration or SIGINT */
    if (duration_s > 0) {
        sleep(duration_s);
        g_running = 0;
    } else {
        /* Run until Ctrl+C */
        pause();
    }

    clock_gettime(CLOCK_MONOTONIC, &end_ts);
    double elapsed = (end_ts.tv_sec  - start_ts.tv_sec) +
                     (end_ts.tv_nsec - start_ts.tv_nsec) / 1e9;

    pthread_join(th_tx,    NULL);
    pthread_join(th_rx,    NULL);
    pthread_join(th_stats, NULL);

    /* ---- Final summary ---- */
    print_final_summary(&g_state, elapsed);

cleanup:
    /* Detach XDP program */
    bpf_xdp_attach(ifindex, -1, attach_flags, NULL);
    loadgen_bpf__destroy(skel);

    pthread_mutex_destroy(&g_state.lat_mutex);
    return 0;
}
