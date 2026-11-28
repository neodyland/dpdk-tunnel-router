/* Fragmentation microbenchmark (development tool).
 *
 * Compares the two ways to turn one oversized packet into fragments:
 *
 *   old : tr_frag4/6() into malloc'ed buffers, then one mbuf + copy per
 *         fragment (what tunnel_send and the forwarding path used to do)
 *   new : tr_frag4/6_mbufs() writing each fragment straight into an mbuf
 *         (one copy, no heap allocation)
 *
 * Both variants allocate and free the same number of mbufs, so the reported
 * difference is exactly the malloc/free plus the second copy.
 *
 *   make -C core fragbench && make -C core fragbench-run
 */
#include "engine.h"
#include "reasm.h"
#include "util.h"

#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BENCH_TOTAL 100000
#define BENCH_ROUNDS 7
#define UNDER_MTU 1500

static inline uint64_t tsc_read(void)
{
    uint32_t lo, hi;

    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

/* Build a packet with a valid IPv4/IPv6 header and `len` total bytes. */
static void build_packet(uint8_t *p, int family, uint32_t len)
{
    memset(p, 0x5a, len);
    if (family == 4) {
        p[0] = 0x45;
        p[2] = (uint8_t)(len >> 8);
        p[3] = (uint8_t)len;
        p[6] = 0; /* flags / fragment offset: a clampable frame is not a fragment */
        p[7] = 0;
        p[8] = 64;
        p[9] = 17;
        uint16_t c = tr_checksum16(p, 20, 0);
        p[10] = (uint8_t)(c >> 8);
        p[11] = (uint8_t)c;
    } else {
        p[0] = 0x60;
        p[4] = (uint8_t)((len - 40) >> 8);
        p[5] = (uint8_t)(len - 40);
        p[6] = 17;
        p[7] = 64;
    }
}

/* Ethernet (+ optional VLAN) frame with a 60 byte IPv4/TCP header area. */
static void build_tcp_frame(uint8_t *p, int vlan, int syn)
{
    uint32_t l3 = vlan ? 18 : 14;
    uint8_t *ip = p + l3;
    uint8_t *tcp = ip + 20;
    uint16_t c;

    memset(p, 0, l3 + 60);
    p[0] = 0x02;
    p[6] = 0x02;
    if (vlan) {
        p[12] = 0x81;
        p[13] = 0x00;
        p[15] = 10;
        p[16] = 0x08;
        p[17] = 0x00;
    } else {
        p[12] = 0x08;
        p[13] = 0x00;
    }
    ip[0] = 0x45;
    ip[3] = 60;
    ip[8] = 64;
    ip[9] = 6; /* TCP */
    tcp[12] = (uint8_t)(syn ? 0x60 : 0x50); /* SYN carries a 4 byte option */
    tcp[13] = (uint8_t)(syn ? 0x02 : 0x10);
    if (syn) {
        tcp[20] = 2; /* MSS option */
        tcp[21] = 4;
        tcp[22] = 0x05;
        tcp[23] = 0xb4;
    }
    c = tr_checksum16(ip, 20, 0);
    ip[10] = (uint8_t)(c >> 8);
    ip[11] = (uint8_t)c;
}

static void report(const char *tag, uint32_t frags, double cyc)
{
    printf("%-18s %8.1f cyc/pkt  %6.1f cyc/frag  (%u frags)\n", tag, cyc,
           cyc / (frags ? frags : 1), frags);
}

static double run_old(struct rte_mempool *mp, const uint8_t *pkt, uint32_t len,
                      int family, uint32_t *frags_out)
{
    double best = 0;
    struct tr_frag_packet frags[TR_FRAG_MAX_OUT];

    for (int r = 0; r < BENCH_ROUNDS; r++) {
        uint64_t t0 = tsc_read();

        for (int i = 0; i < BENCH_TOTAL; i++) {
            int n = family == 4
                        ? tr_frag4(pkt, len, UNDER_MTU, frags, TR_FRAG_MAX_OUT)
                        : tr_frag6(pkt, len, UNDER_MTU, 0x1234, frags,
                                   TR_FRAG_MAX_OUT);
            if (n <= 0)
                return -1;
            *frags_out = (uint32_t)n;
            for (int j = 0; j < n; j++) {
                struct rte_mbuf *m = rte_pktmbuf_alloc(mp);
                if (!m)
                    return -1;
                if (!rte_pktmbuf_append(m, (uint16_t)frags[j].len)) {
                    rte_pktmbuf_free(m);
                    return -1;
                }
                memcpy(rte_pktmbuf_mtod(m, uint8_t *), frags[j].data,
                       frags[j].len);
                rte_pktmbuf_free(m);
                free(frags[j].data);
            }
        }
        double cyc = (double)(tsc_read() - t0) / BENCH_TOTAL;
        if (best == 0 || cyc < best)
            best = cyc;
    }
    return best;
}

/* Zero-copy variant: the first fragment reuses the mbuf that holds the packet,
 * which is what the engine has (the encapsulated packet already lives in one).
 * Each iteration restores the header bytes and lengths that fragmentation
 * rewrites, so no staging copy is measured. */
static double run_reuse(struct rte_mempool *mp, const uint8_t *pkt,
                        uint32_t len, int family, uint32_t *frags_out)
{
    struct rte_mbuf *first = rte_pktmbuf_alloc(mp);
    struct rte_mbuf *frags[TR_FRAG_MAX_OUT];
    uint8_t *data;
    double best = 0;

    if (!first || !rte_pktmbuf_append(first, (uint16_t)len))
        return -1;
    data = rte_pktmbuf_mtod(first, uint8_t *);
    memcpy(data, pkt, len);
    for (int r = 0; r < BENCH_ROUNDS; r++) {
        uint64_t t0 = tsc_read();

        for (int i = 0; i < BENCH_TOTAL; i++) {
            int n;

            /* Put the packet back: only the header area and the lengths that
             * the in-place transform touched have to be restored. */
            rte_pktmbuf_reset(first);
            first->pkt_len = len;
            first->data_len = (uint16_t)(len < 56 ? len : 56);
            memcpy(rte_pktmbuf_mtod(first, uint8_t *), pkt, len < 56 ? len : 56);
            first->data_len = (uint16_t)len;
            n = family == 4
                    ? tr_frag4_mbufs_reuse(mp, first, UNDER_MTU, 0x4242, frags,
                                           TR_FRAG_MAX_OUT)
                    : tr_frag6_mbufs_reuse(mp, first, UNDER_MTU, 0x4242, frags,
                                           TR_FRAG_MAX_OUT);
            if (n <= 0)
                return -1;
            *frags_out = (uint32_t)n;
            for (int j = 1; j < n; j++)
                rte_pktmbuf_free(frags[j]);
        }
        double cyc = (double)(tsc_read() - t0) / BENCH_TOTAL;
        if (best == 0 || cyc < best)
            best = cyc;
    }
    rte_pktmbuf_free(first);
    return best;
}

/* Same as run_reuse, plus the per-fragment link header that
 * send_outer_frame_mac() prepends before the shared egress path.  The delta
 * against run_reuse is the floor a "batched egress" could not remove. */
static double run_reuse_send(struct rte_mempool *mp, const uint8_t *pkt,
                             uint32_t len, int family, uint32_t *frags_out)
{
    struct rte_mbuf *first = rte_pktmbuf_alloc(mp);
    struct rte_mbuf *frags[TR_FRAG_MAX_OUT];
    double best = 0;

    if (!first || !rte_pktmbuf_append(first, (uint16_t)len))
        return -1;
    memcpy(rte_pktmbuf_mtod(first, uint8_t *), pkt, len);
    for (int r = 0; r < BENCH_ROUNDS; r++) {
        uint64_t t0 = tsc_read();

        for (int i = 0; i < BENCH_TOTAL; i++) {
            int n;

            rte_pktmbuf_reset(first);
            first->pkt_len = len;
            first->data_len = (uint16_t)(len < 56 ? len : 56);
            memcpy(rte_pktmbuf_mtod(first, uint8_t *), pkt, len < 56 ? len : 56);
            first->data_len = (uint16_t)len;
            n = family == 4
                    ? tr_frag4_mbufs_reuse(mp, first, UNDER_MTU, 0x4242, frags,
                                           TR_FRAG_MAX_OUT)
                    : tr_frag6_mbufs_reuse(mp, first, UNDER_MTU, 0x4242, frags,
                                           TR_FRAG_MAX_OUT);
            if (n <= 0)
                return -1;
            *frags_out = (uint32_t)n;
            for (int j = 0; j < n; j++) {
                uint8_t *p = (uint8_t *)rte_pktmbuf_prepend(frags[j], 14);
                if (!p)
                    return -1;
                memset(p, 0, 14);
                p[12] = 0x86;
                p[13] = 0xdd;
                rte_pktmbuf_free(frags[j]);
            }
        }
        double cyc = (double)(tsc_read() - t0) / BENCH_TOTAL;
        if (best == 0 || cyc < best)
            best = cyc;
    }
    rte_pktmbuf_free(first);
    return best;
}

static double run_new(struct rte_mempool *mp, const uint8_t *pkt, uint32_t len,
                      int family, uint32_t *frags_out)
{
    double best = 0;
    struct rte_mbuf *frags[TR_FRAG_MAX_OUT];

    for (int r = 0; r < BENCH_ROUNDS; r++) {
        uint64_t t0 = tsc_read();

        for (int i = 0; i < BENCH_TOTAL; i++) {
            int n = family == 4
                        ? tr_frag4_mbufs(mp, pkt, len, UNDER_MTU, 0x4242,
                                         frags, TR_FRAG_MAX_OUT)
                        : tr_frag6_mbufs(mp, pkt, len, UNDER_MTU, 0x1234,
                                         frags, TR_FRAG_MAX_OUT);
            if (n <= 0)
                return -1;
            *frags_out = (uint32_t)n;
            for (int j = 0; j < n; j++)
                rte_pktmbuf_free(frags[j]);
        }
        double cyc = (double)(tsc_read() - t0) / BENCH_TOTAL;
        if (best == 0 || cyc < best)
            best = cyc;
    }
    return best;
}

/* The tunnel path used to call tr_random_u32() for every packet; its state is
 * a process-wide atomic, so all workers contend for one cache line.  Measure
 * what that costs, single threaded and with four workers hammering it. */
struct prng_arg {
    int iters;
    uint32_t sink;
};

static void *prng_thread(void *p)
{
    struct prng_arg *a = p;

    for (int i = 0; i < a->iters; i++)
        a->sink += tr_random_u32();
    return NULL;
}

static void measure_prng(void)
{
    const int iters = 2000000;
    struct prng_arg a = {.iters = iters, .sink = 0};
    uint64_t t0 = tsc_read();

    prng_thread(&a);
    double single = (double)(tsc_read() - t0) / iters;

    pthread_t th[4];
    struct prng_arg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].iters = iters / 4;
        args[i].sink = 0;
    }
    t0 = tsc_read();
    for (int i = 0; i < 4; i++)
        pthread_create(&th[i], NULL, prng_thread, &args[i]);
    for (int i = 0; i < 4; i++)
        pthread_join(th[i], NULL);
    double four = (double)(tsc_read() - t0) / iters;

    printf("tr_random_u32() (removed from the tunnel path):\n");
    printf("%-18s %8.1f cyc/call\n", "1 thread", single);
    printf("%-18s %8.1f cyc/call  (sink %u)\n", "4 threads", four,
           a.sink ^ args[0].sink ^ args[1].sink ^ args[2].sink ^ args[3].sink);
    printf("\n");
}

int main(void)
{
    char *eal_argv[] = {"frag_bench", "--no-huge", "--no-pci", "--lcores",
                        "0",          "-m",        "512",        NULL};
    struct rte_mempool *mp;
    static uint8_t big4[9000], big6[9000], small4[1504], small6[1504];
    uint32_t nf;

    if (rte_eal_init(7, eal_argv) < 0) {
        fprintf(stderr, "EAL init failed\n");
        return 1;
    }
    mp = rte_pktmbuf_pool_create("frag_pool", 16384, 256, 0, 10240,
                                 rte_socket_id());
    if (!mp) {
        fprintf(stderr, "mempool: %s\n", rte_strerror(rte_errno));
        return 1;
    }
    build_packet(big4, 4, sizeof(big4));
    build_packet(big6, 6, sizeof(big6));
    build_packet(small4, 4, sizeof(small4));
    build_packet(small6, 6, sizeof(small6));

    printf("underlay MTU %d, %d packets per round, best of %d rounds\n\n",
           UNDER_MTU, BENCH_TOTAL, BENCH_ROUNDS);
    measure_prng();

    struct {
        const char *tag;
        int family;
        const uint8_t *pkt;
        uint32_t len;
    } cases[] = {
        {"v4 9000B", 4, big4, sizeof(big4)},
        {"v4 1504B", 4, small4, sizeof(small4)},
        {"v6 9000B", 6, big6, sizeof(big6)},
        {"v6 1504B", 6, small6, sizeof(small6)},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        double old_cyc = run_old(mp, cases[i].pkt, cases[i].len,
                                 cases[i].family, &nf);
        uint32_t frags = nf;
        double new_cyc = run_new(mp, cases[i].pkt, cases[i].len,
                                 cases[i].family, &nf);
        if (old_cyc < 0 || new_cyc < 0) {
            fprintf(stderr, "%s: fragmentation failed\n", cases[i].tag);
            return 1;
        }
        char tag[32];
        snprintf(tag, sizeof(tag), "%s old", cases[i].tag);
        report(tag, frags, old_cyc);
        snprintf(tag, sizeof(tag), "%s new", cases[i].tag);
        report(tag, nf, new_cyc);
        uint32_t nf2 = 0;
        double reuse_cyc = run_reuse(mp, cases[i].pkt, cases[i].len,
                                     cases[i].family, &nf2);
        double reuse_net = reuse_cyc;
        snprintf(tag, sizeof(tag), "%s reuse", cases[i].tag);
        report(tag, nf2, reuse_net);
        printf("%-18s %8.1f%% faster (vs old)\n", "  delta",
               100.0 * (old_cyc - new_cyc) / old_cyc);
        printf("%-18s %8.1f%% faster (vs new)\n", "  reuse",
               100.0 * (new_cyc - reuse_net) / new_cyc);
        uint32_t nf3 = 0;
        double send_cyc = run_reuse_send(mp, cases[i].pkt, cases[i].len,
                                         cases[i].family, &nf3);
        snprintf(tag, sizeof(tag), "%s +eth", cases[i].tag);
        report(tag, nf3, send_cyc);
        printf("%-18s %8.1f cyc/pkt for the link header of every fragment\n",
               "  link hdr cost", send_cyc - reuse_cyc);
        printf("\n");
    }

    /* MSS clamping: the fast reject (TCP data) and the rewrite (SYN). */
    static uint8_t data4[14 + 60], syn4[14 + 60], syn4vlan[18 + 60];
    build_tcp_frame(data4, 0, 0);
    build_tcp_frame(syn4, 0, 1);
    build_tcp_frame(syn4vlan, 1, 1);

    printf("MSS clamp (frame level, max_mss 1372):\n");
    struct {
        const char *tag;
        uint8_t *frame;
        uint32_t len;
        int expect;
        uint32_t mss_off; /* byte offset of the MSS option value */
    } mss[] = {
        {"tcp data", data4, sizeof(data4), 0, 0},
        {"tcp syn", syn4, sizeof(syn4), 1, 14 + 20 + 22},
        {"tcp syn vlan", syn4vlan, sizeof(syn4vlan), 1, 18 + 20 + 22},
    };
    for (size_t i = 0; i < sizeof(mss) / sizeof(mss[0]); i++) {
        double best = 0;
        int last = -1;

        for (int r = 0; r < BENCH_ROUNDS; r++) {
            uint64_t t0 = tsc_read();
            for (int j = 0; j < BENCH_TOTAL; j++) {
                /* Restore the MSS so the rewrite happens on every call. */
                if (mss[i].mss_off) {
                    mss[i].frame[mss[i].mss_off] = 0x05;
                    mss[i].frame[mss[i].mss_off + 1] = 0xb4;
                }
                last = tr_mss_clamp_frame(mss[i].frame, mss[i].len, 1372);
            }
            double cyc = (double)(tsc_read() - t0) / BENCH_TOTAL;
            if (best == 0 || cyc < best)
                best = cyc;
        }
        printf("%-18s %8.1f cyc/pkt  (%s)\n", mss[i].tag, best,
               last == mss[i].expect ? "as expected" : "UNEXPECTED");
    }

    rte_mempool_free(mp);
    rte_eal_cleanup();
    return 0;
}
