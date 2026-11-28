/* Reassembly microbenchmark (development tool).
 *
 * Feeds a fragmented 9000 byte packet through tr_reasm4_input/tr_reasm6_input
 * once per iteration, using a fresh identifier each time so every iteration
 * pays the "first fragment of a new packet" cost.  That is the shape of
 * traffic an overlay MTU larger than the underlay MTU produces.
 *
 *   make -C core reasmbench-run
 */
#include "reasm.h"
#include "util.h"

#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ITERS 200000
#define ROUNDS 7
#define BIG_LEN 9000
#define UNDER_MTU 1500

static inline uint64_t tsc_read(void)
{
    uint32_t lo, hi;

    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

static void report(const char *tag, double cyc, int nfrags)
{
    printf("%-16s %8.1f cyc/pkt  %6.1f cyc/frag  (%d frags)\n", tag, cyc,
           cyc / nfrags, nfrags);
}

/* Split `len` bytes of payload into `chunk` sized fragments (multiple of 8). */
static int plan(uint32_t len, uint32_t chunk, uint32_t *off, uint32_t *plen,
                int max)
{
    int n = 0;
    uint32_t o = 0;

    while (o < len && n < max) {
        uint32_t l = len - o;
        if (l > chunk)
            l = chunk;
        off[n] = o;
        plen[n] = l;
        n++;
        o += l;
    }
    return n;
}

static double bench6(const uint8_t *payload, uint32_t plen, int nfrags,
                     const uint32_t *off, const uint32_t *flen)
{
    uint8_t hdr[40];
    struct tr_ip src = {.family = TR_AF_INET6};
    struct tr_ip dst = {.family = TR_AF_INET6};
    double best = 0;

    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 0x60;
    hdr[4] = (uint8_t)(plen >> 8);
    hdr[5] = (uint8_t)plen;
    hdr[6] = 97;
    hdr[7] = 64;

    for (int r = 0; r < ROUNDS; r++) {
        struct tr_reasm reasm;
        uint64_t t0;
        int done = 0;

        tr_reasm_init(&reasm);
        t0 = tsc_read();
        for (int i = 0; i < ITERS; i++) {
            struct tr_reasm_out out = {0};

            for (int f = 0; f < nfrags; f++) {
                int rc = tr_reasm6_input(
                    &reasm, 0, &src, &dst, (uint32_t)i, hdr[6], hdr, 40,
                    off[f], off[f] + flen[f] < plen, payload + off[f], flen[f],
                    1000 + (uint64_t)i, &out);
                if (rc == 1) {
                    free(out.data);
                    done++;
                    break;
                }
            }
        }
        double cyc = (double)(tsc_read() - t0) / ITERS;
        if (done != ITERS) {
            fprintf(stderr, "reasm6: only %d/%d completed\n", done, ITERS);
            tr_reasm_fini(&reasm);
            return -1;
        }
        if (best == 0 || cyc < best)
            best = cyc;
        tr_reasm_fini(&reasm);
    }
    return best;
}

/* Same, but completing into an mbuf from the pool (what the engine does). */
static double bench6_mbuf(struct rte_mempool *mp, const uint8_t *payload,
                          uint32_t plen, int nfrags, const uint32_t *off,
                          const uint32_t *flen)
{
    uint8_t hdr[40];
    struct tr_ip src = {.family = TR_AF_INET6};
    struct tr_ip dst = {.family = TR_AF_INET6};
    double best = 0;

    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 0x60;
    hdr[4] = (uint8_t)(plen >> 8);
    hdr[5] = (uint8_t)plen;
    hdr[6] = 97;
    hdr[7] = 64;

    for (int r = 0; r < ROUNDS; r++) {
        struct tr_reasm reasm;
        uint64_t t0;
        int done = 0;

        tr_reasm_init(&reasm);
        t0 = tsc_read();
        for (int i = 0; i < ITERS; i++) {
            struct tr_reasm_out out = {0};

            for (int f = 0; f < nfrags; f++) {
                int rc = tr_reasm6_input_mbuf(
                    &reasm, 0, &src, &dst, (uint32_t)i, hdr[6], hdr, 40,
                    off[f], off[f] + flen[f] < plen, payload + off[f], flen[f],
                    1000 + (uint64_t)i, mp, 14, &out);
                if (rc == 1) {
                    rte_pktmbuf_free(out.mbuf);
                    done++;
                    break;
                }
            }
        }
        double cyc = (double)(tsc_read() - t0) / ITERS;
        if (done != ITERS) {
            fprintf(stderr, "reasm6 mbuf: only %d/%d completed\n", done, ITERS);
            tr_reasm_fini(&reasm);
            return -1;
        }
        if (best == 0 || cyc < best)
            best = cyc;
        tr_reasm_fini(&reasm);
    }
    return best;
}

static double bench4(const uint8_t *payload, uint32_t plen, int nfrags,
                     const uint32_t *off, const uint32_t *flen)
{
    uint8_t hdr[20];
    struct tr_ip src = {.family = TR_AF_INET};
    struct tr_ip dst = {.family = TR_AF_INET};
    double best = 0;

    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 0x45;
    hdr[2] = (uint8_t)(plen >> 8);
    hdr[3] = (uint8_t)plen;
    hdr[8] = 64;
    hdr[9] = 97;

    for (int r = 0; r < ROUNDS; r++) {
        struct tr_reasm reasm;
        uint64_t t0;
        int done = 0;

        tr_reasm_init(&reasm);
        t0 = tsc_read();
        for (int i = 0; i < ITERS; i++) {
            struct tr_reasm_out out = {0};

            for (int f = 0; f < nfrags; f++) {
                int rc = tr_reasm4_input(
                    &reasm, 0, &src, &dst, (uint16_t)i, hdr[9], hdr, 20,
                    off[f], off[f] + flen[f] < plen, payload + off[f], flen[f],
                    1000 + (uint64_t)i, &out);
                if (rc == 1) {
                    free(out.data);
                    done++;
                    break;
                }
            }
        }
        double cyc = (double)(tsc_read() - t0) / ITERS;
        if (done != ITERS) {
            fprintf(stderr, "reasm4: only %d/%d completed\n", done, ITERS);
            tr_reasm_fini(&reasm);
            return -1;
        }
        if (best == 0 || cyc < best)
            best = cyc;
        tr_reasm_fini(&reasm);
    }
    return best;
}

int main(void)
{
    char *eal_argv[] = {"reasm_bench", "--no-huge", "--no-pci", "--lcores",
                        "0",           "-m",        "512",       NULL};
    struct rte_mempool *mp;
    static uint8_t payload[BIG_LEN];
    uint32_t off[TR_REASM_MAX_FRAGS], flen[TR_REASM_MAX_FRAGS];
    int nfrags;
    double cyc;

    if (rte_eal_init(7, eal_argv) < 0) {
        fprintf(stderr, "EAL init failed\n");
        return 1;
    }
    mp = rte_pktmbuf_pool_create("reasm_pool", 16384, 256, 0, 10240,
                                 rte_socket_id());
    if (!mp) {
        fprintf(stderr, "mempool: %s\n", rte_strerror(rte_errno));
        return 1;
    }
    memset(payload, 0x5a, sizeof(payload));
    printf("reassembly of a %d byte packet, best of %d rounds, %d packets\n\n",
           BIG_LEN, ROUNDS, ITERS);

    nfrags = plan(BIG_LEN, (UNDER_MTU - 48) & ~7u, off, flen,
                  TR_REASM_MAX_FRAGS);
    cyc = bench6(payload, BIG_LEN, nfrags, off, flen);
    if (cyc < 0)
        return 1;
    report("ipv6 malloc", cyc, nfrags);
    cyc = bench6_mbuf(mp, payload, BIG_LEN, nfrags, off, flen);
    if (cyc < 0)
        return 1;
    report("ipv6 mbuf", cyc, nfrags);

    nfrags = plan(BIG_LEN, (UNDER_MTU - 20) & ~7u, off, flen,
                  TR_REASM_MAX_FRAGS);
    cyc = bench4(payload, BIG_LEN, nfrags, off, flen);
    if (cyc < 0)
        return 1;
    report("ipv4 malloc", cyc, nfrags);
    rte_mempool_free(mp);
    rte_eal_cleanup();
    return 0;
}
