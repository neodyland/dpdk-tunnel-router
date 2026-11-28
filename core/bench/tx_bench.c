/* TX batching microbenchmark (development tool).
 *
 * The worker flushes a per-port batch of TR_TX_BURST packets with
 * rte_eth_tx_burst().  The per-call overhead of the PMD is what the batch size
 * trades against: fewer, larger calls cost less per packet but add latency.
 * This measures packets per second of pure TX for several batch sizes on a
 * net_null port, so the per-call cost shows up as a difference between the
 * batch sizes.
 *
 *   make -C core txbench-run
 */
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>

#include <stdio.h>
#include <string.h>

#define ITERS 200000
#define ROUNDS 7
#define MAX_BATCH 64
#define PKT_LEN 64

static inline uint64_t tsc_read(void)
{
    uint32_t lo, hi;

    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

static double bench_batch(uint16_t port, struct rte_mempool *mp, int batch)
{
    double best = 0;

    for (int r = 0; r < ROUNDS; r++) {
        uint64_t t0 = tsc_read();
        uint64_t sent = 0;

        for (int i = 0; i < ITERS; i++) {
            struct rte_mbuf *m[MAX_BATCH];

            for (int j = 0; j < batch; j++) {
                m[j] = rte_pktmbuf_alloc(mp);
                if (!m[j])
                    return -1;
                if (!rte_pktmbuf_append(m[j], PKT_LEN)) {
                    rte_pktmbuf_free(m[j]);
                    return -1;
                }
            }
            uint16_t n = rte_eth_tx_burst(port, 0, m, (uint16_t)batch);
            for (int j = n; j < batch; j++)
                rte_pktmbuf_free(m[j]);
            sent += n;
        }
        double cyc = (double)(tsc_read() - t0) / (double)sent;
        if (best == 0 || cyc < best)
            best = cyc;
    }
    return best;
}

int main(void)
{
    char *eal_argv[] = {"tx_bench", "--no-huge", "--no-pci", "--vdev=net_null0",
                        "-l",       "0",        "-m",       "512",     NULL};
    struct rte_eth_conf conf;
    struct rte_eth_dev_info info;
    struct rte_mempool *mp;
    uint16_t port = 0;

    if (rte_eal_init(8, eal_argv) < 0) {
        fprintf(stderr, "EAL init failed\n");
        return 1;
    }
    if (rte_eth_dev_count_avail() < 1) {
        fprintf(stderr, "no ports\n");
        return 1;
    }
    memset(&conf, 0, sizeof(conf));
    if (rte_eth_dev_configure(port, 1, 1, &conf) < 0) {
        fprintf(stderr, "configure failed\n");
        return 1;
    }
    if (rte_eth_dev_info_get(port, &info) != 0 ||
        info.tx_desc_lim.nb_max < MAX_BATCH) {
        fprintf(stderr, "device info failed\n");
        return 1;
    }
    if (rte_eth_tx_queue_setup(port, 0, 512, rte_eth_dev_socket_id(port),
                               NULL) < 0) {
        fprintf(stderr, "tx setup failed\n");
        return 1;
    }
    mp = rte_pktmbuf_pool_create("tx_pool", 16384, 256, 0, 2048,
                                 rte_socket_id());
    if (!mp) {
        fprintf(stderr, "mempool: %s\n", rte_strerror(rte_errno));
        return 1;
    }
    if (rte_eth_dev_start(port) < 0) {
        fprintf(stderr, "start failed\n");
        return 1;
    }

    printf("rte_eth_tx_burst on net_null, %d byte packets, best of %d rounds\n",
           PKT_LEN, ROUNDS);
    int sizes[] = {1, 8, 16, 32, 64};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        double cyc = bench_batch(port, mp, sizes[i]);
        if (cyc < 0) {
            fprintf(stderr, "batch %d failed\n", sizes[i]);
            return 1;
        }
        printf("  batch %2d  %7.2f cyc/pkt\n", sizes[i], cyc);
    }
    rte_eth_dev_stop(port);
    rte_mempool_free(mp);
    rte_eal_cleanup();
    return 0;
}
