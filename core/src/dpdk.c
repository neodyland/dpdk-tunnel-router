#include "dpdk.h"

#include "config.h"
#include "util.h"

#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TR_PORT_MAX 256
#define TR_IFACE_MAX TR_MAX_IFACES
#define TR_RX_BURST 64
#define TR_TX_BURST 32
#define TR_RX_DESC 512
#define TR_TX_DESC 512
#define TR_PORT_MTU_MAX 9600

struct tr_tx_batch {
    uint16_t port;
    uint16_t q;
    uint16_t n;
    int slot; /* egress interface of the first packet in the batch */
    struct rte_mbuf *m[TR_TX_BURST];
};

struct tr_dpdk {
    struct tr_engine *engine;
    int workers;
    bool no_rss;
    int nports;
    struct rte_mempool *mp;
    _Atomic int port_slot[TR_PORT_MAX];
    _Atomic int slot_port[TR_IFACE_MAX];
    int port_nq[TR_PORT_MAX];
    /* TX queue reserved for control-plane traffic (ping, ARP/NDP, RA/RS),
     * -1 when the PMD has no spare queue. */
    int port_tx_ctrl_q[TR_PORT_MAX];
    _Atomic int active_ports[TR_PORT_MAX];
    _Atomic int nactive;
    bool port_tx_ipv4_cksum[TR_PORT_MAX];
    _Atomic bool stop;
    _Atomic bool workers_running;
    /* Off-CPU time of each worker while it had work to do.  This is the only
     * way the data plane can add latency without dropping: if the lcore is
     * descheduled, the NIC rings absorb the backlog (no rx drop until they
     * overflow) and every packet in flight waits for the worker to run again.
     * Folded over 64 iterations at a time so the clock_gettime() cost is
     * negligible. */
    _Atomic uint64_t offcpu_max_us[TR_MAX_WORKERS];
    _Atomic uint64_t offcpu_stalls[TR_MAX_WORKERS]; /* >= 1 ms off-CPU */
    _Atomic uint64_t offcpu_windows[TR_MAX_WORKERS]; /* completed measurements */
    /* Longest interval with no packet while a flow was still active.  With
     * net_virtio this separates "our lcore did not run" (off-cpu) from "the
     * packets were not delivered into the guest ring" (vhost/host side or the
     * upstream queue), which look identical from a latency graph. */
    _Atomic uint64_t rx_gap_max_us[TR_MAX_WORKERS];
    _Atomic uint64_t rx_gap_max_pps[TR_MAX_WORKERS]; /* rate of that window */
    _Atomic uint64_t rx_gap_events[TR_MAX_WORKERS]; /* windows with >=10 ms */
    _Atomic uint64_t loaded_windows[TR_MAX_WORKERS];
    _Atomic uint64_t rx_pkts[TR_MAX_WORKERS]; /* per-queue distribution */
    _Atomic uint64_t peak_pps[TR_MAX_WORKERS]; /* busiest 1 s window */
    struct tr_tx_batch tx[TR_MAX_WORKERS][TR_PORT_MAX];
    bool started;
    int lcores[TR_MAX_WORKERS];
};

static void tx_flush_batch(struct tr_dpdk *d, int worker,
                           struct tr_tx_batch *b)
{
    if (b->n == 0)
        return;
    uint16_t sent = rte_eth_tx_burst(b->port, b->q, b->m, b->n);
    if (sent < b->n) {
        /* The port's TX ring had no room.  These frames are gone, so count
         * them as tx-full drops instead of losing them silently. */
        tr_engine_tx_drop(d->engine, worker, b->slot,
                          (uint32_t)(b->n - sent));
        for (uint16_t i = sent; i < b->n; i++)
            rte_pktmbuf_free(b->m[i]);
    }
    b->n = 0;
}

static void tx_flush_all(struct tr_dpdk *d, int worker)
{
    if (worker < 0 || worker >= d->workers)
        return;
    for (int port = 0; port < d->nports; port++)
        tx_flush_batch(d, worker, &d->tx[worker][port]);
}

static void tx_burst(void *arg, int worker, int if_slot, struct rte_mbuf *m)
{
    struct tr_dpdk *d = arg;
    int port;
    int q;

    if (!m)
        return;
    if (if_slot < 0 || if_slot >= TR_IFACE_MAX) {
        rte_pktmbuf_free(m);
        return;
    }
    port = atomic_load_explicit(&d->slot_port[if_slot], memory_order_relaxed);
    if (port < 0 || port >= d->nports) {
        rte_pktmbuf_free(m);
        return;
    }
    if (worker < 0 || worker >= d->workers) {
        /* Control-plane transmission from the main lcore: ping, ARP/NDP,
         * RA/RS and ICMP errors.  The engine signals it with worker ==
         * e->workers, which is outside the worker range.  These frames are
         * sent immediately on the port's reserved control queue, because a
         * DPDK TX queue must not be driven by two threads and the workers own
         * queues 0..port_nq-1.  PMDs without a spare queue fall back to queue
         * 0, which is what the single-queue code did before batching. */
        q = d->port_tx_ctrl_q[port];
        if (q < 0)
            q = 0;
        if (rte_eth_tx_burst((uint16_t)port, (uint16_t)q, &m, 1) != 1) {
            tr_engine_tx_drop(d->engine, worker, if_slot, 1);
            rte_pktmbuf_free(m);
        }
        return;
    }
    q = worker % (d->port_nq[port] > 0 ? d->port_nq[port] : 1);
    if (!atomic_load_explicit(&d->workers_running, memory_order_relaxed)) {
        if (rte_eth_tx_burst((uint16_t)port, (uint16_t)q, &m, 1) != 1) {
            tr_engine_tx_drop(d->engine, worker, if_slot, 1);
            rte_pktmbuf_free(m);
        }
        return;
    }
    struct tr_tx_batch *b = &d->tx[worker][port];
    if (b->n > 0 && (b->port != (uint16_t)port || b->q != (uint16_t)q))
        tx_flush_batch(d, worker, b);
    if (b->n == 0)
        b->slot = if_slot;
    b->port = (uint16_t)port;
    b->q = (uint16_t)q;
    b->m[b->n++] = m;
    if (b->n == TR_TX_BURST)
        tx_flush_batch(d, worker, b);
}

int tr_dpdk_refresh(struct tr_dpdk *d)
{
    struct tr_config cfg;

    if (tr_engine_config_copy(d->engine, &cfg))
        return -1;
    for (int i = 0; i < TR_PORT_MAX; i++)
        atomic_store_explicit(&d->port_slot[i], -1, memory_order_relaxed);
    for (int i = 0; i < TR_IFACE_MAX; i++)
        atomic_store_explicit(&d->slot_port[i], -1, memory_order_relaxed);
    for (int i = 0; i < TR_MAX_IFACES; i++) {
        const struct tr_iface *iface = &cfg.ifaces[i];
        if (!iface->present)
            continue;
        int port = -1;
        if (iface->kind == TR_IF_ETHERNET) {
            port = iface->port_id;
        } else if (iface->kind == TR_IF_VLAN) {
            const struct tr_iface *p =
                tr_config_find_slot_const(&cfg, iface->parent);
            if (p && p->kind == TR_IF_ETHERNET)
                port = p->port_id;
        }
        if (port >= 0 && port < d->nports) {
            atomic_store_explicit(&d->slot_port[i], port,
                                  memory_order_relaxed);
            if (iface->kind == TR_IF_ETHERNET) {
                atomic_store_explicit(&d->port_slot[port], i,
                                      memory_order_release);
            }
        }
    }
    int na = 0;
    for (int port = 0; port < d->nports; port++) {
        if (atomic_load_explicit(&d->port_slot[port], memory_order_acquire) >= 0 &&
            d->port_nq[port] > 0)
            atomic_store_explicit(&d->active_ports[na++], port,
                                  memory_order_relaxed);
    }
    atomic_store_explicit(&d->nactive, na, memory_order_release);
    return 0;
}

static int configure_port(struct tr_dpdk *d, uint16_t port, uint32_t mtu,
                          char *err, size_t errlen)
{
    struct rte_eth_dev_info info;
    struct rte_eth_conf conf;
    struct rte_eth_rxconf rxq;
    struct rte_eth_txconf txq;
    uint16_t nq;
    uint16_t rx_desc = TR_RX_DESC, tx_desc = TR_TX_DESC;
    int socket = rte_socket_id();
    int ret;

    if (rte_eth_dev_info_get(port, &info) != 0) {
        snprintf(err, errlen, "port %u: cannot get device info", port);
        return -1;
    }
    if (!rte_eth_dev_is_valid_port(port)) {
        snprintf(err, errlen, "port %u is not valid", port);
        return -1;
    }
    nq = (uint16_t)TR_MIN(d->workers, 16);
    if (info.max_rx_queues < nq)
        nq = info.max_rx_queues;
    if (info.max_tx_queues < nq)
        nq = info.max_tx_queues;
    /* Every RX queue pre-fills its ring from the shared mbuf pool, so the
     * pool size bounds the usable queue count.  Keep at least half of the
     * pool for the data plane itself. */
    if (d->mp && d->mp->size && d->nports > 0) {
        unsigned room = d->mp->size / 2u / (unsigned)d->nports / TR_RX_DESC;
        if (room == 0)
            room = 1;
        if (nq > room) {
            fprintf(stderr,
                    "port %u: %u queues (mbuf pool of %u allows %u)\n",
                    port, nq, d->mp->size, room);
            nq = (uint16_t)room;
        }
    }
    if (nq == 0) {
        snprintf(err, errlen, "port %u has no queues", port);
        return -1;
    }
    d->port_nq[port] = nq;

    memset(&conf, 0, sizeof(conf));
    if (info.max_mtu == 0)
        mtu = 1500;
    else if (mtu > info.max_mtu)
        mtu = info.max_mtu;
    if (mtu < info.min_mtu)
        mtu = info.min_mtu;
    conf.rxmode.mtu = mtu;
    conf.txmode.mq_mode = RTE_ETH_MQ_TX_NONE;
    uint64_t wanted = RTE_ETH_RSS_IP | RTE_ETH_RSS_TCP | RTE_ETH_RSS_UDP |
                      RTE_ETH_RSS_IPV6;
    uint64_t rss_hf = wanted & info.flow_type_rss_offloads;
    if (d->no_rss)
        rss_hf = 0;
    if (nq > 1 && rss_hf != 0) {
        conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
        conf.rx_adv_conf.rss_conf.rss_hf = rss_hf;
        conf.rx_adv_conf.rss_conf.rss_key = NULL;
    } else {
        /* The device does not advertise RSS offloads (net_virtio without
         * VIRTIO_NET_F_RSS, for example) but may still have several queue
         * pairs: a virtio-net host backend (tun/tap multiqueue, which is what
         * Proxmox VE sets up with `mq=on`) steers each flow to a queue with a
         * symmetric hash, and every queue pair gets its own vhost thread.
         * Requesting RSS here would fail with EINVAL, but the queues can still
         * be used, so keep them and let the device/host do the steering.
         * If the backend delivers everything to queue 0 the outcome is the
         * same as a single queue, only with idle queues allocated. */
        conf.rxmode.mq_mode = RTE_ETH_MQ_RX_NONE;
        conf.rx_adv_conf.rss_conf.rss_hf = 0;
        if (nq > 1)
            fprintf(stderr,
                    "port %u: %s; using %u queues and relying on "
                    "device/host flow steering\n",
                    port, d->no_rss ? "RSS disabled by --no-rss"
                                    : "RSS not advertised by PMD",
                    nq);
    }
    if (info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_CHECKSUM)
        conf.rxmode.offloads = RTE_ETH_RX_OFFLOAD_CHECKSUM;
    else
        conf.rxmode.offloads = 0;
    if (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM) {
        conf.txmode.offloads = RTE_ETH_TX_OFFLOAD_IPV4_CKSUM;
        d->port_tx_ipv4_cksum[port] = true;
    } else {
        conf.txmode.offloads = 0;
        d->port_tx_ipv4_cksum[port] = false;
    }

    /* One extra TX queue for control-plane traffic when the PMD allows it:
     * the main lcore sends ping/ARP/NDP frames while the workers drive their
     * own queues, and a DPDK TX queue is single-producer. */
    uint16_t nq_tx = nq;
    int ctrl_q = -1;
    if (info.max_tx_queues > nq) {
        nq_tx = (uint16_t)(nq + 1);
        ctrl_q = (int)nq;
    }

    ret = rte_eth_dev_configure(port, nq, nq_tx, &conf);
    if (ret != 0 && ctrl_q >= 0) {
        /* The PMD accepted fewer TX queues than advertised; drop the
         * reserved queue and share a worker queue for control traffic. */
        nq_tx = nq;
        ctrl_q = -1;
        ret = rte_eth_dev_configure(port, nq, nq_tx, &conf);
    }
    if (ret != 0) {
        /* Some PMDs advertise jumbo support but reject an MTU at configure
         * time, and some accept multiple queues but not RSS.  Retry with a
         * conservative configuration before failing. */
        conf.rxmode.mtu = 1500;
        conf.rxmode.mq_mode = RTE_ETH_MQ_RX_NONE;
        conf.rx_adv_conf.rss_conf.rss_hf = 0;
        conf.rxmode.offloads = 0;
        conf.txmode.offloads = 0;
        d->port_tx_ipv4_cksum[port] = false;
        nq_tx = nq;
        ctrl_q = -1;
        ret = rte_eth_dev_configure(port, nq, nq_tx, &conf);
        if (ret != 0 && nq > 1) {
            nq = 1;
            nq_tx = 1;
            d->port_nq[port] = 1;
            fprintf(stderr,
                    "port %u: multi-queue configure failed; using 1 queue\n",
                    port);
            ret = rte_eth_dev_configure(port, nq, nq_tx, &conf);
        }
        if (ret != 0) {
            snprintf(err, errlen, "port %u: configure failed: %s", port,
                     rte_strerror(-ret));
            return -1;
        }
    }
    if (rte_eth_dev_adjust_nb_rx_tx_desc(port, &rx_desc, &tx_desc) != 0) {
        rx_desc = TR_RX_DESC;
        tx_desc = TR_TX_DESC;
    }
    memset(&rxq, 0, sizeof(rxq));
    rxq = info.default_rxconf;
    rxq.offloads = conf.rxmode.offloads & RTE_ETH_RX_OFFLOAD_CHECKSUM;
    for (uint16_t q = 0; q < nq; q++) {
        if (rte_eth_rx_queue_setup(port, q, rx_desc,
                                   (unsigned int)socket, &rxq, d->mp) != 0) {
            snprintf(err, errlen, "port %u: RX queue %u setup failed", port,
                     q);
            return -1;
        }
    }
    d->port_tx_ctrl_q[port] = ctrl_q;
    memset(&txq, 0, sizeof(txq));
    txq = info.default_txconf;
    txq.offloads = 0;
    for (uint16_t q = 0; q < nq_tx; q++) {
        if (rte_eth_tx_queue_setup(port, q, tx_desc,
                                   (unsigned int)socket, &txq) != 0) {
            snprintf(err, errlen, "port %u: TX queue %u setup failed", port,
                     q);
            return -1;
        }
    }
    if (rte_eth_dev_start(port) != 0) {
        snprintf(err, errlen, "port %u: start failed", port);
        return -1;
    }
    rte_eth_promiscuous_enable(port);
    rte_eth_allmulticast_enable(port);
    return 0;
}

struct tr_dpdk *tr_dpdk_create(struct tr_engine *engine,
                               const struct tr_dpdk_params *params, char *err,
                               size_t errlen)
{
    struct tr_dpdk *d;
    struct tr_config cfg;

    if (!engine || !params || !params->mp) {
        snprintf(err, errlen, "invalid DPDK parameters");
        return NULL;
    }
    d = calloc(1, sizeof(*d));
    if (!d) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    d->engine = engine;
    d->workers = params->workers;
    d->no_rss = params->no_rss;
    d->mp = params->mp;
    d->nports = (int)rte_eth_dev_count_avail();
    if (d->nports > TR_PORT_MAX)
        d->nports = TR_PORT_MAX;
    atomic_store(&d->stop, false);
    atomic_store(&d->workers_running, false);
    for (int i = 0; i < TR_MAX_WORKERS; i++) {
        atomic_store(&d->offcpu_max_us[i], 0);
        atomic_store(&d->offcpu_stalls[i], 0);
        atomic_store(&d->offcpu_windows[i], 0);
        atomic_store(&d->rx_gap_max_us[i], 0);
        atomic_store(&d->rx_gap_max_pps[i], 0);
        atomic_store(&d->rx_gap_events[i], 0);
        atomic_store(&d->loaded_windows[i], 0);
        atomic_store(&d->rx_pkts[i], 0);
        atomic_store(&d->peak_pps[i], 0);
    }
    for (int i = 0; i < TR_PORT_MAX; i++) {
        atomic_store(&d->port_slot[i], -1);
        d->port_tx_ctrl_q[i] = -1;
    }
    for (int i = 0; i < TR_IFACE_MAX; i++)
        atomic_store(&d->slot_port[i], -1);
    if (tr_engine_config_copy(engine, &cfg))
        snprintf(err, errlen, "no configuration");
    tr_engine_set_tx(engine, tx_burst, d);
    return d;
}

int tr_dpdk_start(struct tr_dpdk *d, char *err, size_t errlen)
{
    uint32_t mtu;

    /* Bring up every DPDK port, including ports that are currently not
     * bound to a logical interface.  This permits `set interfaces ethernet
     * <name> port <id>` on a running router without restarting the PMD. */
    bool all_tx_ipv4_cksum = d->nports > 0;
    for (int port = 0; port < d->nports; port++) {
        mtu = TR_PORT_MTU_MAX;
        if (configure_port(d, (uint16_t)port, mtu, err, errlen))
            return -1;
        if (!d->port_tx_ipv4_cksum[port])
            all_tx_ipv4_cksum = false;
    }
    tr_engine_set_tx_ipv4_cksum(d->engine, all_tx_ipv4_cksum);
    tr_dpdk_refresh(d);

    /* One worker per queue: a worker without a queue has nothing to poll, so
     * asking for more workers than the ports provide just wastes a lcore.
     * Do not spawn those workers and say so. */
    int queues = 0;
    for (int port = 0; port < d->nports; port++) {
        if (atomic_load_explicit(&d->port_slot[port], memory_order_relaxed) < 0)
            continue;
        if (d->port_nq[port] > 0 && (queues == 0 || d->port_nq[port] < queues))
            queues = d->port_nq[port];
    }
    if (queues > 0 && d->workers > queues) {
        fprintf(stderr,
                "workers: %d requested but only %d queue pairs are available; "
                "starting %d workers\n",
                d->workers, queues, queues);
        d->workers = queues;
    }
    if (d->workers > 0) {
        int n = 0;
        unsigned int lcore;
        RTE_LCORE_FOREACH_WORKER(lcore) {
            if (n >= d->workers)
                break;
            d->lcores[n++] = (int)lcore;
        }
        if (n < d->workers) {
            snprintf(err, errlen,
                     "need %d worker lcores but only %d are available; pass "
                     "e.g. '-l 0-%d' before '--'",
                     d->workers, n, d->workers);
            return -1;
        }
    }
    d->started = true;
    return 0;
}

struct worker_arg {
    struct tr_dpdk *d;
    int worker;
};

/* CPU time consumed by the calling thread (excludes time descheduled). */
static inline uint64_t thread_cpu_ns(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* The worker keeps a 1-second accounting window.  Within it, time the thread
 * was not on a CPU (wall clock minus thread CPU time) is off-CPU; the time the
 * worker deliberately spent in the idle sleep is subtracted, so what is left
 * is time the OS took the lcore away.  The same window tracks the longest
 * interval without a packet while traffic was flowing, which distinguishes
 * "our lcore did not run" from "the packets were not delivered to us" (vhost /
 * host side, or the upstream queue). */
#define TR_PERF_WINDOW_MS 1000
#define TR_PERF_LOADED_PKTS 5000 /* packets/s that counts as loaded traffic */
#define TR_PERF_GAP_EVENT_US 10000 /* a gap this long is worth counting */

static int worker_main(void *arg)
{
    struct worker_arg *wa = arg;
    struct tr_dpdk *d = wa->d;
    int worker = wa->worker;
    struct rte_mbuf *bufs[TR_RX_BURST];
    unsigned idle_loops = 0;
    const uint64_t tsc_hz = rte_get_tsc_hz();
    const uint64_t us_cycles = tsc_hz / 1000000;
    const uint64_t win_cycles = tsc_hz / (1000 / TR_PERF_WINDOW_MS);
    const uint64_t flow_cycles = tsc_hz / 10; /* flow is "active" for 100 ms */
    const uint64_t measure_after = rte_rdtsc() + tsc_hz; /* skip warm-up */
    uint64_t win_start_tsc = rte_rdtsc();
    uint64_t win_start_cpu = thread_cpu_ns();
    uint64_t win_sleep_ns = 0; /* deliberate idle sleep */
    uint64_t win_pkts = 0;
    uint64_t win_gap_us = 0;
    uint64_t last_rx_tsc = 0;

    while (!atomic_load_explicit(&d->stop, memory_order_relaxed)) {
        bool did_work = false;
        int nactive = atomic_load_explicit(&d->nactive, memory_order_acquire);
        int nworkers = d->workers > 0 ? d->workers : 1;
        for (int ai = 0; ai < nactive; ai++) {
            int port = atomic_load_explicit(&d->active_ports[ai],
                                            memory_order_relaxed);
            int if_slot = atomic_load_explicit(&d->port_slot[port],
                                               memory_order_acquire);
            int nq = d->port_nq[port];
            if (if_slot < 0 || nq <= 0)
                continue;
            /* Poll every queue that belongs to this worker.  A worker count
             * below the port's queue count (tr_dpdk_start() caps it at the
             * smallest queue count across the ports) must not leave the extra
             * queues unread: the host steers flows to them (tap/virtio
             * multiqueue hashing), so a flow that lands on an unread queue is
             * silently lost.  One extra port with a single queue pair used to
             * drop every flow hashed to queue 1 of the other ports. */
            for (int q = worker; q < nq; q += nworkers) {
                uint16_t n = rte_eth_rx_burst((uint16_t)port, (uint16_t)q,
                                              bufs, TR_RX_BURST);
                if (!n)
                    continue;
                did_work = true;
                idle_loops = 0;
                last_rx_tsc = rte_rdtsc();
                win_pkts += n;
                tr_engine_input_burst(d->engine, worker, if_slot, bufs, n);
                tx_flush_all(d, worker);
            }
        }
        if (!did_work) {
            /* Only count a gap while traffic is still flowing; a pause in the
             * offered load is not an anomaly. */
            if (last_rx_tsc && us_cycles) {
                uint64_t since = rte_rdtsc() - last_rx_tsc;
                if (since < flow_cycles) {
                    uint64_t gap_us = since / us_cycles;
                    if (gap_us > win_gap_us)
                        win_gap_us = gap_us;
                }
            }
            tx_flush_all(d, worker);
            if (idle_loops++ < 64) {
                rte_pause();
            } else {
                uint64_t s0 = rte_rdtsc();
                rte_delay_us_block(20);
                if (us_cycles)
                    win_sleep_ns +=
                        (rte_rdtsc() - s0) * 1000000000ull / tsc_hz;
            }
        }

        /* Close the accounting window once per second. */
        uint64_t now_tsc = rte_rdtsc();
        if (now_tsc - win_start_tsc < win_cycles)
            continue;
        uint64_t wall_ns = tsc_hz ? (now_tsc - win_start_tsc) * 1000000000ull /
                                        tsc_hz
                                  : 0;
        uint64_t cpu_ns = thread_cpu_ns() - win_start_cpu;
        uint64_t off_ns = 0;
        if (wall_ns > cpu_ns + win_sleep_ns)
            off_ns = wall_ns - cpu_ns - win_sleep_ns;
        atomic_fetch_add_explicit(&d->rx_pkts[worker], win_pkts,
                                  memory_order_relaxed);
        if (now_tsc > measure_after) {
            uint64_t off_us = off_ns / 1000;
            if (win_pkts > atomic_load_explicit(&d->peak_pps[worker],
                                                memory_order_relaxed))
                atomic_store_explicit(&d->peak_pps[worker], win_pkts,
                                      memory_order_relaxed);
            atomic_fetch_add_explicit(&d->offcpu_windows[worker], 1,
                                      memory_order_relaxed);
            if (off_us > atomic_load_explicit(&d->offcpu_max_us[worker],
                                              memory_order_relaxed))
                atomic_store_explicit(&d->offcpu_max_us[worker], off_us,
                                      memory_order_relaxed);
            if (off_us >= 1000)
                atomic_fetch_add_explicit(&d->offcpu_stalls[worker], 1,
                                          memory_order_relaxed);
            /* rx-idle is only meaningful while the port is actually loaded;
             * record the rate of the window so the number can be judged. */
            if (win_pkts >= TR_PERF_LOADED_PKTS) {
                atomic_fetch_add_explicit(&d->loaded_windows[worker], 1,
                                          memory_order_relaxed);
                if (win_gap_us > atomic_load_explicit(&d->rx_gap_max_us[worker],
                                                      memory_order_relaxed)) {
                    atomic_store_explicit(&d->rx_gap_max_us[worker], win_gap_us,
                                          memory_order_relaxed);
                    atomic_store_explicit(&d->rx_gap_max_pps[worker], win_pkts,
                                          memory_order_relaxed);
                }
                if (win_gap_us >= TR_PERF_GAP_EVENT_US)
                    atomic_fetch_add_explicit(&d->rx_gap_events[worker], 1,
                                              memory_order_relaxed);
            }
        }
        win_start_tsc = now_tsc;
        win_start_cpu = thread_cpu_ns();
        win_sleep_ns = 0;
        win_pkts = 0;
        win_gap_us = 0;
    }
    tx_flush_all(d, worker);
    return 0;
}

int tr_dpdk_launch_workers(struct tr_dpdk *d)
{
    static struct worker_arg args[TR_MAX_WORKERS];
    int rc = 0;

    atomic_store_explicit(&d->workers_running, true, memory_order_release);
    for (int i = 0; i < d->workers; i++) {
        args[i].d = d;
        args[i].worker = i;
        if (rte_eal_remote_launch(worker_main, &args[i],
                                  (unsigned)d->lcores[i]) != 0) {
            rc = -1;
            break;
        }
    }
    if (rc)
        atomic_store_explicit(&d->workers_running, false,
                              memory_order_release);
    return rc;
}

void tr_dpdk_stop(struct tr_dpdk *d)
{
    if (!d || !d->started)
        return;
    atomic_store(&d->stop, true);
    unsigned int lcore;
    RTE_LCORE_FOREACH_WORKER(lcore) {
        if (rte_eal_get_lcore_state(lcore) == WAIT)
            continue;
        rte_eal_wait_lcore(lcore);
    }
    atomic_store_explicit(&d->workers_running, false, memory_order_release);
    for (int port = 0; port < d->nports; port++)
        rte_eth_dev_stop((uint16_t)port);
    d->started = false;
}

void tr_dpdk_destroy(struct tr_dpdk *d)
{
    free(d);
}

int tr_dpdk_port_count(struct tr_dpdk *d)
{
    return d ? d->nports : 0;
}

int tr_dpdk_worker_count(struct tr_dpdk *d)
{
    return d ? d->workers : 0;
}

int tr_dpdk_status_text(struct tr_dpdk *d, char **out)
{
    char *buf = NULL;
    size_t n = 0;
    FILE *f = open_memstream(&buf, &n);

    if (!f)
        return -1;
    fprintf(f, "workers %d, DPDK ports %d\n", d->workers, d->nports);
    int offered = 0;   /* queue pairs the device offers */
    int configured = 0; /* queue pairs actually configured */
    for (int p = 0; p < d->nports; p++) {
        struct rte_eth_stats st;
        struct rte_eth_dev_info info;
        const char *drv = "?";
        int slot = atomic_load_explicit(&d->port_slot[p],
                                        memory_order_relaxed);
        if (rte_eth_dev_info_get((uint16_t)p, &info) == 0) {
            int pairs = TR_MIN(info.max_rx_queues, info.max_tx_queues);
            if (pairs > offered)
                offered = pairs;
            if (info.driver_name)
                drv = info.driver_name;
        }
        if (d->port_nq[p] > configured)
            configured = d->port_nq[p];
        if (rte_eth_stats_get((uint16_t)p, &st) == 0) {
            /* "active" counts the worker queues that actually received
             * something: the configured count says nothing about how many
             * flows the device/host hashed onto each queue. */
            int active = 0;
            for (int w = 0; w < d->workers; w++) {
                if (atomic_load_explicit(&d->rx_pkts[w],
                                         memory_order_relaxed))
                    active++;
            }
            fprintf(f,
                    "port %d if%d (%s): rx %llu tx %llu imissed %llu "
                    "ierrors %llu oerrors %llu queues %d (%d active)\n",
                    p, slot, drv, (unsigned long long)st.ipackets,
                    (unsigned long long)st.opackets,
                    (unsigned long long)st.imissed,
                    (unsigned long long)st.ierrors,
                    (unsigned long long)st.oerrors, d->port_nq[p], active);
            /* Per-queue RX makes an unread queue obvious: it stays at 0 while
             * its siblings count traffic. */
            if (d->port_nq[p] > 1) {
                fprintf(f, "  per-queue rx:");
                for (int q = 0; q < d->port_nq[p] &&
                                q < RTE_ETHDEV_QUEUE_STAT_CNTRS;
                     q++)
                    fprintf(f, " q%d %llu", q,
                            (unsigned long long)st.q_ipackets[q]);
                fprintf(f, "\n");
            }
        }
    }
    /* One queue per worker: more queues than workers would never be polled,
     * and the RX rings are filled from the mbuf pool.  Say which limit applied
     * instead of leaving "I configured 12, why 4?" to guesswork. */
    if (offered > 0 && configured > 0) {
        int want = TR_MIN(d->workers, offered);
        if (want > configured)
            fprintf(f, "note: mbuf pool of %u allows %d of %d queue pairs; "
                       "raise TR_POOL_SIZE to use more\n",
                    d->mp ? d->mp->size : 0, configured, want);
        else if (offered > d->workers)
            fprintf(f, "note: device offers %d queue pairs, %d used (one per "
                       "worker; raise --workers to use more)\n",
                    offered, configured);
    }
    /* Off-CPU time while the worker had packets to process.  Milliseconds
     * here mean the lcore was descheduled (oversubscribed CPU, CPU not
     * isolated, busy hypervisor neighbour): that is what turns into latency
     * while the NIC rings absorb the backlog, without any drop being counted. */
    for (int w = 0; w < d->workers; w++) {
        uint64_t windows = atomic_load_explicit(&d->offcpu_windows[w],
                                                memory_order_relaxed);
        uint64_t max_us = atomic_load_explicit(&d->offcpu_max_us[w],
                                              memory_order_relaxed);
        uint64_t stalls = atomic_load_explicit(&d->offcpu_stalls[w],
                                              memory_order_relaxed);
        uint64_t rx_gap = atomic_load_explicit(&d->rx_gap_max_us[w],
                                              memory_order_relaxed);
        uint64_t rx_pps = atomic_load_explicit(&d->rx_gap_max_pps[w],
                                              memory_order_relaxed);
        uint64_t rx_events = atomic_load_explicit(&d->rx_gap_events[w],
                                                 memory_order_relaxed);
        uint64_t loaded = atomic_load_explicit(&d->loaded_windows[w],
                                              memory_order_relaxed);
        uint64_t pkts = atomic_load_explicit(&d->rx_pkts[w],
                                            memory_order_relaxed);
        uint64_t peak = atomic_load_explicit(&d->peak_pps[w],
                                             memory_order_relaxed);
        fprintf(f, "worker %d: rx %llu pkts, peak %llu pps, ", w,
                (unsigned long long)pkts, (unsigned long long)peak);
        if (windows == 0) {
            fprintf(f, "off-cpu n/a (no window measured yet), rx-idle n/a\n");
        } else {
            fprintf(f, "off-cpu max %llu us (stalls >=1ms %llu, windows %llu), ",
                    (unsigned long long)max_us,
                    (unsigned long long)stalls, (unsigned long long)windows);
            if (loaded == 0)
                fprintf(f, "rx-idle n/a (no loaded window)\n");
            else if (rx_gap == 0)
                fprintf(f, "rx-idle 0 us (loaded %llu windows)\n",
                        (unsigned long long)loaded);
            else
                fprintf(f,
                        "rx-idle max %llu us at %llu pps (gaps >=10ms %llu)\n",
                        (unsigned long long)rx_gap,
                        (unsigned long long)rx_pps,
                        (unsigned long long)rx_events);
        }
    }
    /* With one queue per port only worker 0 can receive: the other workers
     * idle and the whole data plane runs on a single lcore. */
    if (d->workers > 1) {
        int minq = 0;
        for (int p = 0; p < d->nports; p++) {
            if (atomic_load_explicit(&d->port_slot[p],
                                     memory_order_relaxed) < 0)
                continue;
            if (d->port_nq[p] > 0 && (minq == 0 || d->port_nq[p] < minq))
                minq = d->port_nq[p];
        }
        if (minq > 0 && minq < d->workers)
            fprintf(f,
                    "note: %d RX/TX queue(s) per port, so only %d of %d "
                    "workers receive traffic (RSS unavailable?)\n",
                    minq, minq, d->workers);
    }
    fclose(f);
    *out = buf;
    return 0;
}
