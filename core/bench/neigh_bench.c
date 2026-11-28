/* Neighbour and bridge table microbenchmark (development tool).
 *
 * The forwarding path looks the next hop up in the per-worker cache first and
 * only falls back to the shared table on a miss, so the table's bucket scan
 * has to be worth optimising before it is touched.  This measures a lookup in
 * a bucket that holds one entry and in a full bucket (the worst case the
 * open-addressed table allows: TR_NEIGH_BUCKETS * TR_NEIGH_PER_BUCKET
 * entries).
 *
 *   make -C core neighbench-run
 */
#include "bridge.h"
#include "neigh.h"
#include "util.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#define ITERS 2000000
#define ROUNDS 7
#define TABLE_ENTRIES (TR_NEIGH_BUCKETS * TR_NEIGH_PER_BUCKET)

static inline uint64_t tsc_read(void)
{
    uint32_t lo, hi;

    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

static double bench_get(struct tr_neigh_table *t, const struct tr_ip *ip)
{
    uint8_t mac[6];
    uint8_t state = 0;
    double best = 0;

    for (int r = 0; r < ROUNDS; r++) {
        uint64_t t0 = tsc_read();

        for (int i = 0; i < ITERS; i++) {
            if (!tr_neigh_get(t, 0, ip, mac, 1000, &state))
                return -1;
        }
        double cyc = (double)(tsc_read() - t0) / ITERS;
        if (best == 0 || cyc < best)
            best = cyc;
    }
    return best;
}

/* Bridge MAC table: every bridged packet does one learn (source) and one
 * lookup (destination), each taking a bucket spinlock and scanning up to
 * TR_BRIDGE_PER_BUCKET entries. */
static double bench_bridge(struct tr_bridge_db *db, int bridge_slot,
                           const uint8_t mac[6], int do_learn)
{
    double best = 0;

    for (int r = 0; r < ROUNDS; r++) {
        uint64_t t0 = tsc_read();

        for (int i = 0; i < ITERS; i++) {
            if (do_learn)
                tr_bridge_learn(db, bridge_slot, mac, 1, 1000);
            else
                tr_bridge_lookup(db, bridge_slot, mac);
        }
        double cyc = (double)(tsc_read() - t0) / ITERS;
        if (best == 0 || cyc < best)
            best = cyc;
    }
    return best;
}

int main(void)
{
    static struct tr_neigh_table t;
    struct tr_ip ip;
    uint8_t mac[6] = {0x02, 0, 0, 0, 0, 1};
    char buf[64];

    /* One entry in its bucket. */
    tr_neigh_init(&t, NULL);
    snprintf(buf, sizeof(buf), "198.51.100.%d", 1);
    if (tr_ip_parse(buf, &ip))
        return 1;
    if (tr_neigh_learn(&t, 0, &ip, mac, 1000, NULL, 0, NULL))
        return 1;
    double one = bench_get(&t, &ip);
    tr_neigh_fini(&t);

    /* Fill the table: every bucket now holds TR_NEIGH_PER_BUCKET entries, so a
     * lookup scans the whole bucket. */
    tr_neigh_init(&t, NULL);
    for (int i = 0; i < TABLE_ENTRIES; i++) {
        snprintf(buf, sizeof(buf), "198.51.%d.%d", i / 256, i % 256);
        if (tr_ip_parse(buf, &ip))
            return 1;
        if (tr_neigh_learn(&t, 0, &ip, mac, 1000, NULL, 0, NULL))
            return 1;
    }
    double full = bench_get(&t, &ip);
    tr_neigh_fini(&t);

    if (one < 0 || full < 0) {
        fprintf(stderr, "lookup failed\n");
        return 1;
    }
    printf("neighbour table lookup, best of %d rounds\n", ROUNDS);
    printf("  bucket with 1 entry  %6.1f cyc/call\n", one);
    printf("  full bucket (%d)      %6.1f cyc/call\n", TR_NEIGH_PER_BUCKET,
           full);
    printf("  table capacity       %d entries (%d buckets x %d)\n",
           TABLE_ENTRIES, TR_NEIGH_BUCKETS, TR_NEIGH_PER_BUCKET);

    /* Bridge MAC table. */
    static struct tr_bridge_db db;
    uint8_t bmac[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};

    tr_bridge_db_init(&db);
    tr_bridge_learn(&db, 0, bmac, 1, 1000);
    double bl1 = bench_bridge(&db, 0, bmac, 0);
    double bg1 = bench_bridge(&db, 0, bmac, 1);
    tr_bridge_db_fini(&db);

    /* Fill every bucket so a lookup scans all TR_BRIDGE_PER_BUCKET entries. */
    tr_bridge_db_init(&db);
    for (int i = 0; i < TR_BRIDGE_BUCKETS * TR_BRIDGE_PER_BUCKET; i++) {
        uint8_t m[6] = {0x02, 0xaa, 0xbb,
                        (uint8_t)(i >> 16), (uint8_t)(i >> 8), (uint8_t)i};
        tr_bridge_learn(&db, 0, m, 1, 1000);
    }
    double bl2 = bench_bridge(&db, 0, bmac, 0);
    double bg2 = bench_bridge(&db, 0, bmac, 1);
    tr_bridge_db_fini(&db);

    printf("\nbridge MAC table, best of %d rounds\n", ROUNDS);
    printf("  lookup, shallow     %6.1f cyc/call\n", bl1);
    printf("  lookup, full bucket %6.1f cyc/call\n", bl2);
    printf("  learn,  shallow     %6.1f cyc/call\n", bg1);
    printf("  learn,  full bucket %6.1f cyc/call\n", bg2);
    printf("  capacity            %d entries (%d buckets x %d)\n",
           TR_BRIDGE_BUCKETS * TR_BRIDGE_PER_BUCKET, TR_BRIDGE_BUCKETS,
           TR_BRIDGE_PER_BUCKET);
    return 0;
}
