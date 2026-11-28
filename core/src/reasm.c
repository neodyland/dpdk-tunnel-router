#include "reasm.h"

#include <rte_mbuf.h>
#include <rte_mempool.h>

#include "util.h"

#include <stdlib.h>
#include <string.h>

#define REASM_MAX_PACKET 16384

/* Clear an entry's bookkeeping but keep its payload buffer, so the next
 * packet does not have to allocate 16 KiB again. */
static void entry_reset(struct tr_reasm_entry *e)
{
    uint8_t *payload = e->payload;

    if (e->mbuf)
        rte_pktmbuf_free(e->mbuf);
    memset(e, 0, sizeof(*e));
    e->payload = payload;
}

static void entry_free(struct tr_reasm_entry *e)
{
    if (e->mbuf)
        rte_pktmbuf_free(e->mbuf);
    free(e->payload);
    memset(e, 0, sizeof(*e));
}

void tr_reasm_init(struct tr_reasm *r)
{
    memset(r, 0, sizeof(*r));
}

void tr_reasm_fini(struct tr_reasm *r)
{
    for (int i = 0; i < TR_REASM_MAX_ENTRIES; i++)
        entry_free(&r->entries[i]);
}

void tr_reasm_expire(struct tr_reasm *r, uint64_t now_ms)
{
    for (int i = 0; i < TR_REASM_MAX_ENTRIES; i++) {
        struct tr_reasm_entry *e = &r->entries[i];
        if (e->used && now_ms > e->last_seen &&
            now_ms - e->last_seen > TR_REASM_TIMEOUT_MS)
            entry_reset(e);
    }
}

static struct tr_reasm_entry *entry_get(struct tr_reasm *r, int if_slot,
                                        uint8_t family,
                                        const struct tr_ip *src,
                                        const struct tr_ip *dst, uint32_t id,
                                        uint8_t proto, uint64_t now)
{
    struct tr_reasm_entry *oldest = NULL;

    for (int i = 0; i < TR_REASM_MAX_ENTRIES; i++) {
        struct tr_reasm_entry *e = &r->entries[i];
        if (!e->used)
            continue;
        if (e->if_slot == if_slot && e->family == family && e->id == id &&
            e->proto == proto && tr_ip_equal(&e->src, src) &&
            tr_ip_equal(&e->dst, dst)) {
            e->last_seen = now;
            return e;
        }
        if (!oldest || e->last_seen < oldest->last_seen)
            oldest = e;
    }
    for (int i = 0; i < TR_REASM_MAX_ENTRIES; i++) {
        struct tr_reasm_entry *e = &r->entries[i];
        if (!e->used) {
            entry_reset(e);
            e->used = true;
            e->if_slot = if_slot;
            e->family = family;
            e->src = *src;
            e->dst = *dst;
            e->id = id;
            e->proto = proto;
            e->last_seen = now;
            return e;
        }
    }
    if (oldest) {
        entry_reset(oldest);
        return entry_get(r, if_slot, family, src, dst, id, proto, now);
    }
    return NULL;
}

static int entry_prepare(struct tr_reasm_entry *e, uint32_t total)
{
    if (total > REASM_MAX_PACKET)
        return -1;
    if (!e->payload) {
        e->payload = calloc(1, REASM_MAX_PACKET);
        if (!e->payload)
            return -1;
    }
    return 0;
}

/* Copy one fragment into the assembly area: the entry's mbuf when the caller
 * provided a pool (fragments land behind the header the caller will write),
 * otherwise the heap buffer that holds only the payload. */
static int entry_store(struct tr_reasm_entry *e, uint32_t hlen, uint32_t off,
                       uint32_t len, const uint8_t *payload)
{
    if (e->mbuf) {
        /* Everything a forwardable frame needs fits in one pool buffer; a
         * larger packet could not be transmitted by any interface anyway. */
        if (hlen + off + len > rte_pktmbuf_tailroom(e->mbuf))
            return -1;
        memcpy(rte_pktmbuf_mtod(e->mbuf, uint8_t *) + e->headroom + hlen + off,
               payload, len);
        return 0;
    }
    if (entry_prepare(e, off + len))
        return -1;
    memcpy(e->payload + off, payload, len);
    return 0;
}

static int entry_add_fragment(struct tr_reasm_entry *e, uint32_t hlen,
                              uint32_t off, uint32_t len,
                              const uint8_t *payload, bool more,
                              uint64_t now)
{
    if (off % 8 || (more && (len % 8)))
        return -1;
    if (off > REASM_MAX_PACKET || len > REASM_MAX_PACKET - off)
        return -1;
    if (e->nfrags >= TR_REASM_MAX_FRAGS)
        return -1;
    if (e->have_total && off + len > e->total_len)
        return -1;

    for (int i = 0; i < e->nfrags; i++) {
        uint32_t a0 = e->frags[i].off;
        uint32_t a1 = a0 + e->frags[i].len;
        uint32_t b0 = off;
        uint32_t b1 = off + len;
        if (b0 < a1 && a0 < b1) {
            if (a0 == b0 && a1 == b1)
                return 0; /* duplicate retransmission */
            return -1; /* overlap is rejected (RFC 5722 for IPv6) */
        }
    }

    if (!more) {
        if (e->have_total && e->total_len != off + len)
            return -1;
        e->total_len = off + len;
        e->have_total = true;
    }
    if (e->total_len > 0 || e->have_total) {
        uint32_t need = e->have_total ? e->total_len : off + len;
        if (entry_prepare(e, need))
            return -1;
    }
    if (!e->payload) {
        if (entry_prepare(e, REASM_MAX_PACKET))
            return -1;
    }
    if (e->have_total && off + len > e->total_len)
        return -1;
    if (entry_store(e, hlen, off, len, payload))
        return -1;
    /* Fragments may not overlap (checked above) and exact duplicates return
     * early, so the covered byte count is the sum of the fragment lengths. */
    e->received += len;
    e->frags[e->nfrags].off = off;
    e->frags[e->nfrags].len = len;
    e->nfrags++;
    e->last_seen = now;
    return 0;
}

static int entry_complete(const struct tr_reasm_entry *e)
{
    return e->have_total && e->received == e->total_len;
}

/* Allocate the completed packet either from the heap or inside an mbuf with
 * `headroom` bytes in front of it.  Returns the packet pointer and stores the
 * mbuf (if any) in `out`. */
static uint8_t *packet_alloc(struct rte_mempool *mp, uint32_t headroom,
                             uint32_t total, struct tr_reasm_out *out)
{
    out->mbuf = NULL;
    if (!mp) {
        uint8_t *p = malloc(total);
        if (p)
            out->data = p;
        return p;
    }
    struct rte_mbuf *m = rte_pktmbuf_alloc(mp);
    if (!m)
        return NULL;
    if (!rte_pktmbuf_append(m, (uint16_t)(headroom + total))) {
        rte_pktmbuf_free(m);
        return NULL;
    }
    out->mbuf = m;
    out->data = rte_pktmbuf_mtod(m, uint8_t *) + headroom;
    if (headroom)
        memset(rte_pktmbuf_mtod(m, uint8_t *), 0, headroom);
    return out->data;
}

/* Finish a completed packet: either in the mbuf the fragments were assembled
 * into, or in a freshly allocated buffer followed by one copy. */
static uint8_t *emit_target(struct tr_reasm_entry *e, struct tr_reasm_out *out,
                            struct rte_mempool *mp, uint32_t headroom,
                            uint32_t total, int *in_mbuf)
{
    uint8_t *p;

    *in_mbuf = e->mbuf != NULL;
    if (*in_mbuf) {
        p = rte_pktmbuf_mtod(e->mbuf, uint8_t *) + e->headroom;
        /* The payload was assembled behind this header slot; fill it in. */
        memcpy(p, e->header, e->header_len);
        if (!rte_pktmbuf_append(e->mbuf, (uint16_t)total))
            return NULL;
        out->mbuf = e->mbuf;
        e->mbuf = NULL;
        out->data = p;
        return p;
    }
    p = packet_alloc(mp, headroom, total, out);
    if (p)
        memcpy(p, e->header, e->header_len);
    return p;
}

static int emit4(struct tr_reasm_entry *e, struct tr_reasm_out *out,
                 struct rte_mempool *mp, uint32_t headroom)
{
    uint32_t hlen = e->header_len;
    uint32_t total = hlen + e->total_len;
    uint16_t csum;
    uint8_t *p;
    int in_mbuf = 0;

    if (hlen < 20 || total > 65535)
        return -1;
    p = emit_target(e, out, mp, headroom, total, &in_mbuf);
    if (!p)
        return -1;
    p[2] = (uint8_t)(total >> 8);
    p[3] = (uint8_t)total;
    p[6] = 0;
    p[7] = 0;
    p[10] = 0;
    p[11] = 0;
    csum = tr_checksum16(p, hlen, 0);
    p[10] = (uint8_t)(csum >> 8);
    p[11] = (uint8_t)csum;
    if (!in_mbuf)
        memcpy(p + hlen, e->payload, e->total_len);
    out->len = total;
    out->family = 4;
    return 1;
}

static int emit6(struct tr_reasm_entry *e, struct tr_reasm_out *out,
                 struct rte_mempool *mp, uint32_t headroom)
{
    uint32_t hlen = e->header_len;
    uint32_t total = hlen + e->total_len;
    uint32_t plen;
    uint8_t *p;
    int in_mbuf = 0;

    if (hlen < 40)
        return -1;
    plen = hlen - 40 + e->total_len;
    if (plen > 65535)
        return -1;
    p = emit_target(e, out, mp, headroom, total, &in_mbuf);
    if (!p)
        return -1;
    p[4] = (uint8_t)(plen >> 8);
    p[5] = (uint8_t)plen;
    if (hlen == 40)
        p[6] = e->proto;
    if (!in_mbuf)
        memcpy(p + hlen, e->payload, e->total_len);
    out->len = total;
    out->family = 6;
    return 1;
}

/* Start assembling in an mbuf when the caller supplied a pool. */
static int entry_start_mbuf(struct tr_reasm_entry *e, struct rte_mempool *mp,
                            uint32_t headroom)
{
    struct rte_mbuf *m;

    if (!mp || e->mbuf)
        return 0;
    m = rte_pktmbuf_alloc(mp);
    if (!m)
        return -1;
    if (!rte_pktmbuf_append(m, (uint16_t)headroom)) {
        rte_pktmbuf_free(m);
        return -1;
    }
    e->mbuf = m;
    e->headroom = headroom;
    return 0;
}

static int reasm4_input(struct tr_reasm *r, int if_slot,
                        const struct tr_ip *src, const struct tr_ip *dst,
                        uint16_t id, uint8_t proto, const uint8_t *header,
                        uint32_t header_len, uint32_t frag_off, bool more,
                        const uint8_t *payload, uint32_t payload_len,
                        uint64_t now_ms, struct rte_mempool *mp,
                        uint32_t headroom, struct tr_reasm_out *out)
{
    struct tr_reasm_entry *e;

    if (!header || header_len < 20 || header_len > 60 || frag_off % 8)
        return -1;
    if (frag_off + payload_len > REASM_MAX_PACKET)
        return -1;
    e = entry_get(r, if_slot, 4, src, dst, id, proto, now_ms);
    if (!e)
        return -1;
    if (entry_start_mbuf(e, mp, headroom))
        return -1;
    if (frag_off == 0) {
        memcpy(e->header, header, header_len);
        e->header_len = header_len;
    }
    if (entry_add_fragment(e, header_len, frag_off, payload_len, payload, more,
                           now_ms))
        return -1;
    if (entry_complete(e)) {
        int rc = emit4(e, out, mp, headroom);
        entry_reset(e);
        return rc;
    }
    return 0;
}

int tr_reasm4_input(struct tr_reasm *r, int if_slot, const struct tr_ip *src,
                    const struct tr_ip *dst, uint16_t id, uint8_t proto,
                    const uint8_t *header, uint32_t header_len,
                    uint32_t frag_off, bool more, const uint8_t *payload,
                    uint32_t payload_len, uint64_t now_ms,
                    struct tr_reasm_out *out)
{
    return reasm4_input(r, if_slot, src, dst, id, proto, header, header_len,
                        frag_off, more, payload, payload_len, now_ms, NULL, 0,
                        out);
}

int tr_reasm4_input_mbuf(struct tr_reasm *r, int if_slot,
                         const struct tr_ip *src, const struct tr_ip *dst,
                         uint16_t id, uint8_t proto, const uint8_t *header,
                         uint32_t header_len, uint32_t frag_off, bool more,
                         const uint8_t *payload, uint32_t payload_len,
                         uint64_t now_ms, struct rte_mempool *mp,
                         uint32_t headroom, struct tr_reasm_out *out)
{
    return reasm4_input(r, if_slot, src, dst, id, proto, header, header_len,
                        frag_off, more, payload, payload_len, now_ms, mp,
                        headroom, out);
}

static int reasm6_input(struct tr_reasm *r, int if_slot,
                        const struct tr_ip *src, const struct tr_ip *dst,
                        uint32_t id, uint8_t next_header, const uint8_t *unfrag,
                        uint32_t unfrag_len, uint32_t frag_off, bool more,
                        const uint8_t *payload, uint32_t payload_len,
                        uint64_t now_ms, struct rte_mempool *mp,
                        uint32_t headroom, struct tr_reasm_out *out)
{
    struct tr_reasm_entry *e;

    if (!unfrag || unfrag_len < 40 || unfrag_len > 256 || frag_off % 8)
        return -1;
    if (frag_off + payload_len > REASM_MAX_PACKET)
        return -1;
    e = entry_get(r, if_slot, 6, src, dst, id, next_header, now_ms);
    if (!e)
        return -1;
    if (entry_start_mbuf(e, mp, headroom))
        return -1;
    if (frag_off == 0) {
        memcpy(e->header, unfrag, unfrag_len);
        e->header_len = unfrag_len;
    }
    if (entry_add_fragment(e, unfrag_len, frag_off, payload_len, payload, more,
                           now_ms))
        return -1;
    if (entry_complete(e)) {
        int rc = emit6(e, out, mp, headroom);
        entry_reset(e);
        return rc;
    }
    return 0;
}

int tr_reasm6_input_mbuf(struct tr_reasm *r, int if_slot,
                         const struct tr_ip *src, const struct tr_ip *dst,
                         uint32_t id, uint8_t next_header,
                         const uint8_t *unfrag, uint32_t unfrag_len,
                         uint32_t frag_off, bool more, const uint8_t *payload,
                         uint32_t payload_len, uint64_t now_ms,
                         struct rte_mempool *mp, uint32_t headroom,
                         struct tr_reasm_out *out)
{
    return reasm6_input(r, if_slot, src, dst, id, next_header, unfrag,
                        unfrag_len, frag_off, more, payload, payload_len,
                        now_ms, mp, headroom, out);
}

int tr_reasm6_input(struct tr_reasm *r, int if_slot, const struct tr_ip *src,
                    const struct tr_ip *dst, uint32_t id, uint8_t next_header,
                    const uint8_t *unfrag, uint32_t unfrag_len,
                    uint32_t frag_off, bool more, const uint8_t *payload,
                    uint32_t payload_len, uint64_t now_ms,
                    struct tr_reasm_out *out)
{
    return reasm6_input(r, if_slot, src, dst, id, next_header, unfrag,
                        unfrag_len, frag_off, more, payload, payload_len,
                        now_ms, NULL, 0, out);
}

/* Fragment layout shared by the buffer and the mbuf variants: the same
 * splitting arithmetic, two different destinations. */
struct tr_frag_layout {
    uint32_t hdr_len; /* bytes of IP header carried by every fragment */
    uint32_t off;     /* payload offset in the original packet */
    uint32_t plen;    /* payload bytes in this fragment */
    bool more;
};

static int frag_plan4(const uint8_t *pkt, uint32_t len, uint32_t mtu,
                      struct tr_frag_layout *plan, int max_out)
{
    uint32_t ihl, total, payload_len, chunk, off = 0;
    int n = 0;

    if (!pkt || len < 20 || (pkt[0] >> 4) != 4)
        return -1;
    ihl = (uint32_t)(pkt[0] & 0x0f) * 4;
    if (ihl < 20 || ihl > len)
        return -1;
    total = (uint32_t)(pkt[2] << 8 | pkt[3]);
    if (total < ihl || total > len)
        return -1;
    if (total <= mtu)
        return 0;
    if (mtu <= ihl)
        return -1;
    chunk = (mtu - ihl) & ~7u;
    if (chunk < 8)
        return -1;
    payload_len = total - ihl;
    while (off < payload_len) {
        uint32_t nlen = payload_len - off;

        if (nlen > chunk)
            nlen = chunk;
        if (n >= max_out)
            return -1;
        plan[n].hdr_len = ihl;
        plan[n].off = off;
        plan[n].plen = nlen;
        plan[n].more = off + nlen < payload_len;
        n++;
        off += nlen;
    }
    return n;
}

static void frag_hdr4(const uint8_t *pkt, const struct tr_frag_layout *l,
                      uint32_t id, uint8_t *dst)
{
    uint32_t total = l->hdr_len + l->plen;
    uint16_t flags = (uint16_t)((l->more ? 0x2000u : 0u) | (l->off / 8));
    uint16_t csum;

    if (dst != pkt)
        memcpy(dst, pkt, l->hdr_len);
    dst[2] = (uint8_t)(total >> 8);
    dst[3] = (uint8_t)total;
    if (id) {
        dst[4] = (uint8_t)(id >> 8);
        dst[5] = (uint8_t)id;
    }
    dst[6] = (uint8_t)(flags >> 8);
    dst[7] = (uint8_t)flags;
    dst[10] = 0;
    dst[11] = 0;
    csum = tr_checksum16(dst, l->hdr_len, 0);
    dst[10] = (uint8_t)(csum >> 8);
    dst[11] = (uint8_t)csum;
}

static int frag_plan6(const uint8_t *pkt, uint32_t len, uint32_t mtu,
                      struct tr_frag_layout *plan, int max_out)
{
    uint32_t total, payload_len, chunk, off = 0;
    int n = 0;

    if (!pkt || len < 40 || (pkt[0] >> 4) != 6)
        return -1;
    total = 40u + (uint32_t)(pkt[4] << 8 | pkt[5]);
    if (total > len)
        return -1;
    if (total <= mtu)
        return 0;
    if (mtu <= 48)
        return -1;
    chunk = (mtu - 48) & ~7u;
    if (chunk < 8)
        return -1;
    payload_len = total - 40;
    while (off < payload_len) {
        uint32_t nlen = payload_len - off;

        if (nlen > chunk)
            nlen = chunk;
        if (n >= max_out)
            return -1;
        plan[n].hdr_len = 48; /* 40 byte base header + 8 byte fragment header */
        plan[n].off = off;
        plan[n].plen = nlen;
        plan[n].more = off + nlen < payload_len;
        n++;
        off += nlen;
    }
    return n;
}

/* Turn a 40 byte IPv6 header at `hdr` into a fragment header sequence:
 * the base header gets next-header 44 and the original next header plus the
 * fragment fields are written at hdr + 40 (which must be free space). */
static void frag_hdr6_apply(uint8_t *hdr, uint8_t next_header,
                            uint32_t payload_len, uint32_t id, uint32_t off,
                            bool more)
{
    uint8_t next = next_header;
    uint32_t plen = 8 + payload_len;
    uint16_t fo = (uint16_t)((more ? 1u : 0u) | ((off / 8) << 3));

    hdr[4] = (uint8_t)(plen >> 8);
    hdr[5] = (uint8_t)plen;
    hdr[6] = 44;
    hdr[40] = next;
    hdr[41] = 0;
    hdr[42] = (uint8_t)(fo >> 8);
    hdr[43] = (uint8_t)fo;
    hdr[44] = (uint8_t)(id >> 24);
    hdr[45] = (uint8_t)(id >> 16);
    hdr[46] = (uint8_t)(id >> 8);
    hdr[47] = (uint8_t)id;
}

static void frag_hdr6(const uint8_t *pkt, const struct tr_frag_layout *l,
                      uint32_t id, uint8_t next_header, uint8_t *dst)
{
    if (dst != pkt)
        memcpy(dst, pkt, 40);
    frag_hdr6_apply(dst, next_header, l->plen, id, l->off, l->more);
}

int tr_frag4(const uint8_t *pkt, uint32_t len, uint32_t mtu,
             struct tr_frag_packet *out, int max_out)
{
    struct tr_frag_layout plan[TR_FRAG_MAX_OUT];
    int n, i;

    if (max_out > TR_FRAG_MAX_OUT)
        max_out = TR_FRAG_MAX_OUT;
    n = frag_plan4(pkt, len, mtu, plan, max_out);
    if (n <= 0)
        return n;
    for (i = 0; i < n; i++) {
        uint32_t flen = plan[i].hdr_len + plan[i].plen;
        uint8_t *p = malloc(flen);

        if (!p)
            goto fail;
        frag_hdr4(pkt, &plan[i], 0, p);
        memcpy(p + plan[i].hdr_len, pkt + plan[i].hdr_len + plan[i].off,
               plan[i].plen);
        out[i].data = p;
        out[i].len = flen;
    }
    return n;
fail:
    for (int j = 0; j < i; j++)
        free(out[j].data);
    return -1;
}

int tr_frag6(const uint8_t *pkt, uint32_t len, uint32_t mtu, uint32_t id,
             struct tr_frag_packet *out, int max_out)
{
    struct tr_frag_layout plan[TR_FRAG_MAX_OUT];
    int n, i;

    if (max_out > TR_FRAG_MAX_OUT)
        max_out = TR_FRAG_MAX_OUT;
    n = frag_plan6(pkt, len, mtu, plan, max_out);
    if (n <= 0)
        return n;
    if (!id)
        id = tr_random_u32();
    for (i = 0; i < n; i++) {
        uint32_t flen = plan[i].hdr_len + plan[i].plen;
        uint8_t *p = malloc(flen);

        if (!p)
            goto fail;
        frag_hdr6(pkt, &plan[i], id, pkt[6], p);
        memcpy(p + plan[i].hdr_len, pkt + 40 + plan[i].off, plan[i].plen);
        out[i].data = p;
        out[i].len = flen;
    }
    return n;
fail:
    for (int j = 0; j < i; j++)
        free(out[j].data);
    return -1;
}

/* Build one fragment straight in an mbuf data area: one copy of the payload,
 * no heap allocation. */
static struct rte_mbuf *frag_mbuf(struct rte_mempool *mp, uint32_t len)
{
    struct rte_mbuf *m = rte_pktmbuf_alloc(mp);

    if (!m)
        return NULL;
    if (!rte_pktmbuf_append(m, (uint16_t)len)) {
        rte_pktmbuf_free(m);
        return NULL;
    }
    return m;
}

int tr_frag4_mbufs(struct rte_mempool *mp, const uint8_t *pkt, uint32_t len,
                   uint32_t mtu, uint32_t id, struct rte_mbuf **out,
                   int max_out)
{
    struct tr_frag_layout plan[TR_FRAG_MAX_OUT];
    int n, i;

    if (!mp)
        return -1;
    if (max_out > TR_FRAG_MAX_OUT)
        max_out = TR_FRAG_MAX_OUT;
    n = frag_plan4(pkt, len, mtu, plan, max_out);
    if (n <= 0)
        return n;
    for (i = 0; i < n; i++) {
        uint32_t flen = plan[i].hdr_len + plan[i].plen;
        struct rte_mbuf *m = frag_mbuf(mp, flen);

        if (!m)
            goto fail;
        frag_hdr4(pkt, &plan[i], id, rte_pktmbuf_mtod(m, uint8_t *));
        memcpy(rte_pktmbuf_mtod(m, uint8_t *) + plan[i].hdr_len,
               pkt + plan[i].hdr_len + plan[i].off, plan[i].plen);
        out[i] = m;
    }
    return n;
fail:
    for (int j = 0; j < i; j++)
        rte_pktmbuf_free(out[j]);
    return -1;
}

int tr_frag6_mbufs(struct rte_mempool *mp, const uint8_t *pkt, uint32_t len,
                   uint32_t mtu, uint32_t id, struct rte_mbuf **out,
                   int max_out)
{
    struct tr_frag_layout plan[TR_FRAG_MAX_OUT];
    int n, i;

    if (!mp)
        return -1;
    if (max_out > TR_FRAG_MAX_OUT)
        max_out = TR_FRAG_MAX_OUT;
    n = frag_plan6(pkt, len, mtu, plan, max_out);
    if (n <= 0)
        return n;
    if (!id)
        id = tr_random_u32();
    for (i = 0; i < n; i++) {
        uint32_t flen = plan[i].hdr_len + plan[i].plen;
        struct rte_mbuf *m = frag_mbuf(mp, flen);

        if (!m)
            goto fail;
        frag_hdr6(pkt, &plan[i], id, pkt[6],
                  rte_pktmbuf_mtod(m, uint8_t *));
        memcpy(rte_pktmbuf_mtod(m, uint8_t *) + plan[i].hdr_len,
               pkt + 40 + plan[i].off, plan[i].plen);
        out[i] = m;
    }
    return n;
fail:
    for (int j = 0; j < i; j++)
        rte_pktmbuf_free(out[j]);
    return -1;
}

/* Turn `first` into its own first fragment and only allocate the rest. */
int tr_frag4_mbufs_reuse(struct rte_mempool *mp, struct rte_mbuf *first,
                         uint32_t mtu, uint32_t id, struct rte_mbuf **out,
                         int max_out)
{
    struct tr_frag_layout plan[TR_FRAG_MAX_OUT];
    uint8_t *pkt;
    uint32_t len, flen;
    int n;

    if (!mp || !first || !rte_pktmbuf_is_contiguous(first))
        return -1;
    pkt = rte_pktmbuf_mtod(first, uint8_t *);
    len = rte_pktmbuf_pkt_len(first);
    if (max_out > TR_FRAG_MAX_OUT)
        max_out = TR_FRAG_MAX_OUT;
    if (max_out < 1)
        return -1;
    n = frag_plan4(pkt, len, mtu, plan, max_out);
    if (n <= 0)
        return n;
    flen = plan[0].hdr_len + plan[0].plen;
    frag_hdr4(pkt, &plan[0], id, pkt);
    if (flen < len)
        rte_pktmbuf_trim(first, (uint16_t)(len - flen));
    out[0] = first;
    for (int i = 1; i < n; i++) {
        uint32_t fl = plan[i].hdr_len + plan[i].plen;
        struct rte_mbuf *m = frag_mbuf(mp, fl);

        if (!m) {
            for (int j = 1; j < i; j++)
                rte_pktmbuf_free(out[j]);
            return -1;
        }
        frag_hdr4(pkt, &plan[i], id, rte_pktmbuf_mtod(m, uint8_t *));
        memcpy(rte_pktmbuf_mtod(m, uint8_t *) + plan[i].hdr_len,
               pkt + plan[i].hdr_len + plan[i].off, plan[i].plen);
        out[i] = m;
    }
    return n;
}

int tr_frag6_mbufs_reuse(struct rte_mempool *mp, struct rte_mbuf *first,
                         uint32_t mtu, uint32_t id, struct rte_mbuf **out,
                         int max_out)
{
    struct tr_frag_layout plan[TR_FRAG_MAX_OUT];
    uint8_t *pkt;
    uint8_t next_header;
    uint32_t len, flen;
    int n;

    if (!mp || !first || !rte_pktmbuf_is_contiguous(first))
        return -1;
    if (max_out > TR_FRAG_MAX_OUT)
        max_out = TR_FRAG_MAX_OUT;
    if (max_out < 1)
        return -1;
    pkt = rte_pktmbuf_mtod(first, uint8_t *);
    len = rte_pktmbuf_pkt_len(first);
    n = frag_plan6(pkt, len, mtu, plan, max_out);
    if (n <= 0)
        return n;
    if (!id)
        id = tr_random_u32();
    next_header = pkt[6];
    /* Make room for the fragment header without moving the payload: prepend
     * 8 bytes, shift the 40 byte base header into that space and put the
     * fragment header where the base header used to be. */
    if (!rte_pktmbuf_prepend(first, 8))
        return -1;
    pkt = rte_pktmbuf_mtod(first, uint8_t *);
    memmove(pkt, pkt + 8, 40);
    frag_hdr6_apply(pkt, next_header, plan[0].plen, id, 0, plan[0].more);
    flen = 48 + plan[0].plen;
    len += 8;
    if (flen < len)
        rte_pktmbuf_trim(first, (uint16_t)(len - flen));
    out[0] = first;
    for (int i = 1; i < n; i++) {
        uint32_t fl = plan[i].hdr_len + plan[i].plen;
        struct rte_mbuf *m = frag_mbuf(mp, fl);

        if (!m) {
            for (int j = 1; j < i; j++)
                rte_pktmbuf_free(out[j]);
            return -1;
        }
        frag_hdr6(pkt, &plan[i], id, next_header,
                  rte_pktmbuf_mtod(m, uint8_t *));
        memcpy(rte_pktmbuf_mtod(m, uint8_t *) + plan[i].hdr_len,
               pkt + plan[i].hdr_len + plan[i].off, plan[i].plen);
        out[i] = m;
    }
    return n;
}
