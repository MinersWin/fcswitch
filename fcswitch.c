/*
 * fcswitch - a small Fibre Channel switch in user space, for lab use
 *
 * It is an FCoE forwarder (FCF): every network interface given on the command
 * line is one F_Port.  Hosts log in with FIP, get N_Port_IDs, can create
 * further ports with FDISC (NPIV), register with the name server and see
 * each other according to a zoning table.  Together with the kernel's
 * software FCoE stack (fcoe, libfc, tcm_fc) this makes a complete SAN
 * without any Fibre Channel hardware.
 *
 * Constants and structure layouts come from the UAPI headers of the kernel
 * (scsi/fc/fc_*.h).  The header for the FCoE Initialization Protocol (FIP) is
 * not exported.  The names and values of the FIP constants below follow
 * include/scsi/fc/fc_fip.h of Linux, Copyright 2008 Cisco Systems, Inc.,
 * which is licensed under GPL-2.0.
 *
 * Copyright (c) 2026 Moritz Mantel
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/if_ether.h>
#include <netpacket/packet.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <scsi/fc/fc_fs.h>
#include <scsi/fc/fc_els.h>
#include <scsi/fc/fc_gs.h>
#include <scsi/fc/fc_ns.h>

/* An N_Port_ID is the domain, the port + 1 and the NPIV login, 8 bits each */
#define DOMAIN          0x0a
#define MAX_PORTS       255
#define MAX_NPIV        255             /* for each port, without the FLOGI */
#define MAX_LOGINS      (MAX_PORTS * (MAX_NPIV + 1))
#define MAX_FRAME       2400
#define RX_BATCH        64
#define MAX_CT_RSP      (16 + 16 * MAX_LOGINS)
#define MAX_COMMAND     (1 << 20)

#define P_FCOE          0x8906
#define P_FIP           0x8914
#define FCOE_HLEN       14
#define FCOE_TLEN       8
#define SOF_I3          0x2e
#define SOF_N3          0x36
#define EOF_N           0x41
#define EOF_T           0x42

/* FIP, see fc_fip.h of Linux */
#define FIP_OP_DISC     1
#define FIP_OP_LS       2
#define FIP_OP_CTRL     3
#define FIP_SC_SOL      1
#define FIP_SC_ADV      2
#define FIP_SC_REQ      1
#define FIP_SC_REP      2
#define FIP_SC_KEEP_ALIVE 1
#define FIP_SC_CLR_VLINK 2
#define FIP_FL_FPMA     0x8000
#define FIP_FL_AVAIL    0x0004
#define FIP_FL_SOL      0x0002
#define FIP_FL_FPORT    0x0001
#define FIP_DT_PRI      1
#define FIP_DT_MAC      2
#define FIP_DT_NAME     4
#define FIP_DT_FAB      5
#define FIP_DT_FCOE_SIZE 6
#define FIP_DT_FLOGI    7
#define FIP_DT_FDISC    8
#define FIP_DT_LOGO     9
#define FIP_DT_VN_ID    11
#define FIP_DT_FKA      12
#define FIP_HLEN        10

#define NS_GNN_FT       0x0173          /* FC-GS, not in fc_ns.h */
#define NS_GFF_ID       0x011f
#define LS_EXPL_PORT_NAME 0x0d          /* FC-LS: invalid N_Port_Name */

static const uint8_t all_fcfs[6]   = { 0x01, 0x10, 0x18, 0x01, 0x00, 0x02 };
static const uint8_t all_enodes[6] = { 0x01, 0x10, 0x18, 0x01, 0x00, 0x01 };

struct fport {
    char ifname[IFNAMSIZ];
    int index;                          /* 0-based */
    int fd;
    int ifindex;
    uint8_t mac[6];
    bool enabled;
    bool carrier;
    uint64_t last_ka;
    uint64_t rx, tx, dropped;
    struct login *login[MAX_NPIV + 1];  /* by the lowest byte of the ID */
    struct {
        uint64_t wwpn;
        uint64_t end;                   /* 0: never used, higher is later */
    } last[MAX_NPIV + 1];               /* the last login that has ended */
};

struct login {
    struct fport *port;
    uint32_t id;
    uint64_t wwpn, wwnn;
    bool npiv;
    uint8_t enode_mac[6], vn_mac[6];
    uint16_t max_payload;
    uint32_t fc4[8];                    /* registered FC-4 types */
    uint8_t fcp_feat;
    bool scr;
    char spn[256], snn[256];
    time_t since;
    uint32_t *zone;                     /* numbers of its zones, ascending */
    int zones;
    bool was_in, is_in;                 /* the zone that a command changes */
};

struct zone {
    uint32_t number;                    /* never used again, never 0 */
    char name[65];                      /* FC-GS allows 64 characters */
    int num;
    uint64_t *member;                   /* ascending */
};

static struct fport ports[MAX_PORTS];
static int num_ports;
static struct zone *zones;              /* in the order of their numbers */
static int num_zones;
static bool default_permit = true;
static bool npiv_enabled = true;
static int npiv_limit = MAX_NPIV;
static int fka_ms = 8000;
static uint64_t switch_wwn = 0x100052540000fc01ull;
static uint16_t next_xid = 0x100;
static bool verbose;
static volatile sig_atomic_t stop;

/*
 * Helpers
 */

static void die(const char *what)
{
    perror(what);
    exit(1);
}

static uint64_t now_ms(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000ull + t.tv_nsec / 1000000;
}

static void __attribute__((format(printf, 1, 2))) logmsg(const char *fmt, ...)
{
    struct timespec t;
    struct tm tm;
    va_list ap;

    clock_gettime(CLOCK_REALTIME, &t);
    localtime_r(&t.tv_sec, &tm);
    printf("%02d:%02d:%02d.%03ld ", tm.tm_hour, tm.tm_min, tm.tm_sec,
           t.tv_nsec / 1000000);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
}

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = v >> 8;
    p[1] = v;
}

static void put24(uint8_t *p, uint32_t v)
{
    p[0] = v >> 16;
    p[1] = v >> 8;
    p[2] = v;
}

static void put32(uint8_t *p, uint32_t v)
{
    put16(p, v >> 16);
    put16(p + 2, v);
}

static void put64(uint8_t *p, uint64_t v)
{
    put32(p, v >> 32);
    put32(p + 4, v);
}

static uint32_t get16(const uint8_t *p)
{
    return p[0] << 8 | p[1];
}

static uint32_t get24(const uint8_t *p)
{
    return p[0] << 16 | p[1] << 8 | p[2];
}

static uint32_t get32(const uint8_t *p)
{
    return get16(p) << 16 | get16(p + 2);
}

static uint64_t get64(const uint8_t *p)
{
    return (uint64_t)get32(p) << 32 | get32(p + 4);
}

static uint32_t crc32(const uint8_t *p, size_t len)
{
    static uint32_t table[256];
    uint32_t c = ~0u;

    if (!table[1]) {
        for (int i = 0; i < 256; i++) {
            uint32_t v = i;

            for (int j = 0; j < 8; j++) {
                v = v & 1 ? v >> 1 ^ 0xedb88320 : v >> 1;
            }
            table[i] = v;
        }
    }
    while (len--) {
        c = c >> 8 ^ table[(c ^ *p++) & 0xff];
    }
    return ~c;
}

/* Name of an F_Port or a service: the switch name with other upper bits */
static uint64_t port_wwn(uint16_t prefix)
{
    return (uint64_t)prefix << 48 | (switch_wwn & 0xffffffffffffull);
}

static struct login *find_id(uint32_t id)
{
    unsigned int area = (id >> 8 & 0xff) - 1;

    if (id >> 16 != DOMAIN || area >= (unsigned int)num_ports) {
        return NULL;
    }
    return ports[area].login[id & 0xff];
}

static struct login *find_wwpn(uint64_t wwpn)
{
    for (int i = 0; i < num_ports; i++) {
        for (int j = 0; j <= MAX_NPIV; j++) {
            struct login *l = ports[i].login[j];

            if (l && l->wwpn == wwpn) {
                return l;
            }
        }
    }
    return NULL;
}

/* Call @fn for each login */
#define for_each_login(l) \
    for (int _i = 0; _i < num_ports; _i++) \
        for (int _j = 0; _j <= MAX_NPIV; _j++) \
            if (((l) = ports[_i].login[_j]) != NULL)

/*
 * Zoning: a zone lists port names, and each login has a table of its zones, so
 * that forwarding a frame does not have to look at all of them
 */

static int compare_number(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;

    return (x > y) - (x < y);
}

static int compare_wwpn(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

    return (x > y) - (x < y);
}

static bool zone_has(const struct zone *z, uint64_t wwpn)
{
    return z->num && bsearch(&wwpn, z->member, z->num, sizeof(wwpn),
                             compare_wwpn);
}

/* Enter zone @number into the table of @l, or remove it */
static void set_zone(struct login *l, uint32_t number, bool in)
{
    int i = l->zones;
    bool found;

    while (i > 0 && l->zone[i - 1] >= number) {
        i--;
    }
    found = i < l->zones && l->zone[i] == number;
    if (in && !found) {
        l->zone = realloc(l->zone, (l->zones + 1) * sizeof(number));
        if (!l->zone) {
            die("zone table");
        }
        memmove(&l->zone[i + 1], &l->zone[i],
                (l->zones++ - i) * sizeof(number));
        l->zone[i] = number;
    } else if (!in && found) {
        memmove(&l->zone[i], &l->zone[i + 1],
                (--l->zones - i) * sizeof(number));
    }
}

/* Are @a and @b together in a zone other than @except? */
static bool share_zone(const struct login *a, const struct login *b,
                       uint32_t except)
{
    if (a->zones > b->zones) {
        const struct login *t = a;

        a = b;
        b = t;
    }
    for (int i = 0; i < a->zones; i++) {
        if (a->zone[i] != except &&
            bsearch(&a->zone[i], b->zone, b->zones, sizeof(*b->zone),
                    compare_number)) {
            return true;
        }
    }
    return false;
}

static bool open_access(void)
{
    return !num_zones && default_permit;
}

static bool may_talk(const struct login *a, const struct login *b)
{
    return open_access() || share_zone(a, b, 0);
}

static bool has_fc4(const struct login *l, uint8_t type)
{
    return l->fc4[type / 32] & 1u << (type % 32);
}

/*
 * Sending
 */

/* Do not wait for a slow port, as all others would have to wait as well */
static void send_raw(struct fport *p, const void *buf, size_t len)
{
    if (send(p->fd, buf, len, MSG_DONTWAIT) < 0) {
        p->dropped++;
        if (verbose) {
            logmsg("port %d: send: %s", p->index, strerror(errno));
        }
    } else {
        p->tx++;
    }
}

/* Build the FC header at @fh */
static void fill_fh(uint8_t *fh, uint8_t r_ctl, uint32_t did, uint32_t sid,
                    uint8_t type, uint32_t f_ctl, uint8_t seq_id,
                    uint16_t seq_cnt, uint16_t ox_id, uint16_t rx_id)
{
    memset(fh, 0, FC_FRAME_HEADER_LEN);
    fh[0] = r_ctl;
    put24(fh + 1, did);
    put24(fh + 5, sid);
    fh[8] = type;
    put24(fh + 9, f_ctl);
    fh[12] = seq_id;
    put16(fh + 14, seq_cnt);
    put16(fh + 16, ox_id);
    put16(fh + 18, rx_id);
}

/* Send one sequence from a well-known address to @l */
static void send_seq(struct login *l, uint32_t sid, uint8_t r_ctl,
                     uint8_t type, uint32_t f_ctl, uint16_t ox_id,
                     uint16_t rx_id, const uint8_t *data, size_t len)
{
    size_t max = l->max_payload & ~3u;
    uint16_t cnt = 0;
    size_t pos = 0;

    do {
        uint8_t f[MAX_FRAME] = { 0 };
        size_t n = len - pos < max ? len - pos : max;
        size_t padded = (n + 3) & ~3u;
        bool last = pos + n == len;
        uint8_t *fh = f + ETH_HLEN + FCOE_HLEN;
        uint8_t *end = fh + FC_FRAME_HEADER_LEN + padded;
        uint32_t ctl = f_ctl, crc;

        memcpy(f, l->vn_mac, 6);
        memcpy(f + 6, l->port->mac, 6);
        put16(f + 12, P_FCOE);
        f[ETH_HLEN + 13] = cnt ? SOF_N3 : SOF_I3;
        if (last) {
            ctl |= padded - n;
        } else {
            ctl &= ~(FC_FC_END_SEQ | FC_FC_SEQ_INIT);
        }
        fill_fh(fh, r_ctl, l->id, sid, type, ctl, 1, cnt, ox_id, rx_id);
        memcpy(fh + FC_FRAME_HEADER_LEN, data + pos, n);
        crc = crc32(fh, FC_FRAME_HEADER_LEN + padded);
        end[0] = crc;
        end[1] = crc >> 8;
        end[2] = crc >> 16;
        end[3] = crc >> 24;
        end[4] = last ? EOF_T : EOF_N;
        send_raw(l->port, f, end + FCOE_TLEN - f);
        pos += n;
        cnt++;
    } while (pos < len);
}

#define FCTL_REQ    (FC_FC_FIRST_SEQ | FC_FC_END_SEQ | FC_FC_SEQ_INIT)
#define FCTL_RESP   (FC_FC_EX_CTX | FC_FC_LAST_SEQ | FC_FC_END_SEQ)

static void send_els_reply(struct login *l, uint32_t sid, uint16_t ox_id,
                           const uint8_t *data, size_t len)
{
    send_seq(l, sid, FC_RCTL_ELS_REP, FC_TYPE_ELS, FCTL_RESP, ox_id,
             next_xid++ & 0x7fff, data, len);
}

static void make_ls_rjt(uint8_t *rjt, uint8_t reason, uint8_t explan)
{
    memset(rjt, 0, 8);
    rjt[0] = ELS_LS_RJT;
    rjt[5] = reason;
    rjt[6] = explan;
}

static void send_ls_rjt(struct login *l, uint32_t sid, uint16_t ox_id,
                        uint8_t reason, uint8_t explan)
{
    uint8_t rjt[8];

    make_ls_rjt(rjt, reason, explan);
    send_els_reply(l, sid, ox_id, rjt, sizeof(rjt));
}

/*
 * Registered state change notifications
 */

/* Tell @l that the ports in @ids may have changed */
static void send_rscn(struct login *l, const uint32_t *ids, int num)
{
    uint8_t rscn[4 + 4 * 255] = { ELS_RSCN, 4 };
    char text[128] = "";

    if (!l->scr || !num) {
        return;
    }
    if (num > 255) {
        num = 1;
        rscn[4] = ELS_ADDR_FMT_FAB;
    } else {
        for (int i = 0; i < num; i++) {
            put24(&rscn[5 + 4 * i], ids[i]);
            if (strlen(text) < 100) {
                sprintf(text + strlen(text), " %06x", ids[i]);
            }
        }
    }
    put16(&rscn[2], 4 + 4 * num);
    logmsg("RSCN to %06x (%016" PRIx64 "):%s", l->id, l->wwpn,
           rscn[4] ? " fabric" : text);
    send_seq(l, FC_FID_FCTRL, FC_RCTL_ELS_REQ, FC_TYPE_ELS, FCTL_REQ,
             next_xid++ & 0x7fff, FC_XID_UNKNOWN, rscn, 4 + 4 * num);
}

static void announce(const struct login *changed)
{
    struct login *l;

    for_each_login(l) {
        if (l != changed && may_talk(l, changed)) {
            send_rscn(l, &changed->id, 1);
        }
    }
}

/*
 * Logins
 */

static void drop_login(struct login *l, const char *why, bool tell)
{
    static uint64_t logouts;
    int slot = l->id & 0xff;

    logmsg("LOGOUT port %d id %06x wwpn %016" PRIx64 " (%s)", l->port->index,
           l->id, l->wwpn, why);
    l->port->login[slot] = NULL;
    l->port->last[slot].wwpn = l->wwpn;
    l->port->last[slot].end = ++logouts;
    if (tell) {
        announce(l);
    }
    free(l->zone);
    free(l);
}

/* All logins of a port go at once, so they are not told about each other */
static void drop_port_logins(struct fport *p, const char *why)
{
    struct login *gone[MAX_NPIV + 1];
    int num = 0;

    for (int i = 0; i <= MAX_NPIV; i++) {
        if (p->login[i]) {
            gone[num++] = p->login[i];
            p->login[i] = NULL;
        }
    }
    for (int i = 0; i < num; i++) {
        drop_login(gone[i], why, true);
    }
}

static struct login *new_login(struct fport *p, bool npiv, uint64_t wwpn,
                               uint64_t wwnn, uint8_t *explan)
{
    struct login *old = find_wwpn(wwpn);
    struct login *l;
    int slot = 0, used = 0;
    bool known = false;

    if (old) {
        if (old->port != p || old->npiv != npiv) {
            *explan = LS_EXPL_PORT_NAME;
            logmsg("REJECT login of %016" PRIx64 " at port %d: already "
                   "logged in as %06x at port %d", wwpn, p->index, old->id,
                   old->port->index);
            return NULL;
        }
    }

    if (npiv) {
        if (old) {
            drop_login(old, "new login", true);
        }
        /*
         * A name gets the ID that it had before.  Otherwise take the ID that
         * has been free for the longest time, as others may still know the
         * last owner of one that has just become free.
         */
        for (int i = 1; i <= MAX_NPIV; i++) {
            if (p->login[i]) {
                used++;
            } else if (p->last[i].end && p->last[i].wwpn == wwpn) {
                slot = i;
                known = true;
            } else if (!known &&
                       (!slot || p->last[i].end < p->last[slot].end)) {
                slot = i;
            }
        }
        if (!slot || used >= npiv_limit) {
            *explan = ELS_EXPL_INSUF_RES;
            logmsg("REJECT login of %016" PRIx64 " at port %d: no NPIV "
                   "resources", wwpn, p->index);
            return NULL;
        }
    } else {
        /* FLOGI is the beginning of a new life for the whole link */
        drop_port_logins(p, "FLOGI");
    }

    l = calloc(1, sizeof(*l));
    if (!l) {
        *explan = ELS_EXPL_INSUF_RES;
        return NULL;
    }
    l->port = p;
    l->id = DOMAIN << 16 | (p->index + 1) << 8 | slot;
    l->wwpn = wwpn;
    l->wwnn = wwnn;
    l->npiv = npiv;
    l->since = time(NULL);
    for (int i = 0; i < num_zones; i++) {
        if (zone_has(&zones[i], wwpn)) {
            set_zone(l, zones[i].number, true);
        }
    }
    p->login[slot] = l;
    return l;
}

/*
 * FIP
 */

static uint8_t *fip_start(uint8_t *f, const uint8_t *dst, const uint8_t *src,
                          uint16_t op, uint8_t subcode, uint16_t flags)
{
    memcpy(f, dst, 6);
    memcpy(f + 6, src, 6);
    put16(f + 12, P_FIP);
    f[14] = 0x10;
    put16(f + 16, op);
    f[19] = subcode;
    put16(f + 22, flags);
    return f + ETH_HLEN + FIP_HLEN;
}

/* Set the length of the descriptors, which end at @end, and send */
static void fip_send(struct fport *p, uint8_t *f, uint8_t *end, size_t min)
{
    size_t len = end - f;

    put16(f + 20, (len - ETH_HLEN - FIP_HLEN) / 4);
    send_raw(p, f, len < min ? min : len);
}

static uint8_t *fip_mac(uint8_t *d, const uint8_t *mac)
{
    d[0] = FIP_DT_MAC;
    d[1] = 2;
    memcpy(d + 2, mac, 6);
    return d + 8;
}

static uint8_t *fip_name(uint8_t *d)
{
    d[0] = FIP_DT_NAME;
    d[1] = 3;
    put64(d + 4, switch_wwn);
    return d + 12;
}

static void fip_advertise(struct fport *p, const uint8_t *dst, size_t size)
{
    uint8_t f[MAX_FRAME] = { 0 };
    uint8_t *d;

    d = fip_start(f, dst, p->mac, FIP_OP_DISC, FIP_SC_ADV,
                  FIP_FL_FPMA | FIP_FL_AVAIL | FIP_FL_FPORT |
                  (size ? FIP_FL_SOL : 0));
    d[0] = FIP_DT_PRI;
    d[1] = 1;
    d[3] = 128;
    d = fip_mac(d + 4, p->mac);
    d = fip_name(d);
    d[0] = FIP_DT_FAB;
    d[1] = 4;
    put24(d + 5, 0x0efc00);
    put64(d + 8, switch_wwn);
    d += 16;
    d[0] = FIP_DT_FKA;
    d[1] = 2;
    put32(d + 4, fka_ms);
    d += 8;
    /* The solicited answer proves that frames of the full size get through */
    fip_send(p, f, d, size > MAX_FRAME ? MAX_FRAME : size);
}

/* Clear all virtual links of a host, which makes it log in again */
static void fip_clear(struct fport *p, const uint8_t *enode)
{
    uint8_t f[MAX_FRAME] = { 0 };
    uint8_t *d;

    d = fip_start(f, enode, p->mac, FIP_OP_CTRL, FIP_SC_CLR_VLINK,
                  FIP_FL_FPMA);
    d = fip_name(fip_mac(d, p->mac));
    fip_send(p, f, d, 0);
}

static void fip_els_reply(struct fport *p, const uint8_t *enode, uint8_t dtype,
                          uint32_t did, uint16_t ox_id, const uint8_t *els,
                          size_t len, const uint8_t *granted)
{
    uint8_t f[MAX_FRAME] = { 0 };
    uint8_t *d;

    d = fip_start(f, enode, p->mac, FIP_OP_LS, FIP_SC_REP, FIP_FL_FPMA);
    d[0] = dtype;
    d[1] = (4 + FC_FRAME_HEADER_LEN + len) / 4;
    fill_fh(d + 4, FC_RCTL_ELS_REP, did, FC_FID_FLOGI, FC_TYPE_ELS, FCTL_RESP,
            1, 0, ox_id, next_xid++ & 0x7fff);
    memcpy(d + 4 + FC_FRAME_HEADER_LEN, els, len);
    d += d[1] * 4;
    if (granted) {
        d = fip_mac(d, granted);
    }
    fip_send(p, f, d, 0);
}

static void fip_login(struct fport *p, const uint8_t *enode, uint8_t dtype,
                      const uint8_t *fh, size_t len)
{
    const struct fc_els_flogi *req = (void *)(fh + FC_FRAME_HEADER_LEN);
    bool npiv = dtype == FIP_DT_FDISC;
    uint16_t ox_id = get16(fh + 16);
    uint8_t acc[sizeof(*req)], explan = 0;
    struct fc_els_flogi *rsp = (void *)acc;
    uint8_t rjt[8];
    struct login *l;
    uint64_t wwpn, wwnn;
    uint16_t size;

    if (len < FC_FRAME_HEADER_LEN + sizeof(*req) ||
        fh[0] != FC_RCTL_ELS_REQ ||
        req->fl_cmd != (npiv ? ELS_FDISC : ELS_FLOGI)) {
        return;
    }
    wwpn = get64((uint8_t *)&req->fl_wwpn);
    wwnn = get64((uint8_t *)&req->fl_wwnn);
    size = ntohs(req->fl_csp.sp_bb_data) & FC_SP_BB_DATA_MASK;

    if (npiv && (!npiv_enabled || !p->login[0])) {
        make_ls_rjt(rjt, npiv_enabled ? ELS_RJT_UNAB : ELS_RJT_UNSUP,
                    npiv_enabled ? ELS_EXPL_PLOGI_REQD : ELS_EXPL_NONE);
        fip_els_reply(p, enode, dtype, 0, ox_id, rjt, sizeof(rjt), NULL);
        return;
    }
    if (!wwpn || size < FC_MIN_MAX_PAYLOAD || size > FC_MAX_PAYLOAD) {
        make_ls_rjt(rjt, ELS_RJT_LOGIC, ELS_EXPL_NONE);
        fip_els_reply(p, enode, dtype, 0, ox_id, rjt, sizeof(rjt), NULL);
        return;
    }

    l = new_login(p, npiv, wwpn, wwnn, &explan);
    if (!l) {
        make_ls_rjt(rjt, explan == ELS_EXPL_INSUF_RES ? ELS_RJT_UNAB :
                                                        ELS_RJT_LOGIC, explan);
        fip_els_reply(p, enode, dtype, 0, ox_id, rjt, sizeof(rjt), NULL);
        return;
    }
    memcpy(l->enode_mac, enode, 6);
    put24(l->vn_mac, 0x0efc00);
    put24(l->vn_mac + 3, l->id);
    l->max_payload = size;
    p->last_ka = now_ms();

    memcpy(acc, req, sizeof(acc));
    memset(rsp->fl_cssp, 0, sizeof(rsp->fl_cssp));
    memset(rsp->fl_vend, 0, sizeof(rsp->fl_vend));
    rsp->fl_cmd = ELS_LS_ACC;
    rsp->fl_csp.sp_features = htons(FC_SP_FT_FPORT |
                                    (npiv_enabled ? FC_SP_FT_NPIV_ACC : 0));
    rsp->fl_csp.sp_bb_data = htons(FC_MAX_PAYLOAD);
    rsp->fl_csp.sp_r_a_tov = htonl(10000);
    rsp->fl_csp.sp_e_d_tov = htonl(2000);
    put64((uint8_t *)&rsp->fl_wwpn, port_wwn(0x2000 + p->index + 1));
    put64((uint8_t *)&rsp->fl_wwnn, switch_wwn);
    rsp->fl_cssp[2].cp_class = htons(FC_CPC_VALID | FC_CPC_SEQ);

    logmsg("LOGIN  port %d id %06x wwpn %016" PRIx64 " wwnn %016" PRIx64
           " (%s)", p->index, l->id, wwpn, wwnn, npiv ? "FDISC" : "FLOGI");
    fip_els_reply(p, enode, dtype, l->id, ox_id, acc, sizeof(acc), l->vn_mac);
}

static void fip_logo(struct fport *p, const uint8_t *enode, const uint8_t *fh)
{
    const uint8_t acc[4] = { ELS_LS_ACC };
    struct login *l = find_id(get24(fh + 5));
    uint32_t id = get24(fh + 5);
    uint8_t mac[6];

    put24(mac, 0x0efc00);
    put24(mac + 3, id);
    if (l && l->port == p) {
        if (l->npiv) {
            drop_login(l, "LOGO", true);
        } else {
            drop_port_logins(p, "LOGO of the N_Port");
        }
    }
    fip_els_reply(p, enode, FIP_DT_LOGO, id, get16(fh + 16), acc, sizeof(acc),
                  mac);
}

static void handle_fip(struct fport *p, const uint8_t *f, size_t len)
{
    const uint8_t *src = f + 6;
    const uint8_t *d = f + ETH_HLEN + FIP_HLEN;
    size_t left;
    uint16_t op;
    uint8_t sub;

    if (len < ETH_HLEN + FIP_HLEN || f[14] >> 4 != 1) {
        return;
    }
    if (memcmp(f, p->mac, 6) && memcmp(f, all_fcfs, 6)) {
        return;
    }
    op = get16(f + 16);
    sub = f[19];
    left = get16(f + 20) * 4;
    if (left > len - ETH_HLEN - FIP_HLEN) {
        return;
    }

    if (op == FIP_OP_CTRL && sub == FIP_SC_KEEP_ALIVE) {
        p->last_ka = now_ms();
        /* This host logged in before the switch was started */
        if (!p->login[0] && left >= 8 && d[0] == FIP_DT_MAC) {
            fip_clear(p, d + 2);
        }
        return;
    }
    if (op == FIP_OP_DISC && sub == FIP_SC_SOL) {
        size_t size = FC_MAX_FRAME + FCOE_HLEN + FCOE_TLEN;

        for (; left >= 4 && d[1] && d[1] * 4u <= left;
             left -= d[1] * 4, d += d[1] * 4) {
            if (d[0] == FIP_DT_FCOE_SIZE) {
                size = get16(d + 2);
            }
        }
        fip_advertise(p, src, size + ETH_HLEN);
        return;
    }
    if (op != FIP_OP_LS || sub != FIP_SC_REQ) {
        return;
    }
    /* The encapsulated frame is always the first descriptor */
    if (left < 4 || d[1] * 4u > left ||
        d[1] * 4u < 4 + FC_FRAME_HEADER_LEN + 4) {
        return;
    }
    switch (d[0]) {
    case FIP_DT_FLOGI:
    case FIP_DT_FDISC:
        fip_login(p, src, d[0], d + 4, d[1] * 4 - 4);
        break;
    case FIP_DT_LOGO:
        fip_logo(p, src, d + 4);
        break;
    }
}

/*
 * Services at well-known addresses
 */

static void service_plogi(struct login *l, uint32_t did, uint16_t ox_id)
{
    uint8_t acc[sizeof(struct fc_els_flogi)] = { 0 };
    struct fc_els_flogi *rsp = (void *)acc;

    rsp->fl_cmd = ELS_LS_ACC;
    rsp->fl_csp.sp_hi_ver = 0x20;
    rsp->fl_csp.sp_lo_ver = 0x20;
    rsp->fl_csp.sp_bb_cred = htons(16);
    rsp->fl_csp.sp_features = htons(FC_SP_FT_CIRO);
    rsp->fl_csp.sp_bb_data = htons(2048);
    rsp->fl_csp.sp_tot_seq = htons(255);
    rsp->fl_csp.sp_rel_off = htons(0x1f);
    rsp->fl_csp.sp_e_d_tov = htonl(2000);
    put64((uint8_t *)&rsp->fl_wwpn, port_wwn(0x2100 | (did & 0xff)));
    put64((uint8_t *)&rsp->fl_wwnn, switch_wwn);
    rsp->fl_cssp[2].cp_class = htons(FC_CPC_VALID | FC_CPC_SEQ);
    rsp->fl_cssp[2].cp_rdfs = htons(2048);
    rsp->fl_cssp[2].cp_con_seq = htons(255);
    rsp->fl_cssp[2].cp_open_seq = 1;
    send_els_reply(l, did, ox_id, acc, sizeof(acc));
}

static void service_els(struct login *l, uint32_t did, const uint8_t *fh,
                        size_t len)
{
    const uint8_t *els = fh + FC_FRAME_HEADER_LEN;
    uint16_t ox_id = get16(fh + 16);
    uint8_t acc[16] = { ELS_LS_ACC };

    if (fh[0] != FC_RCTL_ELS_REQ || len < 4) {
        return;                         /* for example the answer to an RSCN */
    }
    switch (els[0]) {
    case ELS_PLOGI:
        /*
         * The management server rejects all requests, but it has to accept
         * the login: libfc wants to register an adapter there that supports
         * FDMI, and goes on after a rejected request, but not without login.
         */
        if (did != FC_FID_DIR_SERV && did != FC_FID_FCTRL &&
            did != FC_FID_MGMT_SERV) {
            break;
        }
        if (len < sizeof(struct fc_els_flogi)) {
            send_ls_rjt(l, did, ox_id, ELS_RJT_PROT, ELS_EXPL_INV_LEN);
            return;
        }
        service_plogi(l, did, ox_id);
        return;
    case ELS_LOGO:
        send_els_reply(l, did, ox_id, acc, 4);
        if (did == FC_FID_FLOGI && l->npiv) {
            drop_login(l, "LOGO", true);
        } else if (did == FC_FID_FLOGI) {
            drop_port_logins(l->port, "LOGO of the N_Port");
        }
        return;
    case ELS_SCR:
        if (did == FC_FID_FCTRL && len >= 8) {
            l->scr = els[7] == ELS_SCRF_FULL || els[7] == ELS_SCRF_FAB ||
                     els[7] == ELS_SCRF_NPORT;
            send_els_reply(l, did, ox_id, acc, 4);
            return;
        }
        break;
    case ELS_RTV:
        put32(acc + 4, 10000);
        put32(acc + 8, 2000);
        send_els_reply(l, did, ox_id, acc, 16);
        return;
    case ELS_ECHO:
        {
            uint8_t echo[FC_MAX_PAYLOAD];

            memcpy(echo, els, len);
            echo[0] = ELS_LS_ACC;
            send_els_reply(l, did, ox_id, echo, len);
            return;
        }
    }
    send_ls_rjt(l, did, ox_id, ELS_RJT_UNSUP, ELS_EXPL_UNSUPR);
}

struct ct_rsp {
    uint8_t buf[MAX_CT_RSP];
    size_t len;
    uint8_t reason, explan;             /* if @reason is set, reject */
};

static uint8_t *ct_add(struct ct_rsp *r, size_t len)
{
    uint8_t *p = r->buf + r->len;

    assert(r->len + len <= sizeof(r->buf));     /* has room for all logins */
    memset(p, 0, len);
    r->len += len;
    return p;
}

static void ct_reject(struct ct_rsp *r, uint8_t reason, uint8_t explan)
{
    r->reason = reason;
    r->explan = explan;
}

/* Get all ports of an FC-4 type that @l may see */
static void ns_get_ft(struct login *l, uint16_t cmd, uint8_t type,
                      struct ct_rsp *r)
{
    uint8_t *entry = NULL;
    struct login *o;

    for_each_login(o) {
        if (!has_fc4(o, type) || (o != l && !may_talk(l, o))) {
            continue;
        }
        entry = ct_add(r, cmd == FC_NS_GID_FT ? 4 : 16);
        put24(entry + 1, o->id);
        if (cmd != FC_NS_GID_FT) {
            put64(entry + 8, cmd == FC_NS_GPN_FT ? o->wwpn : o->wwnn);
        }
    }
    if (entry) {
        entry[0] = FC_NS_FID_LAST;
    } else {
        ct_reject(r, FC_FS_RJT_UNABL, FC_FS_EXP_FTNR);
    }
}

static void ns_get_by_id(struct login *l, uint16_t cmd, uint32_t id,
                         struct ct_rsp *r)
{
    struct login *o = find_id(id);
    uint8_t *p;

    if (!o || (o != l && !may_talk(l, o))) {
        ct_reject(r, FC_FS_RJT_UNABL, FC_FS_EXP_PID);
        return;
    }
    switch (cmd) {
    case FC_NS_GPN_ID:
        put64(ct_add(r, 8), o->wwpn);
        break;
    case FC_NS_GNN_ID:
        put64(ct_add(r, 8), o->wwnn);
        break;
    case FC_NS_GSPN_ID:
        p = ct_add(r, 256);
        p[0] = strlen(o->spn);
        memcpy(p + 1, o->spn, p[0]);
        break;
    case NS_GFF_ID:
        /* 4 bits for each FC-4 type */
        p = ct_add(r, 128);
        put32(p + FC_TYPE_FCP / 8 * 4,
              o->fcp_feat << FC_TYPE_FCP % 8 * 4);
        break;
    }
}

static void ns_get_nxt(struct login *l, uint32_t id, struct ct_rsp *r)
{
    struct login *o, *best = NULL, *first = NULL;
    uint8_t *p;

    for_each_login(o) {
        if (o != l && !may_talk(l, o)) {
            continue;
        }
        if (!first || o->id < first->id) {
            first = o;
        }
        if (o->id > id && (!best || o->id < best->id)) {
            best = o;
        }
    }
    o = best ? best : first;
    if (!o) {
        ct_reject(r, FC_FS_RJT_UNABL, FC_FS_EXP_PID);
        return;
    }
    p = ct_add(r, 636);
    p[0] = FC_NS_N_PORT;
    put24(p + 1, o->id);
    put64(p + 4, o->wwpn);
    p[12] = strlen(o->spn);
    memcpy(p + 13, o->spn, p[12]);
    put64(p + 268, o->wwnn);
    p[276] = strlen(o->snn);
    memcpy(p + 277, o->snn, p[276]);
    put32(p + 556, 1 << 3);             /* class 3 */
    for (int i = 0; i < 8; i++) {
        put32(p + 560 + 4 * i, o->fc4[i]);
    }
}

/*
 * Get a symbolic name, which begins with a byte for its length.  It is ASCII
 * text, and "logins" shows it on a terminal.
 */
static bool copy_symbol(char *dst, const uint8_t *src, size_t left)
{
    size_t n = left ? src[0] : 0;

    if (left < 1 + n) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        dst[i] = src[1 + i] >= ' ' && src[1 + i] <= '~' ? src[1 + i] :
                 src[1 + i] ? '?' : 0;
    }
    dst[n] = 0;
    return true;
}

/*
 * A port is in the database from its login on, with the names that it has
 * logged in with.  RFT_ID only adds the FC-4 types for the queries by type, and
 * so the other ports hear of it when it registers and not at the login.
 */
static void name_server(struct login *l, const uint8_t *ct, size_t len,
                        struct ct_rsp *r)
{
    const uint8_t *arg = ct + FC_CT_HDR_LEN;
    size_t n = len - FC_CT_HDR_LEN;
    uint16_t cmd = get16(ct + 8);
    struct login *o;
    uint32_t fc4[8];

    /* Registrations are only accepted for the port itself */
    if (cmd >> 8 == 2 && cmd != FC_NS_RSNN_NN &&
        (n < 4 || get24(arg + 1) != l->id)) {
        ct_reject(r, FC_FS_RJT_UNABL, FC_FS_EXP_PID);
        return;
    }
    if (n < 4) {
        ct_reject(r, FC_FS_RJT_IUSIZ, 0);
        return;
    }

    switch (cmd) {
    case FC_NS_GA_NXT:
        ns_get_nxt(l, get24(arg + 1), r);
        return;
    case FC_NS_GPN_ID:
    case FC_NS_GNN_ID:
    case FC_NS_GSPN_ID:
    case NS_GFF_ID:
        ns_get_by_id(l, cmd, get24(arg + 1), r);
        return;
    case FC_NS_GID_PN:
        o = n >= 8 ? find_wwpn(get64(arg)) : NULL;
        if (!o || (o != l && !may_talk(l, o))) {
            ct_reject(r, FC_FS_RJT_UNABL, FC_FS_EXP_PNAM);
            return;
        }
        put32(ct_add(r, 4), o->id);
        return;
    case FC_NS_GID_FT:
    case FC_NS_GPN_FT:
    case NS_GNN_FT:
        ns_get_ft(l, cmd, arg[3], r);
        return;
    case FC_NS_RPN_ID:
    case FC_NS_RNN_ID:
        /* Both names are known from the login, and zoning relies on them */
        if (n < 12) {
            break;
        }
        if (get64(arg + 4) != (cmd == FC_NS_RPN_ID ? l->wwpn : l->wwnn)) {
            ct_reject(r, FC_FS_RJT_UNABL, cmd == FC_NS_RPN_ID ?
                      FC_FS_EXP_PNAM : FC_FS_EXP_NNAM);
        }
        return;
    case FC_NS_RFT_ID:
        if (n < 36) {
            break;
        }
        for (int i = 0; i < 8; i++) {
            fc4[i] = get32(arg + 4 + 4 * i);
        }
        if (memcmp(l->fc4, fc4, sizeof(fc4))) {
            memcpy(l->fc4, fc4, sizeof(fc4));
            announce(l);
        }
        return;
    case FC_NS_RFF_ID:
        if (n < 8) {
            break;
        }
        if (arg[7] == FC_TYPE_FCP && l->fcp_feat != (arg[6] & 0xf)) {
            l->fcp_feat = arg[6] & 0xf;
            announce(l);
        }
        return;
    case FC_NS_RSPN_ID:
        if (!copy_symbol(l->spn, arg + 4, n - 4)) {
            break;
        }
        return;
    case FC_NS_RSNN_NN:
        if (n < 8) {
            break;
        }
        if (get64(arg) != l->wwnn) {
            ct_reject(r, FC_FS_RJT_UNABL, FC_FS_EXP_NNAM);
            return;
        }
        if (!copy_symbol(l->snn, arg + 8, n - 8)) {
            break;
        }
        return;
    default:
        ct_reject(r, FC_FS_RJT_UNSUP, 0);
        return;
    }
    ct_reject(r, FC_FS_RJT_IUSIZ, 0);
}

static void service_ct(struct login *l, uint32_t did, const uint8_t *fh,
                       size_t len)
{
    static struct ct_rsp r;
    const uint8_t *ct = fh + FC_FRAME_HEADER_LEN;

    if (fh[0] != FC_RCTL_DD_UNSOL_CTL || len < FC_CT_HDR_LEN) {
        return;
    }
    r.len = FC_CT_HDR_LEN;
    r.reason = r.explan = 0;
    if (did == FC_FID_DIR_SERV && ct[4] == FC_FST_DIR &&
        ct[5] == FC_NS_SUBTYPE) {
        name_server(l, ct, len, &r);
    } else {
        ct_reject(&r, FC_FS_RJT_UNSUP, 0);
    }
    if (verbose) {
        logmsg("CT %04x from %06x: %s %02x/%02x, %zu bytes", get16(ct + 8),
               l->id, r.reason ? "reject" : "accept", r.reason, r.explan,
               r.len);
    }
    memcpy(r.buf, ct, 8);
    memset(r.buf + 8, 0, 8);
    put16(r.buf + 8, r.reason ? FC_FS_RJT : FC_FS_ACC);
    r.buf[13] = r.reason;
    r.buf[14] = r.explan;
    send_seq(l, did, FC_RCTL_DD_SOL_CTL, FC_TYPE_CT, FCTL_RESP,
             get16(fh + 16), next_xid++ & 0x7fff, r.buf,
             r.reason ? FC_CT_HDR_LEN : r.len);
}

/*
 * Forwarding
 */

static void log_els(const struct login *s, const struct login *d,
                    const uint8_t *fh, const char *what)
{
    static const char *const names[256] = FC_ELS_CMDS_INIT;
    uint8_t op = fh[FC_FRAME_HEADER_LEN];

    if (fh[0] == FC_RCTL_ELS_REQ &&
        (verbose || op == ELS_PLOGI || op == ELS_PRLI || op == ELS_LOGO ||
         op == ELS_PRLO)) {
        logmsg("%-6s %06x (%016" PRIx64 ") -> %06x (%016" PRIx64 ")%s",
               names[op] ? names[op] : "ELS", s->id, s->wwpn, d->id, d->wwpn,
               what);
    }
}

static void handle_fcoe(struct fport *p, uint8_t *f, size_t len)
{
    uint8_t *fh = f + ETH_HLEN + FCOE_HLEN;
    struct login *s, *d;
    uint32_t did;
    size_t payload;

    if (len < ETH_HLEN + FCOE_HLEN + FC_FRAME_HEADER_LEN + FCOE_TLEN ||
        memcmp(f, p->mac, 6)) {
        return;
    }
    payload = len - ETH_HLEN - FCOE_HLEN - FC_FRAME_HEADER_LEN - FCOE_TLEN;
    did = get24(fh + 1);
    s = find_id(get24(fh + 5));
    if (!s || s->port != p || memcmp(f + 6, s->vn_mac, 6)) {
        p->dropped++;                   /* not logged in, or a forged name */
        return;
    }

    if (did >= FC_FID_WELL_KNOWN_BASE) {
        if (payload > FC_MAX_PAYLOAD) {
            return;
        }
        if (fh[8] == FC_TYPE_ELS) {
            service_els(s, did, fh, payload);
        } else if (fh[8] == FC_TYPE_CT) {
            service_ct(s, did, fh, payload);
        }
        return;
    }

    d = find_id(did);
    if (!d || !d->port->enabled) {
        p->dropped++;
        return;
    }
    if (!may_talk(s, d)) {
        if (fh[8] == FC_TYPE_ELS && payload) {
            log_els(s, d, fh, " DROPPED by zoning");
        }
        p->dropped++;
        return;
    }
    if (fh[8] == FC_TYPE_ELS && payload) {
        log_els(s, d, fh, "");
    }
    memcpy(f, d->vn_mac, 6);
    memcpy(f + 6, d->port->mac, 6);
    send_raw(d->port, f, len);
}

static void handle_frame(struct fport *p, uint8_t *f, size_t len)
{
    if (len < ETH_HLEN) {
        return;
    }
    if (get16(f + 12) == P_FCOE) {
        handle_fcoe(p, f, len);
    } else if (get16(f + 12) == P_FIP) {
        handle_fip(p, f, len);
    }
}

static void port_input(struct fport *p)
{
    static uint8_t buf[RX_BATCH][MAX_FRAME];
    struct mmsghdr msg[RX_BATCH] = { 0 };
    struct iovec iov[RX_BATCH];
    int n;

    for (int i = 0; i < RX_BATCH; i++) {
        iov[i] = (struct iovec) { buf[i], MAX_FRAME };
        msg[i].msg_hdr.msg_iov = &iov[i];
        msg[i].msg_hdr.msg_iovlen = 1;
    }
    n = recvmmsg(p->fd, msg, RX_BATCH, MSG_DONTWAIT, NULL);
    for (int i = 0; i < n; i++) {
        p->rx++;
        if (!p->enabled || msg[i].msg_hdr.msg_flags & MSG_TRUNC) {
            p->dropped++;
        } else {
            handle_frame(p, buf[i], msg[i].msg_len);
        }
    }
}

/*
 * Control commands
 */

static bool parse_wwn(const char *s, uint64_t *wwn)
{
    int digits = 0;

    *wwn = 0;
    if (s[0] == '0' && s[1] == 'x') {
        s += 2;
    }
    for (; *s; s++) {
        int v;

        if (*s == ':') {
            continue;
        }
        if (sscanf(s, "%1x", (unsigned int *)&v) != 1 || digits++ == 16) {
            return false;
        }
        *wwn = *wwn << 4 | v;
    }
    return digits == 16;
}

static bool parse_num(const char *s, int min, int max, int *num)
{
    char *end;
    long n;

    errno = 0;
    n = strtol(s, &end, 10);
    if (end == s || *end || errno || n < min || n > max) {
        return false;
    }
    *num = n;
    return true;
}

static void show_ports(FILE *out)
{
    fprintf(out, "switch %016" PRIx64 " domain %02x\n", switch_wwn, DOMAIN);
    for (int i = 0; i < num_ports; i++) {
        struct fport *p = &ports[i];
        int n = 0;

        for (int j = 1; j <= MAX_NPIV; j++) {
            n += p->login[j] != NULL;
        }
        fprintf(out, "port %d %-8s %-8s", i, p->ifname,
                !p->enabled ? "disabled" : !p->carrier ? "no-link" :
                p->login[0] ? "online" : "offline");
        if (p->login[0]) {
            fprintf(out, " F-Port %016" PRIx64 " + %d NPIV",
                    p->login[0]->wwpn, n);
        }
        fprintf(out, "  rx %" PRIu64 " tx %" PRIu64 " dropped %" PRIu64 "\n",
                p->rx, p->tx, p->dropped);
    }
}

static void show_logins(FILE *out)
{
    struct login *l;

    fprintf(out, "%-6s %-4s %-5s %-16s %-16s %-9s %-4s %s\n", "ID", "Port",
            "Type", "WWPN", "WWNN", "FC-4", "RSCN", "Symbolic name");
    for_each_login(l) {
        fprintf(out, "%06x %-4d %-5s %016" PRIx64 " %016" PRIx64 " %-9s %-4s "
                "%s\n", l->id, l->port->index, l->npiv ? "NPIV" : "N",
                l->wwpn, l->wwnn, !has_fc4(l, FC_TYPE_FCP) ? "-" :
                (l->fcp_feat & 3) == 3 ? "FCP-IT" : l->fcp_feat & 1 ?
                "FCP-T" : "FCP-I", l->scr ? "yes" : "no", l->spn);
    }
}

static void show_zones(FILE *out)
{
    if (!num_zones) {
        fprintf(out, "no zones, default access: %s\n",
                default_permit ? "permit" : "deny");
    }
    for (int i = 0; i < num_zones; i++) {
        fprintf(out, "zone %s\n", zones[i].name);
        for (int j = 0; j < zones[i].num; j++) {
            struct login *l = find_wwpn(zones[i].member[j]);

            fprintf(out, "  %016" PRIx64, zones[i].member[j]);
            if (l) {
                fprintf(out, " %06x", l->id);
            }
            fputc('\n', out);
        }
    }
}

/* Show everything that commands can change, as commands for -f */
static void show_config(FILE *out)
{
    struct login *l;
    int npiv = 0;

    for_each_login(l) {
        npiv += l->npiv;
    }
    fprintf(out, "# switch %016" PRIx64 " domain %02x with %d ports\n",
            switch_wwn, DOMAIN, num_ports);
    fprintf(out, "# NPIV is %s, virtual ports logged in: %d\n",
            npiv_enabled ? "on" : "off", npiv);
    fprintf(out, "npiv %d\n%s", npiv_limit, npiv_enabled ? "" : "npiv off\n");
    fprintf(out, "zone default %s\n", default_permit ? "permit" : "deny");
    for (int i = 0; i < num_zones; i++) {
        fprintf(out, "zone create %s", zones[i].name);
        for (int j = 0; j < zones[i].num; j++) {
            fprintf(out, " %016" PRIx64, zones[i].member[j]);
        }
        fputc('\n', out);
    }
    for (int i = 0; i < num_ports; i++) {
        if (!ports[i].enabled) {
            fprintf(out, "port %d disable\n", i);
        }
    }
    fprintf(out, "verbose %s\n", verbose ? "on" : "off");
}

static struct zone *find_zone(const char *name)
{
    for (int i = 0; i < num_zones; i++) {
        if (!strcmp(zones[i].name, name)) {
            return &zones[i];
        }
    }
    return NULL;
}

/* Has a change of zone @number opened or closed the way from @a to @b? */
static bool view_changed(const struct login *a, const struct login *b,
                         bool was_open, uint32_t number)
{
    bool before = was_open || (a->was_in && b->was_in) ||
                  share_zone(a, b, number);

    return before != may_talk(a, b);
}

/*
 * Tell all logins which ports they have gained or lost by a change of zone
 * @number.  If more than 255 ports come into question for a login, it gets an
 * RSCN for the whole fabric, and nobody compares them one by one.
 */
static void tell_changes(bool was_open, uint32_t number)
{
    static struct login *list[MAX_LOGINS];
    bool everybody = was_open != open_access();
    int num = 0, moved = 0;
    struct login *l;

    /*
     * Only the members of the zone are of interest, first those that enter or
     * leave it.  The others have a new view of these, but not of each other.
     */
    for_each_login(l) {
        if (everybody || l->was_in != l->is_in) {
            list[num++] = list[moved];
            list[moved++] = l;
        } else if (l->is_in) {
            list[num++] = l;
        }
    }
    for (int i = 0; i < num; i++) {
        int others = i < moved ? num : moved;
        uint32_t ids[256];
        int n = 0;

        for (int j = 0; j < others && others <= 256; j++) {
            if (i != j &&
                view_changed(list[i], list[j], was_open, number)) {
                ids[n++] = list[j]->id;
            }
        }
        send_rscn(list[i], ids, others <= 256 ? n : others);
    }
}

/* Sort the members of @z and remove duplicates */
static void sort_members(struct zone *z)
{
    int num = 0;

    qsort(z->member, z->num, sizeof(*z->member), compare_wwpn);
    for (int i = 0; i < z->num; i++) {
        if (!i || z->member[i] != z->member[i - 1]) {
            z->member[num++] = z->member[i];
        }
    }
    z->num = num;
}

/* Change a zone and notify the ports whose view has changed */
static const char *zone_change(int argc, char **argv)
{
    static uint32_t last_number;
    struct zone *z = find_zone(argv[2]);
    bool create = !strcmp(argv[1], "create");
    bool delete = !strcmp(argv[1], "delete");
    bool add = create || !strcmp(argv[1], "add");
    struct zone given = { 0 }, old, new;
    bool was_open = open_access();
    struct login *l;
    uint64_t wwpn;

    if (create ? z != NULL : !z) {
        return z ? "zone exists" : "no such zone";
    }
    if (create && strlen(argv[2]) >= sizeof(z->name)) {
        return "zone name is longer than 64 characters";
    }
    for (int i = 3; i < argc; i++) {
        if (!parse_wwn(argv[i], &wwpn)) {
            return "bad port name, it must have 16 hexadecimal digits";
        }
    }
    if (create) {
        z = realloc(zones, (num_zones + 1) * sizeof(*z));
        if (!z) {
            return "out of memory";
        }
        zones = z;
        z = &zones[num_zones];          /* does not count yet */
        memset(z, 0, sizeof(*z));
        z->number = ++last_number;
        strcpy(z->name, argv[2]);
    }
    old = new = *z;
    given.member = malloc(argc * sizeof(wwpn));
    new.member = malloc((old.num + argc) * sizeof(wwpn));
    if (!given.member || !new.member) {
        free(given.member);
        free(new.member);
        return "out of memory";
    }

    for (int i = 3; i < argc; i++) {
        parse_wwn(argv[i], &given.member[given.num++]);
    }
    sort_members(&given);
    new.num = 0;
    for (int i = 0; i < old.num && !delete; i++) {
        if (add || !zone_has(&given, old.member[i])) {
            new.member[new.num++] = old.member[i];
        }
    }
    for (int i = 0; i < given.num && add; i++) {
        new.member[new.num++] = given.member[i];
    }
    sort_members(&new);
    free(given.member);

    *z = new;
    if (create) {
        num_zones++;
    } else if (delete) {
        memmove(z, z + 1, (&zones[--num_zones] - z) * sizeof(*z));
    }
    for_each_login(l) {
        l->was_in = zone_has(&old, l->wwpn);
        l->is_in = zone_has(&new, l->wwpn);
        set_zone(l, new.number, l->is_in);
    }
    tell_changes(was_open, new.number);
    free(old.member);
    if (delete) {
        free(new.member);
    }
    return NULL;
}

static const char *zoning(int argc, char **argv)
{
    /* The smallest and the largest number of words for each command */
    static const struct { const char *name; int min, max; } commands[] = {
        { "create", 3, INT_MAX }, { "add", 4, INT_MAX },
        { "remove", 4, INT_MAX }, { "delete", 3, 3 },
    };

    if (argc == 3 && !strcmp(argv[1], "default") &&
        (!strcmp(argv[2], "permit") || !strcmp(argv[2], "deny"))) {
        bool was_open = open_access();
        struct login *l;

        default_permit = !strcmp(argv[2], "permit");
        for_each_login(l) {
            l->was_in = l->is_in = false;
        }
        tell_changes(was_open, 0);
        return NULL;
    }
    for (int i = 0; i < 4; i++) {
        if (!strcmp(argv[1], commands[i].name) && argc >= commands[i].min &&
            argc <= commands[i].max) {
            return zone_change(argc, argv);
        }
    }
    return "usage: zone create NAME [WWPN...] | "
           "zone add|remove NAME WWPN... | zone delete NAME | "
           "zone default permit|deny";
}

static const char *port_command(struct fport *p, const char *what)
{
    if (!strcmp(what, "enable")) {
        logmsg("CONFIG port %d enabled", p->index);
        p->enabled = true;
        fip_advertise(p, all_enodes, 0);
        return NULL;
    }
    if (strcmp(what, "disable") && strcmp(what, "reset")) {
        return "usage: port N enable|disable|reset";
    }
    logmsg("CONFIG port %d %s", p->index, *what == 'd' ? "disabled" : "reset");
    if (p->login[0]) {
        fip_clear(p, p->login[0]->enode_mac);
    }
    if (*what == 'd') {
        p->enabled = false;
    }
    drop_port_logins(p, *what == 'd' ? "port disabled" : "port reset");
    return NULL;
}

/* Run the command in @line and return an error message or NULL */
static const char *command(char *line, FILE *out)
{
    char **argv = calloc(strlen(line) / 2 + 2, sizeof(*argv)), *save;
    const char *err = NULL;
    int argc = 0, num;

    if (!argv) {
        return "out of memory";
    }
    for (char *t = strtok_r(line, " \t\r\n", &save); t && *t != '#';
         t = strtok_r(NULL, " \t\r\n", &save)) {
        argv[argc++] = t;
    }

    if (!argc) {
        /* an empty line or a comment */
    } else if (!strcmp(argv[0], "ports") && argc == 1) {
        show_ports(out);
    } else if (!strcmp(argv[0], "logins") && argc == 1) {
        show_logins(out);
    } else if (!strcmp(argv[0], "zones") && argc == 1) {
        show_zones(out);
    } else if (!strcmp(argv[0], "config") && argc == 1) {
        show_config(out);
    } else if (!strcmp(argv[0], "zone") && argc >= 2) {
        logmsg("CONFIG zone %s %s", argv[1], argc > 2 ? argv[2] : "");
        err = zoning(argc, argv);
    } else if (!strcmp(argv[0], "npiv") && argc == 2) {
        if (!strcmp(argv[1], "on") || !strcmp(argv[1], "off")) {
            npiv_enabled = !strcmp(argv[1], "on");
        } else if (parse_num(argv[1], 0, MAX_NPIV, &num)) {
            npiv_enabled = true;
            npiv_limit = num;
        } else {
            err = "usage: npiv on|off|LIMIT, with a LIMIT from 0 to 255";
        }
    } else if (!strcmp(argv[0], "verbose") && argc == 2 &&
               (!strcmp(argv[1], "on") || !strcmp(argv[1], "off"))) {
        verbose = !strcmp(argv[1], "on");
    } else if (!strcmp(argv[0], "port") && argc == 3) {
        if (parse_num(argv[1], 0, num_ports - 1, &num)) {
            err = port_command(&ports[num], argv[2]);
        } else {
            err = "no such port";
        }
    } else {
        err = "commands: ports, logins, zones, config, zone ..., "
              "port N enable|disable|reset, npiv on|off|LIMIT, "
              "verbose on|off";
    }
    free(argv);
    return err;
}

/*
 * A command ends with a newline or when the client shuts its side down.  All
 * ports wait in the meantime, so give up if the client stops for a second.
 */
static void control_input(int listen_fd)
{
    static char line[MAX_COMMAND];
    struct timeval tv = { .tv_sec = 1 };
    int fd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
    const char *err;
    char *answer = NULL;
    size_t len = 0, size;
    ssize_t n;
    FILE *out;

    if (fd < 0) {
        return;
    }
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    out = open_memstream(&answer, &size);
    if (!out) {
        close(fd);
        return;
    }
    while (len < sizeof(line) - 1 &&
           (n = read(fd, line + len, sizeof(line) - 1 - len)) > 0) {
        len += n;
        if (memchr(line + len - n, '\n', n)) {
            break;
        }
    }
    line[len] = 0;
    err = len == sizeof(line) - 1 ? "command is too long" : command(line, out);
    if (err) {
        fprintf(out, "error: %s\n", err);
    }
    if (!fclose(out) && write(fd, answer, size) < (ssize_t)size) {
        logmsg("WARNING a client did not read the answer to its command");
    }
    free(answer);
    close(fd);
}

static int connect_control(const char *path)
{
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);

    if (strlen(path) >= sizeof(sa.sun_path)) {
        fprintf(stderr, "%s: socket path is too long\n", path);
        exit(1);
    }
    strcpy(sa.sun_path, path);
    if (fd >= 0 && connect(fd, (void *)&sa, sizeof(sa))) {
        int err = errno;

        close(fd);
        errno = err;
        return -1;
    }
    return fd;
}

/* fcswitch -c COMMAND: talk to a running switch */
static int client(const char *path, int argc, char **argv)
{
    int fd = connect_control(path);
    char buf[4096];
    FILE *dst = NULL;
    ssize_t n;

    if (fd < 0) {
        perror(path);
        return 1;
    }
    for (int i = 0; i < argc; i++) {
        dprintf(fd, "%s%s", argv[i], i < argc - 1 ? " " : "");
    }
    shutdown(fd, SHUT_WR);
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        if (!dst) {
            dst = n > 6 && !memcmp(buf, "error:", 6) ? stderr : stdout;
        }
        fwrite(buf, 1, n, dst);
    }
    return n < 0 || dst == stderr;
}

/*
 * Setup
 */

/* Attach the socket of @p to its interface, which may be a new one by now */
static bool bind_port(struct fport *p)
{
    struct sockaddr_ll sa = {
        .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL),
    };
    struct packet_mreq mr = { .mr_type = PACKET_MR_PROMISC };
    struct ifreq ifr = { 0 };
    int ifindex;

    strcpy(ifr.ifr_name, p->ifname);
    if (ioctl(p->fd, SIOCGIFINDEX, &ifr)) {
        return false;
    }
    ifindex = ifr.ifr_ifindex;
    if (ioctl(p->fd, SIOCGIFHWADDR, &ifr)) {
        return false;
    }
    memcpy(p->mac, ifr.ifr_hwaddr.sa_data, 6);
    sa.sll_ifindex = mr.mr_ifindex = ifindex;
    if (setsockopt(p->fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr,
                   sizeof(mr)) ||
        bind(p->fd, (void *)&sa, sizeof(sa))) {
        return false;
    }
    p->ifindex = ifindex;
    if (!ioctl(p->fd, SIOCGIFMTU, &ifr) &&
        ifr.ifr_mtu < (int)FC_MAX_FRAME + FCOE_HLEN + FCOE_TLEN) {
        logmsg("WARNING port %d: the MTU of %s is %d, full FC frames need %d",
               p->index, p->ifname, ifr.ifr_mtu,
               (int)FC_MAX_FRAME + FCOE_HLEN + FCOE_TLEN);
    }
    return true;
}

static void open_port(const char *ifname)
{
    struct fport *p = &ports[num_ports];
    int bufsize = 64 << 20;
    int on = 1;

    if (num_ports == MAX_PORTS) {
        fprintf(stderr, "no more than %d ports are possible\n", MAX_PORTS);
        exit(1);
    }
    for (int i = 0; i < num_ports; i++) {
        if (!strcmp(ports[i].ifname, ifname)) {
            fprintf(stderr, "%s: interface is given twice\n", ifname);
            exit(1);
        }
    }
    if (strlen(ifname) >= IFNAMSIZ) {
        fprintf(stderr, "%s: interface name is too long\n", ifname);
        exit(1);
    }
    strcpy(p->ifname, ifname);
    p->index = num_ports++;
    p->fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (p->fd < 0) {
        die("packet socket");
    }
    if (setsockopt(p->fd, SOL_SOCKET, SO_RCVBUFFORCE, &bufsize,
                   sizeof(bufsize)) ||
        setsockopt(p->fd, SOL_SOCKET, SO_SNDBUFFORCE, &bufsize,
                   sizeof(bufsize)) ||
        setsockopt(p->fd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &on,
                   sizeof(on)) || !bind_port(p)) {
        die(ifname);
    }
    p->enabled = true;
}

static void check_link(struct fport *p)
{
    struct ifreq ifr = { 0 };
    bool carrier;

    strcpy(ifr.ifr_name, p->ifname);
    carrier = !ioctl(p->fd, SIOCGIFINDEX, &ifr) &&
              (ifr.ifr_ifindex == p->ifindex || bind_port(p)) &&
              !ioctl(p->fd, SIOCGIFFLAGS, &ifr) &&
              (ifr.ifr_flags & (IFF_UP | IFF_RUNNING)) ==
              (IFF_UP | IFF_RUNNING);
    if (carrier != p->carrier) {
        p->carrier = carrier;
        logmsg("LINK   port %d %s", p->index, carrier ? "up" : "down");
        if (!carrier) {
            drop_port_logins(p, "link down");
        }
    }
    if (p->login[0] && now_ms() - p->last_ka > fka_ms * 5ull / 2) {
        fip_clear(p, p->login[0]->enode_mac);
        drop_port_logins(p, "no keep-alive");
    }
}

static int open_control(const char *path)
{
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    int fd = connect_control(path);
    struct stat st;

    if (fd >= 0) {
        fprintf(stderr, "%s: another switch is running\n", path);
        exit(1);
    }
    /* Remove the socket of a switch that was killed, but no other file */
    if (!lstat(path, &st) && S_ISSOCK(st.st_mode)) {
        unlink(path);
    }
    strcpy(sa.sun_path, path);
    umask(077);
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || bind(fd, (void *)&sa, sizeof(sa)) || listen(fd, 8)) {
        die(path);
    }
    return fd;
}

static void read_config(const char *path)
{
    FILE *f = fopen(path, "r");
    char *line = NULL;
    size_t size = 0;

    if (!f) {
        die(path);
    }
    for (int i = 1; getline(&line, &size, f) >= 0; i++) {
        const char *err = command(line, stdout);

        if (err) {
            fprintf(stderr, "%s:%d: %s\n", path, i, err);
            exit(1);
        }
    }
    free(line);
    fclose(f);
}

static void usage(FILE *out, const char *name)
{
    fprintf(out, "usage: %s [-v] [-s SOCKET] [-f CONFIG] [-k MS] "
            "[-w WWN] INTERFACE...\n       %s [-s SOCKET] -c COMMAND\n",
            name, name);
}

static void on_signal(int sig)
{
    stop = sig;
}

int main(int argc, char **argv)
{
    const char *path = "/run/fcswitch.sock";
    const char *config = NULL;
    struct itimerspec tick = {
        .it_interval.tv_nsec = 100000000, .it_value.tv_nsec = 1,
    };
    uint64_t next_adv = 0;
    int ctl, timer, ep, opt;

    while ((opt = getopt(argc, argv, "+s:f:k:w:vch")) != -1) {
        switch (opt) {
        case 's':
            path = optarg;
            break;
        case 'f':
            config = optarg;
            break;
        case 'k':
            if (!parse_num(optarg, 500, INT_MAX, &fka_ms)) {
                fprintf(stderr, "the interval must be at least 500 ms\n");
                return 1;
            }
            break;
        case 'w':
            if (!parse_wwn(optarg, &switch_wwn)) {
                fprintf(stderr, "bad switch name\n");
                return 1;
            }
            break;
        case 'v':
            verbose = true;
            break;
        case 'c':
            if (optind == argc) {
                usage(stderr, argv[0]);
                return 1;
            }
            return client(path, argc - optind, argv + optind);
        case 'h':
            usage(stdout, argv[0]);
            return 0;
        default:
            usage(stderr, argv[0]);
            return 1;
        }
    }
    if (optind == argc) {
        usage(stderr, argv[0]);
        return 1;
    }

    setvbuf(stdout, NULL, _IOLBF, 0);
    while (optind < argc) {
        open_port(argv[optind++]);
    }
    if (config) {
        read_config(config);
    }

    ctl = open_control(path);
    timer = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    ep = epoll_create1(EPOLL_CLOEXEC);
    timerfd_settime(timer, 0, &tick, NULL);
    for (int i = 0; i < num_ports + 2; i++) {
        struct epoll_event ev = { .events = EPOLLIN, .data.u32 = i };

        epoll_ctl(ep, EPOLL_CTL_ADD, i < num_ports ? ports[i].fd :
                  i == num_ports ? ctl : timer, &ev);
    }
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    if (signal(SIGHUP, on_signal) == SIG_IGN) {
        signal(SIGHUP, SIG_IGN);        /* started with nohup */
    }
    signal(SIGPIPE, SIG_IGN);

    while (!stop) {
        struct epoll_event ev[MAX_PORTS + 2];
        int n = epoll_wait(ep, ev, MAX_PORTS + 2, -1);

        for (int i = 0; i < n; i++) {
            int src = ev[i].data.u32;
            uint64_t ticks;

            if (src < num_ports) {
                port_input(&ports[src]);
            } else if (src == num_ports) {
                control_input(ctl);
            } else if (read(timer, &ticks, sizeof(ticks)) > 0) {
                bool adv = now_ms() >= next_adv;

                for (int j = 0; j < num_ports; j++) {
                    check_link(&ports[j]);
                    if (adv && ports[j].enabled && ports[j].carrier) {
                        fip_advertise(&ports[j], all_enodes, 0);
                    }
                }
                if (adv) {
                    next_adv = now_ms() + fka_ms;
                }
            }
        }
    }

    for (int i = 0; i < num_ports; i++) {
        if (ports[i].login[0]) {
            fip_clear(&ports[i], ports[i].login[0]->enode_mac);
        }
    }
    unlink(path);
    return 0;
}
