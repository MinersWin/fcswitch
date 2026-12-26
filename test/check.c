/*
 * Checks of fcswitch that need neither privileges nor a kernel with FCoE
 *
 * The switch is included as source, and this program plays the hosts.  What
 * the switch sends ends up in a queue for each port, and it gets its input
 * by function calls or from a socket pair instead of a network interface.
 *
 * usage: check [ROUNDS [SEED]]   rounds and seed of the malformed frames
 *
 * Copyright (c) 2026 Moritz Mantel
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#define _GNU_SOURCE
#include <sys/socket.h>
#include <sys/wait.h>

static ssize_t wire_send(int fd, const void *buf, size_t len, int flags);

#define main fcswitch_main
#define send wire_send
#include "../fcswitch.c"
#undef main
#undef send

#define PORTS       3
#define SVC_FRAME   (ETH_HLEN + FCOE_HLEN + FC_FRAME_HEADER_LEN)

struct host {
    int port;
    uint64_t wwpn;
    uint8_t mac[6], vn_mac[6];
    uint32_t id;
};

struct frame {
    struct frame *next;
    size_t len;
    uint8_t data[];
};

static int wire[PORTS];
static bool full[PORTS];                /* no room for more frames */
static struct frame *queue[PORTS], **tail[PORTS];
static int failed, passed;

static void check(bool ok, const char *fmt, ...)
{
    va_list ap;

    ok ? passed++ : failed++;
    if (!ok) {
        fputs("FAIL ", stderr);
        va_start(ap, fmt);
        vfprintf(stderr, fmt, ap);
        va_end(ap);
        fputc('\n', stderr);
    }
}

/*
 * Frames
 */

static ssize_t wire_send(int fd, const void *buf, size_t len, int flags)
{
    struct frame *f;
    int port = 0;

    while (ports[port].fd != fd) {
        port++;
    }
    check(flags & MSG_DONTWAIT, "the switch would wait for port %d", port);
    if (full[port]) {
        errno = EAGAIN;
        return -1;
    }
    f = malloc(sizeof(*f) + len);
    f->next = NULL;
    f->len = len;
    memcpy(f->data, buf, len);
    *tail[port] = f;
    tail[port] = &f->next;
    return len;
}

/* Hand over a copy of the exact size, so that ASan sees every overrun */
static void feed(int port, const uint8_t *f, size_t len)
{
    uint8_t *copy = malloc(len ? len : 1);

    memcpy(copy, f, len);
    handle_frame(&ports[port], copy, len);
    free(copy);
}

static size_t receive(int port, uint8_t *f)
{
    struct frame *q = queue[port];
    size_t len;

    if (!q) {
        return 0;
    }
    len = q->len;
    check(len <= MAX_FRAME, "the switch sends a frame of %zu bytes", len);
    memcpy(f, q->data, len);
    queue[port] = q->next;
    if (!q->next) {
        tail[port] = &queue[port];
    }
    free(q);
    return len;
}

static int drain(int port)
{
    uint8_t f[MAX_FRAME];
    int n = 0;

    while (receive(port, f)) {
        n++;
    }
    return n;
}

static void drain_all(void)
{
    for (int i = 0; i < PORTS; i++) {
        drain(i);
    }
}

static size_t make_fcoe(uint8_t *f, const struct host *h, uint32_t did,
                        uint8_t r_ctl, uint8_t type, const void *data,
                        size_t len)
{
    memset(f, 0, SVC_FRAME + len + FCOE_TLEN);
    memcpy(f, ports[h->port].mac, 6);
    memcpy(f + 6, h->vn_mac, 6);
    put16(f + 12, P_FCOE);
    fill_fh(f + ETH_HLEN + FCOE_HLEN, r_ctl, did, h->id, type, FCTL_REQ, 1, 0,
            0x1234, FC_XID_UNKNOWN);
    memcpy(f + SVC_FRAME, data, len);
    return SVC_FRAME + len + FCOE_TLEN;
}

static size_t make_fip(uint8_t *f, const struct host *h, uint16_t op,
                       uint8_t sub, const uint8_t *desc, size_t len)
{
    memset(f, 0, ETH_HLEN + FIP_HLEN);
    fip_start(f, ports[h->port].mac, h->mac, op, sub, FIP_FL_FPMA);
    put16(f + 20, len / 4);
    memcpy(f + ETH_HLEN + FIP_HLEN, desc, len);
    return ETH_HLEN + FIP_HLEN + len;
}

static size_t make_login(uint8_t *f, const struct host *h, bool npiv)
{
    uint8_t d[4 + FC_FRAME_HEADER_LEN + sizeof(struct fc_els_flogi) + 8] = {
        npiv ? FIP_DT_FDISC : FIP_DT_FLOGI, 36,
    };
    uint8_t *els = d + 4 + FC_FRAME_HEADER_LEN;

    fill_fh(d + 4, FC_RCTL_ELS_REQ, FC_FID_FLOGI, 0, FC_TYPE_ELS, FCTL_REQ, 1,
            0, 0x77, FC_XID_UNKNOWN);
    els[0] = npiv ? ELS_FDISC : ELS_FLOGI;
    put16(els + 10, 2048);
    put64(els + 20, h->wwpn);
    put64(els + 28, h->wwpn ^ 3ull << 60);
    fip_mac(d + 144, (uint8_t [6]) { 0 });
    return make_fip(f, h, FIP_OP_LS, FIP_SC_REQ, d, sizeof(d));
}

/* Log in with FLOGI or FDISC; the ID is 0 if the switch refuses */
static bool login(struct host *h, bool npiv)
{
    uint8_t f[MAX_FRAME];
    const uint8_t *d = f + ETH_HLEN + FIP_HLEN;
    const uint8_t *els = d + 4 + FC_FRAME_HEADER_LEN;

    drain(h->port);
    feed(h->port, f, make_login(f, h, npiv));
    h->id = 0;
    while (receive(h->port, f)) {
        if (get16(f + 12) == P_FIP && get16(f + 16) == FIP_OP_LS) {
            check(!memcmp(f, h->mac, 6) && get16(d + 4 + 16) == 0x77,
                  "the answer to a login goes to the wrong exchange");
            if (els[0] == ELS_LS_ACC) {
                h->id = get24(d + 5);
                memcpy(h->vn_mac, d + d[1] * 4 + 2, 6);
            }
        }
    }
    return h->id;
}

/* Log out with FIP */
static void logout(const struct host *h)
{
    uint8_t logo[4 + FC_FRAME_HEADER_LEN + 16] = { FIP_DT_LOGO, 11 };
    uint8_t f[MAX_FRAME];

    fill_fh(logo + 4, FC_RCTL_ELS_REQ, FC_FID_FLOGI, h->id, FC_TYPE_ELS,
            FCTL_REQ, 1, 0, 1, FC_XID_UNKNOWN);
    logo[4 + FC_FRAME_HEADER_LEN] = ELS_LOGO;
    feed(h->port, f, make_fip(f, h, FIP_OP_LS, FIP_SC_REQ, logo,
                              sizeof(logo)));
}

/*
 * Receive a sequence with @r_ctl for @h, without its header.  Frames of other
 * sequences in between are dropped.  Returns the length or -1.
 */
static ssize_t receive_seq(const struct host *h, uint8_t r_ctl, uint8_t *data,
                           size_t size)
{
    uint8_t f[MAX_FRAME];
    uint16_t cnt = 0;
    size_t pos = 0, len;

    while ((len = receive(h->port, f))) {
        const uint8_t *fh = f + ETH_HLEN + FCOE_HLEN;
        const uint8_t *end = f + len - FCOE_TLEN;
        uint32_t crc, ctl = get24(fh + 9);
        size_t n;

        if (get16(f + 12) != P_FCOE || fh[0] != r_ctl ||
            get24(fh + 1) != h->id) {
            continue;
        }
        crc = crc32(fh, end - fh);
        check(end[0] == (crc & 0xff) && end[1] == (crc >> 8 & 0xff) &&
              end[2] == (crc >> 16 & 0xff) && end[3] == crc >> 24,
              "bad CRC in a frame of the switch");
        check(get16(fh + 14) == cnt++, "bad sequence count");
        check(!memcmp(f, h->vn_mac, 6), "bad destination address");
        n = end - fh - FC_FRAME_HEADER_LEN - FC_FC_FILL(ctl);
        if (pos + n > size) {
            return -1;
        }
        memcpy(data + pos, fh + FC_FRAME_HEADER_LEN, n);
        pos += n;
        if (ctl & FC_FC_END_SEQ) {
            return pos;
        }
    }
    return -1;
}

static void send_els(const struct host *h, uint32_t did, const void *els,
                     size_t len)
{
    uint8_t f[MAX_FRAME];

    feed(h->port, f, make_fcoe(f, h, did, FC_RCTL_ELS_REQ, FC_TYPE_ELS, els,
                               len));
}

/* Ask the name server; returns the length of the answer or -1 if rejected */
static ssize_t ask(const struct host *h, uint16_t cmd, const void *arg,
                   size_t len, uint8_t *rsp, size_t size)
{
    static uint8_t ct[MAX_CT_RSP];
    uint8_t f[MAX_FRAME], req[FC_CT_HDR_LEN + 512] = { 1 };
    ssize_t n;

    drain(h->port);
    req[4] = FC_FST_DIR;
    req[5] = FC_NS_SUBTYPE;
    put16(req + 8, cmd);
    memcpy(req + FC_CT_HDR_LEN, arg, len);
    feed(h->port, f, make_fcoe(f, h, FC_FID_DIR_SERV, FC_RCTL_DD_UNSOL_CTL,
                               FC_TYPE_CT, req, FC_CT_HDR_LEN + len));
    n = receive_seq(h, FC_RCTL_DD_SOL_CTL, ct, sizeof(ct));
    check(n >= FC_CT_HDR_LEN, "no answer to name server query %04x", cmd);
    if (n < FC_CT_HDR_LEN || get16(ct + 8) != FC_FS_ACC) {
        return -1;
    }
    n -= FC_CT_HDR_LEN;
    memcpy(rsp, ct + FC_CT_HDR_LEN, (size_t)n < size ? (size_t)n : size);
    return n;
}

/* Register as an FCP port and for RSCNs */
static void enroll(const struct host *h, uint8_t feature)
{
    const uint8_t scr[8] = { ELS_SCR, [7] = ELS_SCRF_FULL };
    uint8_t rft[36] = { 0 }, rff[8] = { 0 }, rsp[8];

    put24(rft + 1, h->id);
    put32(rft + 4, 1 << FC_TYPE_FCP);
    put24(rff + 1, h->id);
    rff[6] = feature;
    rff[7] = FC_TYPE_FCP;
    check(ask(h, FC_NS_RFT_ID, rft, 36, rsp, 8) == 0, "RFT_ID fails");
    check(ask(h, FC_NS_RFF_ID, rff, 8, rsp, 8) == 0, "RFF_ID fails");
    send_els(h, FC_FID_FCTRL, scr, sizeof(scr));
    check(receive_seq(h, FC_RCTL_ELS_REP, rsp, 8) == 4 && rsp[0] == ELS_LS_ACC,
          "SCR fails");
}

/* Is there an RSCN for @h that names @id? */
static bool got_rscn(const struct host *h, uint32_t id)
{
    uint8_t rscn[1024];
    bool found = false;
    ssize_t n;

    while ((n = receive_seq(h, FC_RCTL_ELS_REQ, rscn, sizeof(rscn))) > 0) {
        check(rscn[0] == ELS_RSCN && get16(rscn + 2) == n, "bad RSCN");
        for (int i = 4; i < n; i += 4) {
            found |= get24(rscn + i + 1) == id;
        }
    }
    return found;
}

/* Does a command frame from @a reach @b? */
static bool reaches(const struct host *a, const struct host *b)
{
    uint8_t f[MAX_FRAME], data[32] = "0123456789abcdefghijklmnopqrstu";
    size_t len;

    drain(b->port);
    len = make_fcoe(f, a, b->id, FC_RCTL_DD_UNSOL_CMD, FC_TYPE_FCP, data, 32);
    feed(a->port, f, len);
    if (receive(b->port, f) != len) {
        return false;
    }
    check(!memcmp(f, b->vn_mac, 6) && !memcmp(f + 6, ports[b->port].mac, 6) &&
          !memcmp(f + SVC_FRAME, data, 32), "a frame changes on its way");
    return true;
}

static const char *run(const char *fmt, ...)
{
    static char line[4096];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    return command(line, stdout);
}

/*
 * The checks
 */

static struct host initiator = { 0, 0x2000020000000000, { 2, 0, 0, 0, 0, 0 },
                                 { 0 }, 0 };
static struct host target = { 1, 0x2000020000000001, { 2, 0, 0, 0, 0, 1 },
                              { 0 }, 0 };
static struct host vport = { 0, 0x2100020000000000, { 2, 0, 0, 0, 0, 0 },
                             { 0 }, 0 };

static void test_discovery(void)
{
    uint8_t f[MAX_FRAME], sol[24] = { FIP_DT_MAC, 2 };
    size_t len;

    sol[8] = FIP_DT_NAME;
    sol[9] = 3;
    sol[20] = FIP_DT_FCOE_SIZE;
    sol[21] = 1;
    put16(sol + 22, 2158);
    feed(0, f, make_fip(f, &initiator, FIP_OP_DISC, FIP_SC_SOL, sol, 24));
    len = receive(0, f);
    check(len == ETH_HLEN + 2158 && get16(f + 16) == FIP_OP_DISC &&
          f[19] == FIP_SC_ADV && get16(f + 22) & FIP_FL_SOL,
          "the answer to a solicitation does not have the full size");
}

static void test_login(void)
{
    struct host twin = { 2, 0x2000020000000001, { 2, 0, 0, 0, 0, 2 }, { 0 },
                         0 };
    struct host vport2 = vport;

    check(!login(&vport, true), "FDISC works without FLOGI");
    check(login(&initiator, false) && initiator.id == 0x0a0100, "FLOGI");
    check(login(&target, false) && target.id == 0x0a0200, "second FLOGI");
    check(!login(&twin, false), "two ports have the same name");
    check(login(&vport, true) && vport.id == 0x0a0101, "FDISC");
    check(login(&vport, true) && vport.id == 0x0a0101, "FDISC again");

    vport2.wwpn++;
    run("npiv 1");
    check(!login(&vport2, true), "NPIV limit has no effect");
    run("npiv off");
    check(!login(&vport2, true), "FDISC works without NPIV");
    run("npiv on");
    check(!login(&vport2, true), "\"npiv on\" removes the limit");
    run("npiv 255");
    check(login(&vport2, true) && vport2.id == 0x0a0102, "second FDISC");

    logout(&vport2);
    check(!find_wwpn(vport2.wwpn) && find_wwpn(vport.wwpn),
          "LOGO of one virtual port");
    check(login(&initiator, false) && !find_wwpn(vport.wwpn),
          "virtual ports outlive a new FLOGI");
    check(login(&vport, true), "FDISC after a new FLOGI");
}

/* A virtual port keeps its ID, and a free one is not used again at once */
static void test_ids(void)
{
    struct host h[3] = { vport, vport, vport }, other = vport;
    uint32_t id[3];

    check(login(&initiator, false), "FLOGI for virtual ports");
    for (int i = 0; i < 3; i++) {
        h[i].wwpn = 0x2100030000000000 + i;
        check(login(&h[i], true), "virtual port %d", i);
        id[i] = h[i].id;
    }
    logout(&h[0]);
    check(login(&h[2], true) && h[2].id == id[2],
          "a repeated FDISC gets %06x instead of %06x", h[2].id, id[2]);
    for (int i = 0; i < MAX_NPIV - 3; i++) {
        other.wwpn = 0x2100040000000000 + i;
        check(login(&other, true) && other.id != id[0],
              "login %d gets an ID that has just become free", i);
        logout(&other);
    }
    check(login(&h[0], true) && h[0].id == id[0],
          "a new login gets %06x instead of %06x", h[0].id, id[0]);
    login(&initiator, false);
    for (int i = 2; i >= 0; i--) {
        check(login(&h[i], true) && h[i].id == id[i],
              "after FLOGI, port %d gets %06x instead of %06x", i, h[i].id,
              id[i]);
    }

    /* If all have been used, take the one that is free for the longest time */
    logout(&h[1]);
    for (int i = 0; i < MAX_NPIV - 2; i++) {
        other.wwpn = 0x2100050000000000 + i;
        check(login(&other, true), "login %d", i);
        logout(&other);
        check((other.id == id[1]) == (i == MAX_NPIV - 3),
              "login %d gets %06x", i, other.id);
    }
    login(&initiator, false);
    check(login(&vport, true), "FDISC after a new FLOGI");
    drain_all();
}

/* Send a PLOGI and return the answer, or 0 without one */
static int plogi(const struct host *h, uint32_t did, size_t len)
{
    uint8_t els[sizeof(struct fc_els_flogi)] = { ELS_PLOGI }, rsp[256];

    drain(h->port);
    send_els(h, did, els, len);
    return receive_seq(h, FC_RCTL_ELS_REP, rsp, sizeof(rsp)) >= 4 ? rsp[0] : 0;
}

static void test_services(void)
{
    uint8_t f[MAX_FRAME], ct[FC_CT_HDR_LEN + 64] = { 1 };

    for (uint32_t did = FC_FID_WELL_KNOWN_BASE; did <= 0xffffff; did++) {
        bool ok = did == FC_FID_DIR_SERV || did == FC_FID_FCTRL ||
                  did == FC_FID_MGMT_SERV;

        check(plogi(&initiator, did, 116) == (ok ? ELS_LS_ACC : ELS_LS_RJT),
              "PLOGI to %06x", did);
        check(plogi(&initiator, did, 112) == ELS_LS_RJT &&
              plogi(&initiator, did, 4) == ELS_LS_RJT,
              "short PLOGI to %06x", did);
    }

    /* Linux registers some adapters here and wants to hear at least a no */
    ct[4] = FC_FST_MGMT;
    ct[5] = 0x10;                       /* FDMI */
    put16(ct + 8, 0x0200);              /* RHBA */
    feed(0, f, make_fcoe(f, &initiator, FC_FID_MGMT_SERV,
                         FC_RCTL_DD_UNSOL_CTL, FC_TYPE_CT, ct, sizeof(ct)));
    check(receive_seq(&initiator, FC_RCTL_DD_SOL_CTL, ct, sizeof(ct)) ==
          FC_CT_HDR_LEN && get16(ct + 8) == FC_FS_RJT && ct[4] == FC_FST_MGMT,
          "the management server does not reject a request");
}

static void test_name_server(void)
{
    static uint8_t rsp[16 * 300];
    const uint8_t fcp[4] = { 0, 0, 0, FC_TYPE_FCP };
    uint8_t name[4 + 20] = { 0 }, id[4] = { 0 }, rft[36] = { 0 };
    struct host many = vport;
    ssize_t n;

    enroll(&initiator, 2);
    enroll(&vport, 2);

    /* The target is known from its login, except for its FC-4 types */
    put24(id + 1, target.id);
    check(ask(&vport, FC_NS_GPN_ID, id, 4, rsp, sizeof(rsp)) == 8 &&
          get64(rsp) == target.wwpn &&
          ask(&vport, FC_NS_GNN_ID, id, 4, rsp, sizeof(rsp)) == 8 &&
          get64(rsp) == (target.wwpn ^ 3ull << 60), "name of an N_Port_ID");
    put64(name, target.wwpn);
    check(ask(&vport, FC_NS_GID_PN, name, 8, rsp, sizeof(rsp)) == 4 &&
          get24(rsp + 1) == target.id, "N_Port_ID of a name");
    put24(id + 1, vport.id);
    check(ask(&vport, FC_NS_GA_NXT, id, 4, rsp, sizeof(rsp)) == 636 &&
          get24(rsp + 1) == target.id && !get64(rsp + 560), "next port");
    check(ask(&vport, FC_NS_GPN_FT, fcp, 4, rsp, sizeof(rsp)) == 32,
          "GPN_FT returns a port without types");
    drain_all();
    check(!run("port 1 reset") && got_rscn(&initiator, target.id),
          "no RSCN for the logout of a port without types");
    login(&target, false);
    enroll(&target, 1);

    /* Registered names must be those of the login */
    put24(name + 1, target.id);
    for (int i = 0; i < 2; i++) {
        put64(name + 4, target.wwpn + i);
        check(ask(&target, FC_NS_RPN_ID, name, 12, rsp, 8) == (i ? -1 : 0),
              "RPN_ID %d", i);
        put64(name + 4, (target.wwpn ^ 3ull << 60) + i);
        check(ask(&target, FC_NS_RNN_ID, name, 12, rsp, 8) == (i ? -1 : 0),
              "RNN_ID %d", i);
        memcpy(name + 12, "\4disk", 5);
        check(ask(&target, FC_NS_RSNN_NN, name + 4, 13, rsp, 8) ==
              (i ? -1 : 0), "RSNN_NN %d", i);
    }
    check(ask(&target, FC_NS_RPN_ID, name, 8, rsp, 8) == -1, "short RPN_ID");

    n = ask(&vport, FC_NS_GPN_FT, fcp, 4, rsp, sizeof(rsp));
    check(n == 48, "GPN_FT returns %zd bytes", n);
    put24(id + 1, target.id);
    check(ask(&vport, FC_NS_GPN_ID, id, 4, rsp, sizeof(rsp)) == 8 &&
          get64(rsp) == target.wwpn, "GPN_ID");
    put64(name, target.wwpn);
    check(ask(&vport, FC_NS_GID_PN, name, 8, rsp, sizeof(rsp)) == 4 &&
          get24(rsp + 1) == target.id, "GID_PN");
    check(ask(&vport, NS_GFF_ID, id, 4, rsp, sizeof(rsp)) == 128 &&
          rsp[7] == 1, "GFF_ID");
    check(ask(&vport, FC_NS_GA_NXT, id, 4, rsp, sizeof(rsp)) == 636 &&
          get24(rsp + 1) == initiator.id, "GA_NXT");

    /* All changes of the FC-4 types and features are announced, once each */
    put24(rft + 1, target.id);
    for (int i = 0; i < 8; i++) {
        put32(rft + 4, i / 2 == 2 ? 0 : 1 << FC_TYPE_FCP);
        put32(rft + 8, i / 2 == 0 ? 1 << (FC_TYPE_NVME - 32) : 0);
        drain_all();
        check(ask(&target, FC_NS_RFT_ID, rft, 36, rsp, 8) == 0 &&
              got_rscn(&vport, target.id) == !(i & 1),
              "RSCN for change %d of the FC-4 types", i);
    }

    /* The name must not be able to control the terminal of the reader */
    memset(name, 0, sizeof(name));
    put24(name + 1, target.id);
    name[4] = 12;
    memcpy(name + 5, "disk\x1b[2J\xff ok", 12);
    ask(&target, FC_NS_RSPN_ID, name, 17, rsp, sizeof(rsp));
    check(!strcmp(find_id(target.id)->spn, "disk?[2J? ok"), "RSPN_ID: %s",
          find_id(target.id)->spn);
    check(ask(&target, FC_NS_RSPN_ID, name, 4, rsp, sizeof(rsp)) == -1 &&
          ask(&target, FC_NS_RSPN_ID, name, 16, rsp, sizeof(rsp)) == -1 &&
          !strcmp(find_id(target.id)->spn, "disk?[2J? ok"),
          "short RSPN_ID: %s", find_id(target.id)->spn);
    check(ask(&vport, FC_NS_RSPN_ID, name, 17, rsp, sizeof(rsp)) == -1,
          "a port can rename another one");

    /* An answer that needs several frames */
    for (int i = 1; i < MAX_NPIV; i++) {
        many.wwpn++;
        check(login(&many, true), "FDISC number %d", i + 1);
        put24(rft + 1, many.id);
        ask(&many, FC_NS_RFT_ID, rft, 36, rsp, 8);
        drain_all();
    }
    many.wwpn++;
    check(!login(&many, true), "more than %d virtual ports", MAX_NPIV);
    n = ask(&target, FC_NS_GPN_FT, fcp, 4, rsp, sizeof(rsp));
    check(n == 16 * (MAX_NPIV + 2), "long GPN_FT returns %zd bytes", n);
    for (int i = 0; i < n / 16; i++) {
        check((rsp[i * 16] == FC_NS_FID_LAST) == (i == n / 16 - 1),
              "end mark in entry %d", i);
        check(find_id(get24(rsp + i * 16 + 1))->wwpn == get64(rsp + i * 16 + 8),
              "entry %d", i);
    }
    login(&initiator, false);
    login(&vport, true);
    enroll(&initiator, 2);
    enroll(&vport, 2);
    drain_all();
}

static void test_zoning(void)
{
    const uint8_t fcp[4] = { 0, 0, 0, FC_TYPE_FCP };
    struct host forged = vport;
    uint8_t rsp[64];

    check(reaches(&vport, &target) && reaches(&target, &vport) &&
          reaches(&vport, &initiator), "default access");
    forged.vn_mac[5]++;
    check(!reaches(&forged, &target), "a forged source gets through");

    drain_all();
    check(!run("zone default deny") && !reaches(&vport, &target),
          "default deny");
    check(!run("zone default permit") && reaches(&vport, &target),
          "default permit");
    check(run("zone default prmit") && default_permit, "a typo changes the "
          "default access");
    drain_all();

    check(!run("zone create a %016" PRIx64 " 20:00:02:00:00:00:00:01",
               vport.wwpn), "zone create");
    check(got_rscn(&initiator, target.id), "no RSCN for a zone change");
    check(reaches(&vport, &target) && reaches(&target, &vport) &&
          !reaches(&initiator, &target) && !reaches(&target, &initiator),
          "zoning");
    check(ask(&initiator, FC_NS_GPN_FT, fcp, 4, rsp, 64) == 16 &&
          ask(&vport, FC_NS_GPN_FT, fcp, 4, rsp, 64) == 32,
          "the name server ignores the zoning");
    check(run("zone create a") && run("zone add b 2000020000000001") &&
          run("zone delete b") && run("zone add a 123") && num_zones == 1 &&
          zones[0].num == 2, "bad zone commands");
    check(run("zone add a") && run("zone remove a") &&
          run("zone delete a junk") && run("zone default permit junk") &&
          run("zone create") && num_zones == 1 && zones[0].num == 2,
          "zone commands with too few or too many words");
    check(!run("zone create empty") && !run("zone delete empty"),
          "zone without members");
    check(run("zone create %065d", 0) && !run("zone create %064d", 0) &&
          !run("zone delete %064d", 0), "length of a zone name");
    check(!run("zone remove a 2000020000000001") && !reaches(&vport, &target),
          "zone remove");
    check(!run("zone add a 2000020000000001") && reaches(&vport, &target),
          "zone add");

    for (int i = 0; i < 1000; i++) {
        check(!run("zone create z%d %016x", i, i + 1), "zone %d", i);
        check(!run("zone add a %016x", i + 1), "member %d", i);
    }
    check(num_zones == 1001 && zones[0].num == 1002 &&
          reaches(&vport, &target), "many zones and members");
    for (int i = 0; i < 1000; i++) {
        run("zone delete z%d", i);
    }
    check(!run("zone delete a") && !num_zones && reaches(&initiator, &target),
          "zone delete");
    drain_all();
}

static void test_ports(void)
{
    uint8_t f[MAX_FRAME], ka[8] = { FIP_DT_MAC, 2 };
    const uint8_t logo[16] = { ELS_LOGO };
    uint64_t dropped;
    size_t len;

    check(run("port x disable") && run("port 3 disable") &&
          run("port -1 reset") && run("port 0 off") && run("port 1x reset") &&
          run("npiv many") && run("npiv 256") && run("verbose 1") &&
          run("nonsense") && !run("") && !run("# comment") &&
          ports[0].enabled && npiv_enabled, "bad commands");

    check(!run("port 0 disable") && !find_wwpn(initiator.wwpn) &&
          !find_wwpn(vport.wwpn), "port disable");
    receive(0, f);
    check(get16(f + 16) == FIP_OP_CTRL && f[19] == FIP_SC_CLR_VLINK &&
          !memcmp(f, initiator.mac, 6), "no Clear Virtual Links");
    check(got_rscn(&target, initiator.id), "no RSCN for a port that is gone");
    check(!run("port 0 enable") && login(&initiator, false), "port enable");
    login(&vport, true);
    drain_all();

    /* A port that does not get rid of its frames */
    full[1] = true;
    dropped = ports[1].dropped;
    check(!reaches(&initiator, &target) && ports[1].dropped == dropped + 1 &&
          reaches(&vport, &initiator), "one port is full");
    full[1] = false;
    check(reaches(&initiator, &target) && ports[1].dropped == dropped + 1,
          "the port has room again");

    /* The switch was restarted, but the host does not know */
    memcpy(ka + 2, initiator.mac, 6);
    len = make_fip(f, &initiator, FIP_OP_CTRL, FIP_SC_KEEP_ALIVE, ka, 8);
    feed(0, f, len);
    check(!drain(0), "an answer to a normal keep-alive");
    drop_port_logins(&ports[0], "test");
    feed(0, f, len);
    check(receive(0, f) && f[19] == FIP_SC_CLR_VLINK,
          "a keep-alive without login is ignored");

    login(&initiator, false);
    login(&vport, true);
    send_els(&initiator, FC_FID_FLOGI, logo, sizeof(logo));
    check(!ports[0].login[0] && !ports[0].login[1],
          "virtual ports outlive the LOGO of the N_Port");
    login(&initiator, false);
    login(&vport, true);
}

/* Run "config" and return its output */
static char *config(void)
{
    char *text, line[] = "config";
    size_t size;
    FILE *out = open_memstream(&text, &size);

    check(!command(line, out), "config fails");
    fclose(out);
    return text;
}

static void test_config(void)
{
    static const char *const change[] = {
        "zone default deny", "npiv 7", "npiv off", "port 2 disable",
        "zone create b 2000020000000001 2000020000000000", "zone create a",
        "zone create c 20:00:02:00:00:00:00:02", "verbose on",
    };
    char *start = config(), *set, *again, path[] = "/tmp/fcswitch-check-XXXXXX";
    int fd = mkstemp(path);

    for (int i = 0; i < 8; i++) {
        check(!run("%s", change[i]), "%s", change[i]);
    }
    set = config();
    check(strstr(set, "# switch 100052540000fc01 domain 0a") &&
          strstr(set, "\n# NPIV is off") && strstr(set, "\nnpiv 7\nnpiv off\n") &&
          strstr(set, "\nzone default deny\n"
                 "zone create b 2000020000000000 2000020000000001\n"
                 "zone create a\nzone create c 2000020000000002\n"
                 "port 2 disable\nverbose on\n"), "config shows: %s", set);

    /* Back to the start, and then read the output like a file for -f */
    while (num_zones) {
        run("zone delete %s", zones[0].name);
    }
    run("port 2 enable");
    verbose = false;
    check(write(fd, start, strlen(start)) > 0, "write to %s", path);
    read_config(path);
    again = config();
    check(!strcmp(start, again), "config is not back to: %s", start);
    free(again);
    check(!ftruncate(fd, 0) && pwrite(fd, set, strlen(set), 0) > 0,
          "write to %s", path);
    read_config(path);
    again = config();
    check(!strcmp(set, again), "config after reading it again: %s", again);
    free(again);

    while (num_zones) {
        run("zone delete %s", zones[0].name);
    }
    run("port 2 enable");
    check(!ftruncate(fd, 0) && pwrite(fd, start, strlen(start), 0) > 0,
          "write to %s", path);
    read_config(path);
    close(fd);
    unlink(path);
    free(start);
    free(set);
    drain_all();
}

static void test_control(void)
{
    char dir[] = "/tmp/fcswitch-check-XXXXXX", path[64];
    char *bad[] = { "zone", "default", "prmit" }, *good[] = { "ports" };
    int fd, status[4];
    uint64_t start;
    pid_t pid;

    if (!mkdtemp(dir)) {
        die(dir);
    }
    snprintf(path, sizeof(path), "%s/sock", dir);
    fd = open_control(path);
    fflush(NULL);
    for (int i = 0; i < 2; i++) {
        if (!fork()) {
            dup2(open("/dev/null", O_WRONLY), 2);
            _exit(client(path, i ? 3 : 1, i ? bad : good));
        }
        control_input(fd);
        wait(&status[i]);
    }
    if (!fork()) {
        dup2(open("/dev/null", O_WRONLY), 2);
        open_control(path);
        _exit(0);
    }
    wait(&status[2]);
    close(accept(fd, NULL, NULL));

    /* A client that does not read its long answer */
    for (int i = 0; i < 3500; i++) {
        run("zone create zone%060d", i);
    }
    fflush(NULL);
    pid = fork();
    if (!pid) {
        dprintf(connect_control(path), "config\n");
        pause();
    }
    start = now_ms();
    control_input(fd);
    check(now_ms() - start < 3000, "a client stops the switch for %d ms",
          (int)(now_ms() - start));
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    while (num_zones) {
        run("zone delete %s", zones[num_zones - 1].name);
    }

    close(fd);
    close(open_control(path));      /* a left-over socket is no problem */
    unlink(path);
    close(open(path, O_CREAT | O_WRONLY, 0600));
    if (!fork()) {
        dup2(open("/dev/null", O_WRONLY), 2);
        open_control(path);
        _exit(0);
    }
    wait(&status[3]);
    check(!status[0] && status[1], "exit status of commands");
    check(status[2], "two switches use the same control socket");
    check(status[3] && !access(path, F_OK), "a file is overwritten");
    unlink(path);
    rmdir(dir);
}

static uint32_t rnd(uint32_t max)
{
    static uint64_t x;

    if (!max) {
        x = strtoull(getenv("SEED"), NULL, 0) * 2 + 1;
        return 0;
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    return (x >> 32) % max;
}

/* Change zones at random and compare all RSCNs with those of a simple model */
static void test_rscn(void)
{
    enum { HOSTS = 12, ZONES = 4 };
    struct host h[HOSTS];
    bool in[ZONES][HOSTS] = { 0 }, exists[ZONES] = { 0 }, permit = true;
    bool before[HOSTS][HOSTS], told[HOSTS][HOSTS];

    for (int i = 0; i < HOSTS; i++) {
        h[i] = (struct host) { i % PORTS, 0x2000030000000000 + i,
                               { 2, 0, 0, 0, 0, i % PORTS }, { 0 }, 0 };
        check(login(&h[i], i >= PORTS), "login of host %d", i);
        enroll(&h[i], 3);
    }
    for (int round = -1; round < 500; round++) {
        int z = rnd(ZONES), a = rnd(HOSTS), b = rnd(HOSTS), num = 0;
        bool ok = true;

        drain_all();
        if (round < 0) {
            /* no change, only fill @before */
        } else if (!rnd(8)) {
            permit = rnd(2);
            ok = !run("zone default %s", permit ? "permit" : "deny");
        } else if (!exists[z]) {
            ok = !run("zone create z%d %016" PRIx64 " %016" PRIx64
                      " %016" PRIx64, z, h[a].wwpn, h[b].wwpn, h[a].wwpn);
            exists[z] = in[z][a] = in[z][b] = true;
        } else if (!rnd(4)) {
            ok = !run("zone delete z%d", z);
            exists[z] = false;
            memset(in[z], 0, sizeof(in[z]));
        } else {
            bool add = rnd(3);

            ok = !run("zone %s z%d %016" PRIx64 " %016" PRIx64,
                      add ? "add" : "remove", z, h[a].wwpn, h[b].wwpn);
            in[z][a] = in[z][b] = add;
        }
        check(ok, "round %d: a zone command fails", round);

        memset(told, 0, sizeof(told));
        for (int i = 0; i < PORTS; i++) {
            uint8_t f[MAX_FRAME], *rscn = f + SVC_FRAME;

            while (receive(i, f)) {
                int to = 0;

                while (h[to].id != get24(f + ETH_HLEN + FCOE_HLEN + 1)) {
                    to++;
                }
                for (int j = 4; j < rscn[3]; j += 4) {
                    for (int k = 0; k < HOSTS; k++) {
                        told[to][k] |= h[k].id == get24(rscn + j + 1);
                    }
                }
            }
        }
        for (int i = 0; i < ZONES; i++) {
            num += exists[i];
        }
        for (int i = 0; i < HOSTS; i++) {
            for (int j = 0; j < HOSTS; j++) {
                bool now = !num && permit;

                for (int k = 0; k < ZONES; k++) {
                    now |= in[k][i] && in[k][j];
                }
                if (i != j && round >= 0) {
                    check(told[i][j] == (now != before[i][j]),
                          "round %d: wrong RSCN to %d about %d", round, i, j);
                    check(may_talk(find_id(h[i].id), find_id(h[j].id)) == now,
                          "round %d: wrong access from %d to %d", round, i, j);
                }
                before[i][j] = now;
            }
        }
    }
    for (int i = 0; i < ZONES; i++) {
        run("zone delete z%d", i);
    }
    run("zone default permit");
    for (int i = 0; i < PORTS; i++) {
        drop_port_logins(&ports[i], "test");
    }
    drain_all();
}

/* Many logins and zones must not hold up the switch */
static void test_size(void)
{
    struct host h[PORTS];
    uint8_t rscn[8];
    clock_t start;

    for (int zones = 0; zones <= 500; zones += 500) {
        for (int i = 0; i < zones; i++) {
            run("zone create z%d %016x %016x", i, i, i + 1);
        }
        for (int i = 0; i < PORTS; i++) {
            h[i] = (struct host) { i, 0x2000030000000000 + i,
                                   { 2, 0, 0, 0, 0, i }, { 0 }, 0 };
            for (int j = 0; j <= MAX_NPIV; j++) {
                struct host vport = h[i];

                vport.wwpn += j << 8;
                check(login(j ? &vport : &h[i], j), "login %d at port %d", j,
                      i);
            }
            enroll(&h[i], 3);
        }
        drain_all();
        start = clock();
        if (!zones) {
            check(!run("zone default deny") &&
                  receive_seq(&h[0], FC_RCTL_ELS_REQ, rscn, 8) == 8 &&
                  rscn[4] == ELS_ADDR_FMT_FAB && !drain(0),
                  "no RSCN for the whole fabric");
            run("zone default permit");
        } else {
            check(!run("zone create a %016" PRIx64 " %016" PRIx64, h[0].wwpn,
                       h[1].wwpn) && reaches(&h[0], &h[1]) &&
                  !reaches(&h[0], &h[2]) && !run("zone delete a"),
                  "zone change");
        }
        start = clock() - start;
        check(start < CLOCKS_PER_SEC / 4, "changes with %d zones take %ld ms",
              zones, (long)start * 1000 / CLOCKS_PER_SEC);
        for (int i = 0; i < PORTS; i++) {
            drop_port_logins(&ports[i], "test");
            drain_all();
        }
    }
    while (num_zones) {
        run("zone delete z%d", num_zones - 1);
    }
}

/*
 * Malformed frames: take good ones and change them at random
 */

static size_t random_frame(uint8_t *f, const struct host *h, uint32_t did)
{
    static const uint16_t cmds[] = {
        FC_NS_GA_NXT, FC_NS_GPN_ID, FC_NS_GNN_ID, FC_NS_GSPN_ID, FC_NS_GID_PN,
        FC_NS_GID_FT, FC_NS_GPN_FT, NS_GNN_FT, NS_GFF_ID, FC_NS_RFT_ID,
        FC_NS_RFF_ID, FC_NS_RSPN_ID, FC_NS_RSNN_NN, FC_NS_RPN_ID, 0x0101,
    };
    static const uint8_t elses[] = {
        ELS_PLOGI, ELS_LOGO, ELS_SCR, ELS_RTV, ELS_ECHO, ELS_FLOGI, ELS_PRLI,
        ELS_RSCN, 0xff,
    };
    static const uint32_t services[] = {
        FC_FID_FLOGI, FC_FID_FCTRL, FC_FID_DIR_SERV, FC_FID_MGMT_SERV,
    };
    uint8_t d[MAX_FRAME];
    size_t len = rnd(rnd(4) ? 300 : MAX_FRAME - SVC_FRAME - FCOE_TLEN + 1);

    for (size_t i = 0; i < sizeof(d); i++) {
        d[i] = rnd(3) ? 0 : rnd(256);
    }
    switch (rnd(8)) {
    case 0:
        return make_login(f, h, rnd(2));
    case 1:
        /* An encapsulated request that may be too short */
        d[0] = FIP_DT_FLOGI + rnd(3);
        d[1] = rnd(40);
        d[4] = FC_RCTL_ELS_REQ;
        put24(d + 9, h->id);
        d[28] = d[0] == FIP_DT_FLOGI ? ELS_FLOGI :
                d[0] == FIP_DT_FDISC ? ELS_FDISC : ELS_LOGO;
        return make_fip(f, h, FIP_OP_LS, FIP_SC_REQ, d, d[1] * 4);
    case 2:
        d[0] = FIP_DT_MAC;
        d[1] = 2;
        return make_fip(f, h, FIP_OP_DISC + 2 * rnd(2), 1, d, len & ~3u);
    case 3:
    case 4:
        d[0] = 1;
        d[4] = FC_FST_DIR;
        d[5] = FC_NS_SUBTYPE;
        put16(d + 8, cmds[rnd(sizeof(cmds) / sizeof(cmds[0]))]);
        put24(d + 17, rnd(4) ? h->id : did);
        return make_fcoe(f, h, services[2], FC_RCTL_DD_UNSOL_CTL, FC_TYPE_CT,
                         d, len);
    case 5:
        d[0] = elses[rnd(sizeof(elses))];
        return make_fcoe(f, h, services[rnd(4)], FC_RCTL_ELS_REQ, FC_TYPE_ELS,
                         d, len);
    case 6:
        d[0] = elses[rnd(sizeof(elses))];
        return make_fcoe(f, h, did, FC_RCTL_ELS_REQ, FC_TYPE_ELS, d, len);
    default:
        return make_fcoe(f, h, did, rnd(256), rnd(256), d, len);
    }
}

static void test_malformed(int rounds)
{
    struct host hosts[6] = { initiator, vport, vport, target, target, target };
    uint8_t f[MAX_FRAME];
    struct login *l;

    hosts[2].wwpn++;
    hosts[4].wwpn = 0x2100020000000001;
    hosts[5] = (struct host) { 2, 0x2000020000000002, { 2, 0, 0, 0, 0, 2 },
                               { 0 }, 0 };
    /* host 5 is alone and must never get a frame of another one */
    run("zone create fuzz %016" PRIx64 " %016" PRIx64 " %016" PRIx64
        " %016" PRIx64 " %016" PRIx64, hosts[0].wwpn, hosts[1].wwpn,
        hosts[2].wwpn, hosts[3].wwpn, hosts[4].wwpn);

    for (int i = 0; i < rounds; i++) {
        struct host *h = &hosts[rnd(6)];
        size_t len;

        for (int j = 0; j < 6; j++) {
            if (!find_wwpn(hosts[j].wwpn)) {
                login(&hosts[j], j != 0 && j != 3 && j != 5);
            }
        }
        drain_all();
        len = random_frame(f, h, hosts[rnd(6)].id);
        for (int n = rnd(4); n > 0; n--) {
            f[rnd(4) ? 12 + rnd(len - 12) : rnd(len)] = rnd(256);
        }
        if (!rnd(4)) {
            len = rnd(len + 1);
        }
        if (rnd(16)) {
            feed(h->port, f, len);
        } else if (send(wire[h->port], f, len, 0) >= 0) {
            port_input(&ports[h->port]);
        }

        for (int j = 0; j < PORTS; j++) {
            while (receive(j, f)) {
                check(j != 2 || h->port == 2 || get16(f + 12) != P_FCOE,
                      "round %d: zoning is broken", i);
            }
        }
        for_each_login(l) {
            check(find_id(l->id) == l && find_wwpn(l->wwpn) == l,
                  "round %d: login %06x", i, l->id);
        }
    }
}

int main(int argc, char **argv)
{
    int rounds = argc > 1 ? atoi(argv[1]) : 200000;

    setenv("SEED", argc > 2 ? argv[2] : "1", 1);
    rnd(0);
    if (!getenv("LOG") && !freopen("/dev/null", "w", stdout)) {
        die("/dev/null");
    }
    for (int i = 0; i < PORTS; i++) {
        struct fport *p = &ports[num_ports++];
        int sv[2];

        if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, sv)) {
            die("socketpair");
        }
        p->fd = sv[0];
        wire[i] = sv[1];
        tail[i] = &queue[i];
        p->index = i;
        p->enabled = p->carrier = true;
        sprintf(p->ifname, "wire%d", i);
        memcpy(p->mac, (uint8_t [6]) { 2, 0, 0, 0, 0xff, i }, 6);
    }

    test_discovery();
    test_login();
    test_ids();
    test_services();
    test_name_server();
    test_zoning();
    test_ports();
    test_config();
    test_control();
    test_rscn();
    test_size();
    test_malformed(rounds);
    for (int i = 0; i < PORTS; i++) {
        drop_port_logins(&ports[i], "end");
    }
    drain_all();
    run("zone delete fuzz");
    free(zones);
    fprintf(stderr, "%d checks passed, %d failed\n", passed, failed);
    return failed != 0;
}
