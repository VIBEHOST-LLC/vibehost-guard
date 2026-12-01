/*
 * The decision engine on made-up packets: what a local UDP port a torrent socket had passes on to the
 * next socket the kernel gives it. On a proxy (Xray, sing-box) every user's UDP leaves from the server's
 * own address, so that next socket is usually another user's DNS, QUIC or game.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>

#include "engine.h"

static int fail;
static int last_reason = -1;

static int on_verdict(const vh_tuple *t, vh_reason reason, void *user) {
    (void) t;
    (void) user;
    last_reason = (int) reason;
    return 1;
}

/* One IPv4/UDP packet from <src>:<sport> to <dst>:<dport>. */
static size_t udp_from(uint8_t *b, const char *src, uint16_t sport, const char *dst, uint16_t dport, const void *payload,
                       size_t n) {
    memset(b, 0, 28);
    b[0] = 0x45;
    b[2] = (uint8_t) ((28 + n) >> 8);
    b[3] = (uint8_t) (28 + n);
    b[8] = 64;
    b[9] = IPPROTO_UDP;
    inet_pton(AF_INET, src, b + 12);
    inet_pton(AF_INET, dst, b + 16);
    b[20] = (uint8_t) (sport >> 8);
    b[21] = (uint8_t) sport;
    b[22] = (uint8_t) (dport >> 8);
    b[23] = (uint8_t) dport;
    b[24] = (uint8_t) ((8 + n) >> 8);
    b[25] = (uint8_t) (8 + n);
    memcpy(b + 28, payload, n);
    return 28 + n;
}

/* One IPv4/UDP packet from this server, 203.0.113.1:<sport>, to <dst>:<dport>. */
static size_t udp(uint8_t *b, uint16_t sport, const char *dst, uint16_t dport, const void *payload, size_t n) {
    return udp_from(b, "203.0.113.1", sport, dst, dport, payload, n);
}

static const char DHT[] = "d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe";
/* A DNS query, a QUIC Initial and a game's ping: none of them BitTorrent. */
static const uint8_t DNS[] = {0x12, 0x34, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                              3, 'c', 'o', 'm', 0, 0, 1, 0, 1};
static const uint8_t QUIC[] = {0xc3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0x44, 0xd0};
static const uint8_t GAME[] = {0x7b, 0x01, 0x00, 0x2a, 0x5c, 0x91, 0x00, 0x00, 0x13, 0x37, 0xbe, 0xef};

/* Sends one packet of a new connection and says whether the engine blocked it. */
static int sent(vh_engine *e, uint16_t sport, const char *dst, uint16_t dport, const void *p, size_t n, uint64_t ms) {
    uint8_t b[VH_TAP_BYTES];
    last_reason = -1;
    vh_engine_packet(e, b, udp(b, sport, dst, dport, p, n), VH_HOOK_OUTPUT, ms);
    return last_reason;
}

/* One packet as the given hook sees it; says whether the engine blocked its connection. */
static int seen(vh_engine *e, char hook, const char *src, uint16_t sport, const char *dst, uint16_t dport, const void *p,
                size_t n, uint64_t ms) {
    uint8_t b[VH_TAP_BYTES];
    last_reason = -1;
    vh_engine_packet(e, b, udp_from(b, src, sport, dst, dport, p, n), hook, ms);
    return last_reason;
}

/* A connection of VH_TAP_PACKETS packets nobody recognises, as from a VPN user; the last verdict. */
static int noise(vh_engine *e, const char *src, uint16_t sport, const char *dst, uint16_t dport, uint64_t ms) {
    uint8_t p[48];
    int got = -1;
    for (int i = 0; i < VH_TAP_PACKETS; i++) {
        for (size_t j = 0; j < sizeof p; j++) p[j] = (uint8_t) (j * 37 + i * 101 + 13);
        int r = seen(e, VH_HOOK_FORWARD, src, sport, dst, dport, p, sizeof p, ms + (uint64_t) i);
        if (r != -1) got = r;
    }
    return got;
}

static void expect(const char *what, int got, int want) {
    if (got == want) {
        printf("PASS  %s\n", what);
    } else {
        printf("FAIL  %s: got %d, want %d\n", what, got, want);
        fail = 1;
    }
}

int main(void) {
    vh_engine *e = vh_engine_new(on_verdict, NULL);
    if (!e) {
        printf("FAIL  engine\n");
        return 1;
    }
    uint64_t t = 1000000;

    expect("DHT from a local socket is a strong hit", sent(e, 40000, "198.51.100.1", 6881, DHT, sizeof DHT - 1, t),
           VH_STRONG);
    expect("the same socket's next peer is blocked", sent(e, 40000, "198.51.100.2", 51413, GAME, sizeof GAME, t + 1000),
           VH_UDP_PORT);
    expect("DNS from that port is never blocked", sent(e, 40000, "1.1.1.1", 53, DNS, sizeof DNS, t + 2000), -1);
    expect("QUIC from that port is never blocked", sent(e, 40000, "198.51.100.3", 443, QUIC, sizeof QUIC, t + 3000), -1);

    /* The socket keeps talking DHT: the port stays marked. */
    sent(e, 40000, "198.51.100.4", 6881, DHT, sizeof DHT - 1, t + 50000);
    expect("a DHT socket that keeps talking stays marked",
           sent(e, 40000, "198.51.100.5", 7500, GAME, sizeof GAME, t + 100000), VH_UDP_PORT);

    /* It went quiet: the kernel gave the port to another user's game a while later. */
    expect("the port is not held against the next socket a minute after the last DHT",
           sent(e, 40000, "198.51.100.6", 7500, GAME, sizeof GAME, t + 50000 + 61000), -1);

    vh_engine_free(e);

    /*
     * DHT crawlers, and the old peers of whoever had this address before, ping port 6881 of every server.
     * That says nothing about the server, and must mark nothing on it.
     */
    e = vh_engine_new(on_verdict, NULL);
    if (!e) return 1;
    expect("a DHT ping from outside is cut as inbound",
           seen(e, VH_HOOK_INPUT, "137.184.208.202", 18020, "203.0.113.1", 6881, DHT, sizeof DHT - 1, t), VH_INBOUND);
    expect("it does not mark the local port", sent(e, 6881, "198.51.100.7", 7500, GAME, sizeof GAME, t + 1000), -1);
    expect("nor the crawler as a peer", sent(e, 40001, "137.184.208.202", 18020, GAME, sizeof GAME, t + 2000), -1);
    expect("a DHT query of our own is still strong", sent(e, 40002, "198.51.100.1", 6881, DHT, sizeof DHT - 1, t + 3000),
           VH_STRONG);
    vh_engine_free(e);

    /* A docker container (a proxy node) shares its address among all its users. */
    e = vh_engine_new(on_verdict, NULL);
    if (!e) return 1;
    expect("a DHT ping forwarded into a container is cut as inbound",
           seen(e, VH_HOOK_FORWARD, "137.184.208.202", 16086, "172.18.0.3", 6881, DHT, sizeof DHT - 1, t), VH_INBOUND);
    expect("it does not taint the container", noise(e, "172.18.0.3", 40000, "198.51.100.8", 7500, t + 1000), -1);
    expect("DHT the container sends itself is strong",
           seen(e, VH_HOOK_FORWARD, "172.18.0.3", 40001, "198.51.100.1", 6881, DHT, sizeof DHT - 1, t + 2000), VH_STRONG);
    expect("and that does taint it", noise(e, "172.18.0.3", 40002, "198.51.100.9", 7500, t + 3000), VH_TAINTED);
    vh_engine_free(e);
    return fail;
}
