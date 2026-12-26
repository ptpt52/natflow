#!/usr/bin/env python3
"""Exercise the shared ClientHello parser on exact-length TLS and QUIC inputs."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
header = (root / "natflow_l7.h").read_text()
common = (root / "natflow_common.h").read_text()
source = (root / "natflow_l7.c").read_text()
model = r"""
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef uint64_t u64;
#define BIT(n) (1U << (n))
#define min_t(t,a,b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define max_t(t,a,b) ((t)(a) > (t)(b) ? (t)(a) : (t)(b))
#define BUILD_BUG_ON(x) _Static_assert(!(x), #x)
static bool fail_alloc;
#define krealloc(p, n, flags) (fail_alloc ? NULL : realloc(p, n))
"""
model += header[header.index("enum natflow_l7_tls_search_result {"):header.index("struct natflow_l7_data_view {")]
model += common[common.index("static inline unsigned short get_byte2("):common.index("static inline void set_byte1(")]
model += next(line for line in header.splitlines() if line.startswith("#define NATFLOW_L7_QUIC_MAX_CID_LEN ")) + "\n"
model += header[header.index("enum natflow_l7_quic_event {"):header.index("extern ssize_t natflow_l7_copy_host_tolower")]
model += "\n".join(line for line in source.splitlines() if line.startswith("#define NATFLOW_L7_QUIC_")) + "\n"
model += source[source.index("static inline int natflow_l7_has_bytes("):source.index("static inline int natflow_l7_is_digit(")]
model += source[source.index("static inline int natflow_l7_tls_has_bytes("):source.index("#define NATFLOW_L7_DNS_POINTER_MAX")]
model += r"""
static void check(const unsigned char *record, unsigned size, int expected)
{
    for (unsigned n = 1; n <= size; n++) {
        unsigned char *host = NULL, *data = malloc(n);
        int len = n;
        memcpy(data, record, n);
        int result = natflow_l7_tls_sni_search(data, &len, &host);
        if (n < size || expected < 0)
            assert(result != NATFLOW_L7_TLS_SEARCH_NO_SNI);
        else
            assert(result == expected);
        if (result == NATFLOW_L7_TLS_SEARCH_FOUND)
            assert(len == 3 && !memcmp(host, "a.b", 3));
        free(data);
    }
}
static int feed(struct natflow_l7_quic_stream *stream, const unsigned char *data,
                unsigned size, unsigned *events)
{
    unsigned char *host = NULL;
    int len = 0;
    int result = natflow_l7_quic_crypto_frames_search(data, size, stream, &host, &len, events);
    if (result == NATFLOW_L7_TLS_SEARCH_FOUND)
        assert(len == 3 && !memcmp(host, "a.b", 3));
    else
        assert(!host);
    return result;
}
static int frames_with_events(const unsigned char *data, unsigned size, unsigned *events)
{
    struct natflow_l7_quic_stream stream = {0};
    int result = feed(&stream, data, size, events);
    free(stream.data);
    return result;
}
static int frames(const unsigned char *data, unsigned size)
{
    unsigned events = 0;
    int result = frames_with_events(data, size, &events);
    assert(!events);
    return result;
}
static void reordered(const unsigned char *hello, unsigned size, int expected)
{
    unsigned char packet[128] = {6, 24, size - 24};
    unsigned tail = 3 + size - 24;
    struct natflow_l7_quic_stream stream = {0};
    unsigned events = 0;
    assert(size > 24 && size < 64);
    memcpy(packet + 3, hello + 24, size - 24);
    memcpy(packet + tail, (unsigned char[]){6, 0, 24}, 3);
    memcpy(packet + tail + 3, hello, 24);
    assert(frames_with_events(packet, tail + 27, &events) == expected);
    assert(events == (BIT(NATFLOW_L7_QUIC_EV_CRYPTO_GAP) | BIT(NATFLOW_L7_QUIC_EV_GAP_RECOVERED)));

    /* The same frames in separate datagrams, including a repeated tail. */
    for (int i = 0; i < 2; i++) {
        events = 0;
        assert(feed(&stream, packet, tail, &events) == NATFLOW_L7_TLS_SEARCH_NEED_MORE);
        assert(events == BIT(NATFLOW_L7_QUIC_EV_CRYPTO_GAP));
        assert(!stream.len && stream.nr == 1);
    }
    events = 0;
    assert(feed(&stream, packet + tail, 27, &events) == expected);
    assert(events == BIT(NATFLOW_L7_QUIC_EV_GAP_RECOVERED));
    assert(stream.len == size && !stream.nr && !memcmp(stream.data, hello, size));
    free(stream.data);

    /* A prefix and a tail have arrived, but the middle is still missing. */
    stream = (struct natflow_l7_quic_stream){0};
    packet[tail + 2] = 12;
    events = 0;
    assert(feed(&stream, packet + tail, 15, &events) == NATFLOW_L7_TLS_SEARCH_NEED_MORE);
    assert(feed(&stream, packet, tail, &events) == NATFLOW_L7_TLS_SEARCH_NEED_MORE);
    assert(stream.len == 12 && stream.nr == 1 && !stream.used_pending);
    assert(events == BIT(NATFLOW_L7_QUIC_EV_CRYPTO_GAP));
    events = 0;
    memcpy(packet, (unsigned char[]){6, 12, 12}, 3);
    memcpy(packet + 3, hello + 12, 12);
    assert(feed(&stream, packet, 15, &events) == expected);
    assert(events == BIT(NATFLOW_L7_QUIC_EV_GAP_RECOVERED));
    free(stream.data);
}

static void check_ranges(void)
{
    struct natflow_l7_quic_stream s = {0};
    unsigned events = 0;
    const unsigned limit = NATFLOW_L7_QUIC_CRYPTO_DATA_LIMIT;
    const unsigned window = NATFLOW_L7_QUIC_REORDER_WINDOW;
    unsigned char data[NATFLOW_L7_QUIC_CRYPTO_DATA_LIMIT];
    for (unsigned i = 0; i < limit; i++)
        data[i] = (unsigned char)i;
#define merge(off, n) natflow_l7_quic_crypto_data_merge(&s, off, data + (off), n, &events)
    assert(natflow_l7_quic_crypto_data_merge(&s, UINT64_MAX, data, 1, &events) == -ENOSPC);
    assert(merge(limit, 1) == -ENOSPC && merge(limit, 0) == 0);
    assert(merge(window, 1) == -EAGAIN && !s.data);
    assert(events == (BIT(NATFLOW_L7_QUIC_EV_CRYPTO_GAP) | BIT(NATFLOW_L7_QUIC_EV_GAP_SKIPPED)));
    events = 0;
    assert(merge(window - 1, 1) == -EAGAIN && s.nr == 1);
    assert(merge(0, window - 1) == 0 && s.len == window);
    assert(events == BIT(NATFLOW_L7_QUIC_EV_CRYPTO_GAP));
    fail_alloc = true;
    assert(merge(window, 1) == -ENOMEM && s.len == window && !memcmp(s.data, data, window));
    fail_alloc = false;
    assert(merge(window, limit - window) == 0 && s.len == limit);
    free(s.data);

    s = (struct natflow_l7_quic_stream){0};
    events = 0;
    for (unsigned i = 16; i; i -= 2)
        assert(merge(i, 1) == -EAGAIN);
    assert(s.nr == 8 && events == BIT(NATFLOW_L7_QUIC_EV_CRYPTO_GAP));
    assert(merge(18, 1) == -EAGAIN && s.nr == 8);
    assert(events & BIT(NATFLOW_L7_QUIC_EV_GAP_SKIPPED));
    events = 0;
    assert(merge(3, 11) == -EAGAIN && s.nr == 2);
    assert(s.ranges[0].start == 2 && s.ranges[0].end == 15 && s.ranges[1].start == 16);
    assert(merge(0, 1) == 0 && s.len == 1 && !s.used_pending);
    assert(natflow_l7_quic_crypto_data_merge(&s, 0, data + 1, 1, &events) == -EINVAL);
    assert(natflow_l7_quic_crypto_data_merge(&s, 1, data, 3, &events) == -EINVAL);
    assert(merge(0, 4) == 0 && s.len == 15 && s.nr == 1);
    assert(merge(15, 1) == 0 && s.len == 17 && !s.nr && s.used_pending);
    assert(!memcmp(s.data, data, 17) && events == BIT(NATFLOW_L7_QUIC_EV_CRYPTO_GAP));
    free(s.data);

    /* A full retransmission can finish without using any saved tail. */
    s = (struct natflow_l7_quic_stream){0};
    assert(merge(4, 4) == -EAGAIN && merge(0, 8) == 0);
    assert(s.len == 8 && !s.nr && !s.used_pending);
    free(s.data);
#undef merge
}
int main(void)
{
    check_ranges();
    /* Two out-of-order CRYPTO frames in one datagram set one bit. */
    const unsigned char gaps[] = {6, 2, 1, 0, 6, 3, 1, 0};
    const unsigned char prefix[] = {6, 0, 1, 1};
    unsigned events = BIT(NATFLOW_L7_QUIC_EV_CACHE_MISS);
    assert(frames_with_events(gaps, sizeof(gaps), &events) == NATFLOW_L7_TLS_SEARCH_NEED_MORE);
    assert(events == (BIT(NATFLOW_L7_QUIC_EV_CACHE_MISS) | BIT(NATFLOW_L7_QUIC_EV_CRYPTO_GAP)));
    events = 0;
    fail_alloc = true;
    assert(frames_with_events(prefix, sizeof(prefix), &events) == NATFLOW_L7_TLS_SEARCH_MALFORMED);
    assert(events == BIT(NATFLOW_L7_QUIC_EV_CRYPTO_NOMEM));
    fail_alloc = false;
    assert(frames(prefix, sizeof(prefix)) == NATFLOW_L7_TLS_SEARCH_NEED_MORE);
    struct natflow_l7_quic_initial_info info;
    /* A v1 header with two CIDs, no token, and a 20-byte packet body. */
    unsigned char packet[32] = {0xc0, 0, 0, 0, 1, 2, 0xaa, 0xbb, 1, 0xcc, 0, 20};
    for (unsigned n = 1; n <= sizeof(packet); n++) {
        unsigned char *p = malloc(n);
        memcpy(p, packet, n);
        int ret = natflow_l7_quic_initial_parse_info(p, n, &info);
        assert(ret == (n < 5 ? -ENOENT : n < sizeof(packet) ? -EINVAL : 0));
        free(p);
    }
    assert(info.version == 1 && info.pn_offset == 12 && info.packet_len == 32);
    assert(info.dcid_len == 2 && !memcmp(info.dcid, packet + 6, 2));
    packet[0] = 0xd0;
    assert(natflow_l7_quic_initial_parse_info(packet, 10, &info) == -ENOENT);
    packet[4] = 0;
    assert(natflow_l7_quic_initial_parse_info(packet, 10, &info) == -ENOENT);
    packet[4] = 2;
    assert(natflow_l7_quic_initial_parse_info(packet, 9, &info) == -ENOENT);
    assert(natflow_l7_quic_initial_parse_info(packet, 10, &info) == -EPROTONOSUPPORT);
    packet[5] = 21;
    assert(natflow_l7_quic_initial_parse_info(packet, 10, &info) == -ENOENT);
    const unsigned char padding[] = { 0, 0, 1 };
    const unsigned char other[] = { 0x1c };
    assert(frames(padding, sizeof(padding)) != NATFLOW_L7_TLS_SEARCH_NO_SNI);
    assert(frames(other, sizeof(other)) != NATFLOW_L7_TLS_SEARCH_NO_SNI);
"""

def vector(data, width=2):
    return len(data).to_bytes(width, "big") + data


def hello(ext=b"", sid=b"", suites=b"\x00\x2f", methods=b"\0"):
    body = b"\x03\x03" + bytes(32) + vector(sid, 1) + vector(suites) + vector(methods, 1) + ext
    return b"\x16\x03\x01" + vector(b"\x01" + vector(body, 3))


def literal(data):
    return "(const unsigned char[]){" + ",".join(map(str, data)) + "}"


other = bytes.fromhex("000a00040002001d")
sni = b"\0\0" + vector(vector(b"\0" + vector(b"a.b")))
valid = hello(vector(other))
for record, result in ((valid, "NO_SNI"), (hello(vector(sni)), "FOUND")):
    model += f"reordered({literal(record[5:])}, {len(record) - 5}, NATFLOW_L7_TLS_SEARCH_{result});\n"
for data in (hello(), hello(vector(b"")), valid):
    model += f"check({literal(data)}, {len(data)}, NATFLOW_L7_TLS_SEARCH_NO_SNI);\n"
    frame = b"\x06\0" + vector(data[5:], 1)
    model += f"assert(frames({literal(frame)}, {len(frame)}) == NATFLOW_L7_TLS_SEARCH_NO_SNI);\n"

# Inconsistent lengths, malformed vectors and present but unusable server_name.
for data in (hello(b"\0"), hello(vector(other) + b"\0"), hello(vector(other[:-1])),
             hello(sid=bytes(33)), hello(suites=b""), hello(suites=b"x"), hello(methods=b""),
             hello(vector(bytes(4))), hello(vector(bytes.fromhex("000000020000"))),
             hello(vector(bytes.fromhex("00000006000401000161"))), b"\x16\x04" + valid[2:],
             valid[:3] + vector(valid[5:] + b"\0")[:-1]):
    model += f"check({literal(data)}, {len(data)}, -1);\n"

# A visible name remains usable before later extensions arrive.
data = hello(vector(sni + other))
for size in (len(data), len(data) - len(other)):
    model += f"check({literal(data)}, {size}, NATFLOW_L7_TLS_SEARCH_FOUND);\n"
model += "}\n"

with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "tls"
    subprocess.run([*shlex.split(os.getenv("CC", "cc")), "-std=c11", "-O2", "-Wall", "-Wextra",
                    "-Werror", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    "-no-pie", "-x", "c", "-", "-o", exe], input=model, text=True, check=True)
    subprocess.run([exe], check=True)
print("PASS ClientHello framing, truncated prefixes, absent/unusable SNI and bounded QUIC CRYPTO reassembly")
