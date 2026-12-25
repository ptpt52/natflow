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
#define min_t(t,a,b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define kmalloc(n, flags) malloc(n)
#define kfree(p) free(p)
"""
model += header[header.index("enum natflow_l7_tls_search_result {"):header.index("struct natflow_l7_data_view {")]
model += common[common.index("static inline unsigned short get_byte2("):common.index("static inline unsigned int get_byte4(")]
model += next(line for line in source.splitlines() if line.startswith("#define NATFLOW_L7_QUIC_CRYPTO_DATA_LIMIT ")) + "\n"
model += source[source.index("static inline int natflow_l7_has_bytes("):source.index("static inline int natflow_l7_is_digit(")]
model += source[source.index("static inline int natflow_l7_tls_has_bytes("):source.index("int natflow_l7_quic_initial_parse_info(")]
model += source[source.index("static int natflow_l7_quic_crypto_data_merge("):source.index("#define NATFLOW_L7_DNS_POINTER_MAX")]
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
static int frames(const unsigned char *data, unsigned size)
{
    unsigned char *stream = NULL, *host = NULL;
    unsigned used = 0;
    int len = 0;
    int result = natflow_l7_quic_crypto_frames_search(data, size, &stream, &used, &host, &len);
    free(stream);
    return result;
}
int main(void)
{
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
print("PASS ClientHello framing, truncated prefixes, absent/unusable SNI and QUIC CRYPTO evidence")
