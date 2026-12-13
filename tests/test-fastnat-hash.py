#!/usr/bin/env python3
"""Check wire and conntrack keys against the pre-packing hardware hash."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

header = (Path(__file__).resolve().parents[1] / "natflow.h").read_text()
prod = header[header.index("static __always_inline __be32 natflow_port_pair("):
              header.index("static inline int natflow_hash_skip(")]
fixture = r"""
#include <assert.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
typedef uint32_t u32, __be32;
typedef uint16_t __be16;
"""

cases = r"""
static u32 reference(u32 a, u32 b, u32 c)
{
    u32 select = (a & b) | (~a & c);
    u32 hash = ((select << 8) | (select >> 24)) ^ a ^ b ^ c;
    u32 folded = 0;
#ifdef NATFLOW_OFFLOAD_AN7563_SRAM_HASH
    for (; hash; hash >>= 7)
        folded ^= hash & 127;
#else
    folded = hash ^ (hash >> 16);
#endif
    return (folded * NATFLOW_FASTNAT_TABLE_WAYS) % NATFLOW_FASTNAT_TABLE_SIZE;
}

static u32 random_word(void)
{
    static u32 state = 0x1234abcd;
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

int main(void)
{
    for (u32 i = 0; i <= UINT16_MAX; i++) {
        u32 s[4], d[4];
        __be32 src[4], dst[4], ports;
        __be16 sp = htons(i), dp = htons((uint16_t)random_word());
        unsigned char wire[5];
        memcpy(wire + 1, &sp, 2);
        memcpy(wire + 3, &dp, 2);
        memcpy(&ports, wire + 1, 4);
        assert(ports == natflow_port_pair(sp, dp));
        for (int j = 0; j < 4; ++j) {
            src[j] = htonl(s[j] = random_word());
            dst[j] = htonl(d[j] = random_word());
        }
        u32 key = (i << 16) | ntohs(dp);
        u32 v4 = reference(key, d[0], s[0]);
        u32 v6 = reference(s[3] ^ d[3] ^ key, s[2] ^ d[2] ^ d[0], s[1] ^ d[1] ^ s[0]);
        assert(natflow_hash_v4(src[0], dst[0], sp, dp) == v4);
        assert(natflow_hash_v4_ports(src[0], dst[0], ports) == v4);
        assert(natflow_hash_v6(src, dst, sp, dp) == v6);
        assert(natflow_hash_v6_ports(src, dst, ports) == v6);
    }
    return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "hash"
    for size, ways in ((4096, 2), (8192, 2), (8192, 4), (16384, 4), (512, 4)):
        flags = [f"-DNATFLOW_FASTNAT_TABLE_SIZE={size}", f"-DNATFLOW_FASTNAT_TABLE_WAYS={ways}"]
        if size == 512:
            flags.append("-DNATFLOW_OFFLOAD_AN7563_SRAM_HASH")
        subprocess.run([*shlex.split(os.environ.get("CC", "cc")), "-std=gnu11", "-Wall", "-Werror",
                        "-O2", *flags, "-x", "c", "-", "-o", exe],
                       input=fixture + prod + cases, text=True, check=True)
        subprocess.run([exe], check=True)
        print(f"PASS {size} slots, {ways} ways, IPv4/IPv6 hashes for all source ports")
