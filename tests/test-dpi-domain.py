#!/usr/bin/env python3
"""Compare the classifier's two domain indices with a linear scan of the same rules."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]


def fragment(path, start, end):
    text = (root / path).read_text()
    pos = text.index(start)
    return text[pos:text.index(end, pos)]


model = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define U8_MAX UINT8_MAX
#define U16_MAX UINT16_MAX
#define __init
#define __ro_after_init
#ifndef __always_inline
#define __always_inline inline
#endif
#define ARRAY_SIZE(a) (sizeof(a) / sizeof(*(a)))
#define BUILD_BUG_ON(x) _Static_assert(!(x), #x)
static bool collide;
static u32 hash_32(u32 val, unsigned int bits)
{
    return collide ? 0 : (val * 0x61c88647U) >> (32 - bits);
}
"""
model += fragment("natflow_dpi.h", "#define NATFLOW_DPI_HOST_MAX_LEN", "enum natflow_dpi_event_reason")
model += fragment("natflow_dpi_lib.h", "#define NATFLOW_DPI_NAME_LEN", "/* Payload is borrowed")
model += fragment("natflow_l7.h", "#define NATFLOW_L7_HOST_MAX_LEN", "enum natflow_l7_consumer")
model += fragment("natflow_l7.c", "static inline int natflow_l7_is_digit(", "#ifdef CONFIG_NATFLOW_DPI")
model += fragment("natflow_dpi_lib.c", "enum natflow_dpi_domain_kind", "enum natflow_dpi_machine_class_id")
model += fragment("natflow_dpi_lib.c", "struct natflow_dpi_static_domain {",
                  "static struct natflow_dpi_payload_app_result\nnatflow_dpi_payload_app_pending")
model += r"""
#define rules natflow_dpi_static_domains
static u32 linear(const char *host, unsigned len)
{
    for (unsigned i = 0; i < ARRAY_SIZE(rules); i++) {
        const struct natflow_dpi_static_domain *r = &rules[i];
        if (len == r->host_len && !memcmp(host, r->host, len))
            return r->app_id;
        if (r->kind == NATFLOW_DPI_DOMAIN_SUFFIX && len > r->host_len &&
            host[len - r->host_len - 1] == '.' &&
            !memcmp(host + len - r->host_len, r->host, r->host_len))
            return r->app_id;
    }
    return 0;
}

static void check(const char *host, unsigned len)
{
    /* Deliberately unaligned, with no readable byte after the last label. */
    u8 *buf = malloc(len + 1);
    assert(buf);
    memcpy(buf + 1, host, len);
    assert(natflow_dpi_match_host(buf + 1, len) == linear(host, len));
    free(buf);
}

static int rebuild(void)
{
    memset(exact_heads, 0, sizeof(exact_heads));
    memset(suffix_heads, 0, sizeof(suffix_heads));
    return natflow_dpi_static_domain_catalog_init();
}

static void verify_all(void)
{
    char buf[NATFLOW_DPI_HOST_MAX_LEN + 1];
    assert(!rebuild());
    for (unsigned i = 0; i < ARRAY_SIZE(rules); i++) {
        const struct natflow_dpi_static_domain *r = &rules[i];
        unsigned n = r->host_len;
        check(r->host, n);
        if (n + 2 <= NATFLOW_DPI_HOST_MAX_LEN) {
            memcpy(buf, "x.", 2);
            memcpy(buf + 2, r->host, n);
            check(buf, n + 2);
            buf[1] = 'x';
            check(buf + 1, n + 1);
        }
        if (n > 8) {
            memcpy(buf, r->host, n);
            buf[n / 2] = buf[n / 2] == 'a' ? 'b' : 'a';
            check(buf, n);
        }
    }
    memset(buf, 'a', sizeof(buf));
    for (unsigned i = 0; i <= NATFLOW_DPI_HOST_MAX_LEN; i++) {
        if (i && !(i % 64))
            buf[i - 1] = '.';
        check(buf, i);
    }
}

int main(void)
{
    assert(!natflow_dpi_app_catalog_validate());
    verify_all();
    collide = true;
    verify_all();

    const unsigned last = ARRAY_SIZE(rules) - 1;
    const struct natflow_dpi_static_domain first = rules[0], end = rules[last];

    /* Exercise short keys, including an allowed single-label exact rule. */
    collide = false;
    rules[0].host = "x";
    rules[0].host_len = 1;
    rules[last].host = "a.b";
    rules[last].host_len = 3;
    assert(!rebuild());
    check("x", 1);
    check("z.x", 3);
    check("a.b", 3);
    check("y.a.b", 5);
    rules[last].host = "abc";
    assert(rebuild() == -EINVAL);
    rules[last] = end;
    rules[0] = first;

    /* Reject an exact entry after a suffix and a longer suffix after a shorter one. */
    rules[last].kind = NATFLOW_DPI_DOMAIN_EXACT;
    assert(rebuild() == -EINVAL);
    rules[last] = end;
    rules[last].host = "reordered.example";
    rules[last].host_len = sizeof("reordered.example") - 1;
    assert(rebuild() == -EINVAL);
    rules[last] = end;

    /* Validation must reject a duplicate even across the two indices. */
    rules[0] = rules[1];
    assert(rebuild() == -EINVAL);
    rules[0] = rules[last];
    rules[0].kind = NATFLOW_DPI_DOMAIN_EXACT;
    assert(rebuild() == -EINVAL);
    rules[0] = first;
    rules[last] = rules[last - 1];
    assert(rebuild() == -EINVAL);
    printf("PASS: %zu rules, label boundaries, full collisions and duplicates\n", ARRAY_SIZE(rules));
    return 0;
}
"""
with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    source = directory / "domain.c"
    source.write_text(model)
    binary = directory / "domain"
    subprocess.run(shlex.split(os.environ.get("CC", "cc")) +
                   ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(binary)],
                   check=True)
    subprocess.run([str(binary)], check=True)
