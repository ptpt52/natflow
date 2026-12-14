#!/usr/bin/env python3
"""Exercise production speed buckets and fastnat sampling with a synthetic clock."""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--check-object", type=Path, help="also inspect an x86, ARM, arm64 or MIPS PATH object")
args = parser.parse_args()


def xmit_error(asm):
    # Track the software entry points even when a compiler emits clones.
    required = {"natflow_fastnat_ingress4", "natflow_fastnat_ingress6", "natflow_fastnat_xmit_list"}
    checked = required | {"natflow_fastnat_hw_xmit", "natflow_fastnat_account",
                          "natflow_fastnat_xmit", "natflow_fastnat_ingress", "natflow_speed_bin"}
    division = re.compile(r"\b(?:[isu]?div[bwlq]?|d?divu?|__u?div[sd]i3|__aeabi_u?[il]div(?:mod)?)\b")
    active = None
    for line in asm.splitlines():
        label = re.match(r"^\s*[0-9a-fA-F]+ <([^>]+)>:", line)
        if label:
            name = label.group(1)
            base = name.split(".", 1)[0]
            active = name if base in checked else None
            required.discard(base)
        elif active and division.search(line):
            return f"integer division in {active}"
    if required:
        return "missing " + ", ".join(sorted(required)) + ", check PATH and NETFILTER_INGRESS"


def check_disassembly_parser():
    body = ("0 <natflow_fastnat_ingress4.constprop.0>:\n 0: ret\n"
            "0 <natflow_fastnat_ingress6>:\n 0: ret\n"
            "0 <natflow_fastnat_xmit_list>:\n 0: ret\n")
    assert xmit_error(body + "0 <slow_path>:\n 0: div %rcx\n") is None
    for name in ("ingress4", "ingress6", "xmit_list"):
        assert name in xmit_error(body.replace(name, "missing"))
    for name, op in (("natflow_fastnat_hw_xmit", "divu"), ("natflow_speed_bin.isra.0", "div"),
                     ("natflow_fastnat_account", "udiv"), ("natflow_fastnat_xmit_list.cold", "__aeabi_uidiv")):
        assert xmit_error(body + f"0 <{name}>:\n 0: {op} ") == f"integer division in {name}"


def check_xmit(obj):
    cmd = shlex.split(os.environ.get("OBJDUMP", "objdump"))
    asm = subprocess.check_output([*cmd, "-dr", "--no-show-raw-insn", obj], text=True)
    if not re.search(r"file format elf\S*-(?:i386|x86-64|(?:trad)?(?:little|big)?(?:aarch64|arm|mips))\b", asm):
        raise SystemExit(f"{obj}: expected an x86, ARM, arm64 or MIPS ELF object")
    error = xmit_error(asm)
    if error:
        raise SystemExit(f"{obj}: {error}")
    print(f"PASS {obj}: no integer division in fastnat transmit code")


check_disassembly_parser()
if args.check_object:
    check_xmit(args.check_object)

root = Path(__file__).resolve().parents[1]
path = (root / "natflow_path.c").read_text()
user = (root / "natflow_user.h").read_text()
prod = user[user.index("struct natflow_speed {"):user.index("typedef struct fakeuser_data_t")]
prod += path[path.index("static void natflow_speed_merge("):path.index("static int natflow_fastnat_user_policy")]
prod += r"""
static struct natflow_speed sampled;
static natflow_fastnat_node_t natflow_fast_nat_table[1];
static unsigned long settled_bytes, settled_packets;
static void natflow_offload_keepalive(unsigned int hash, unsigned long bytes, unsigned long packets,
                                     unsigned int *bins, unsigned int *pkts, int hw, unsigned long now)
{
    assert(hash == 0);
    settled_bytes += bytes;
    settled_packets += packets;
    natflow_speed_merge(&sampled, now, bytes, packets, bins, pkts, hw);
}
"""
header = (root / "natflow_fastnat.h").read_text()
start = header.index("enum natflow_fastnat_action {")
prod += header[start:header.index("};", start) + 2] + "\n"
fastnat = (root / "natflow_fastnat.c").read_text()
prod += fastnat[fastnat.index("static __always_inline void natflow_fastnat_account"):
                fastnat.index("static __always_inline void natflow_fastnat_output_vlan(")]
start = path.index("noinline void natflow_fastnat_sample(")
prod += path[start:path.index("\n}\n", start) + 3]
# Use the real session flags and bit operations to check both directions.
header = (root / "natflow.h").read_text()
prod += header[header.index("#define NF_FF_ORIGINAL_OFFLOAD_BIT"):header.index("#define NF_FF_FAIL_BIT")]
prod += header[header.index("#define NF_FF_DIR_ORIGINAL"):header.index("#define NF_FF_DIR_MAX")]
start = header.index("static inline void simple_clear_bit(")
prod += header[start:header.index("\n}\n", start) + 3]
start = path.index("static inline void natflow_fastnat_prepare_learn(")
prod += path[start:path.index("\n}\n", start) + 3]

fixture = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint64_t u64, atomic64_t;
typedef uint32_t u32, atomic_t;
typedef unsigned long atomic_long_t;
#define atomic_long_read(p) (*(p))
#define atomic_long_cmpxchg(p, o, n) __sync_val_compare_and_swap(p, o, n)
#define atomic_add(v, p) (*(p) += (v))
#define atomic_set(p, v) (*(p) = (v))
#define atomic_read(p) ((int)*(p))
#define atomic64_add atomic_add
#define atomic64_set atomic_set
#define atomic64_read(p) (*(p))
#define unlikely(v) (v)
#define U32_MAX UINT32_MAX
#define min_t(t,x,y) ((t)(x) < (t)(y) ? (t)(x) : (t)(y))
#define div_u64(n,d) ((n)/(d))
#define time_before(a,b) ((long)((a)-(b)) < 0)
#define time_after_eq(a,b) (!time_before(a,b))
#define ulongmindiff(a,b) (time_before(a,b) ? (b)-(a) : (a)-(b))
#define cmpxchg atomic_long_cmpxchg
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define noinline
#define NATFLOW_HAVE_HW_OFFLOAD 1
static bool hwnat;
typedef struct { unsigned int status; } natflow_t;
#define NATFLOW_FF_SAMPLE_TIME 2
#define NATFLOW_FF_JIFFIES_REFRESH (HZ/4)
typedef struct {
    unsigned long jiffies, sample_jiffies;
    bool hw_offloaded;
    u32 speed_bytes[4], speed_packets[4], flow_bytes, flow_packets;
} natflow_fastnat_node_t;
"""
cases = r"""
static enum natflow_fastnat_action sample_action(unsigned int bytes, bool offloaded)
{
    natflow_fastnat_node_t *slot = natflow_fast_nat_table;
    enum natflow_fastnat_action action = NATFLOW_FF_NO_ACTION;

    slot->flow_bytes = bytes;
    slot->hw_offloaded = offloaded;
    natflow_fastnat_sample(slot, 20 * HZ, &action);
    return action;
}

static void check_actions(void)
{
    /* Two seconds at 1 and 4 Mibit/s respectively. */
    const unsigned int low = 256 * 1024, high = 1024 * 1024;
    const unsigned int checks = NF_FF_ORIGINAL_CHECK | NF_FF_REPLY_CHECK;
    const unsigned int routes = NF_FF_ORIGINAL | NF_FF_ORIGINAL_OK | NF_FF_REPLY | NF_FF_REPLY_OK;
    const unsigned int both = NF_FF_ORIGINAL_OFFLOAD | NF_FF_REPLY_OFFLOAD;
    const unsigned int initial = checks | routes | NF_FF_TOKEN_CTRL;

    assert(sample_action(high, false) == NATFLOW_FF_NO_ACTION);
    hwnat = true;
    assert(sample_action(high, true) == NATFLOW_FF_NO_ACTION);
    assert(sample_action(high, false) == NATFLOW_FF_TRY_OFFLOAD);
    assert(sample_action(high - 1, false) == NATFLOW_FF_NO_ACTION);
    assert(sample_action(low, true) == NATFLOW_FF_NO_ACTION);
    assert(sample_action(low - 1, true) == NATFLOW_FF_CLEAR_OFFLOAD);

    for (int dir = NF_FF_DIR_ORIGINAL; dir <= NF_FF_DIR_REPLY; dir++) {
        const unsigned int reverse = dir == NF_FF_DIR_ORIGINAL ?
            NF_FF_REPLY | NF_FF_REPLY_OK : NF_FF_ORIGINAL | NF_FF_ORIGINAL_OK;
        const unsigned int current = dir == NF_FF_DIR_ORIGINAL ? NF_FF_ORIGINAL_OFFLOAD : NF_FF_REPLY_OFFLOAD;
        natflow_t nf = { .status = initial };

        natflow_fastnat_prepare_learn(&nf, dir, NATFLOW_FF_NO_ACTION);
        natflow_fastnat_prepare_learn(&nf, dir, NATFLOW_FF_TCP_CLOSE);
        assert(nf.status == initial);
        natflow_fastnat_prepare_learn(&nf, dir, NATFLOW_FF_RELEARN);
        assert(nf.status == (initial & ~(checks | reverse)));
        nf.status = initial;
        natflow_fastnat_prepare_learn(&nf, dir, NATFLOW_FF_TRY_OFFLOAD);
        assert(nf.status == (initial & ~checks));
        nf.status = initial | both;
        natflow_fastnat_prepare_learn(&nf, dir, NATFLOW_FF_CLEAR_OFFLOAD);
        assert(nf.status == ((initial | both) & ~current));
        natflow_fastnat_prepare_learn(&nf, dir, NATFLOW_FF_TRY_OFFLOAD);
        assert(nf.status == ((initial | both) & ~current));
    }
}

static void check_bins(unsigned long base)
{
    /* A separate reference also checks that 64-bit jiffies are not narrowed. */
    for (unsigned long i = 0; i < 8 * HZ; ++i) {
        unsigned long now = base + i;
        assert(natflow_speed_bin(now) == now % (8 * HZ) / (2 * HZ));
    }
}

static void check_idle(void)
{
    struct natflow_speed idle = {};
    natflow_fastnat_node_t *slot = natflow_fast_nat_table;
    unsigned int bytes, pkts;
    enum natflow_fastnat_action action = NATFLOW_FF_NO_ACTION;

    natflow_speed_add(&idle, 4 * HZ, 400, 4);
    natflow_speed_add(&idle, 10 * HZ, 700, 7);
    natflow_speed_read(&idle, 16 * HZ - 1, &bytes, &pkts);
    assert(bytes == 350 && pkts == 4);
    natflow_speed_read(&idle, 16 * HZ, &bytes, &pkts);
    assert(!bytes && !pkts);

    /* Late settlement must not replay the rate from eight seconds ago. */
    slot->sample_jiffies = 4 * HZ;
    natflow_fastnat_account(slot, 4 * HZ, 0, 400);
    natflow_fastnat_sample(slot, 12 * HZ, &action);
    assert(settled_bytes == 400 && settled_packets == 1);
    natflow_fastnat_account(slot, 12 * HZ, slot->jiffies, 700);
    natflow_fastnat_sample(slot, 16 * HZ, &action);
    natflow_speed_read(&sampled, 16 * HZ, &bytes, &pkts);
    assert(bytes == 350 && pkts == 1);
    assert(settled_bytes == 1100 && settled_packets == 2);
}

static void check(unsigned long start, u64 total, unsigned int expected)
{
    struct natflow_speed speed = {};
    natflow_fastnat_node_t slot = {.sample_jiffies = start};
    unsigned int bytes, pkts, count = 0;
    u64 done = 0;
    while (done < total) {
        if (natflow_fastnat_sample_due(&slot, start)) {
            natflow_speed_merge(&speed, start, slot.flow_bytes, slot.flow_packets,
                                slot.speed_bytes, slot.speed_packets, 0);
            slot.flow_bytes = slot.flow_packets = 0;
        }
        unsigned int n = min_t(u64, 64000, total - done);
        natflow_fastnat_account(&slot, start, slot.jiffies, n);
        done += n;
        count++;
    }
    assert(natflow_fastnat_sample_due(&slot, start + 2 * HZ));
    natflow_speed_merge(&speed, start + 2 * HZ, slot.flow_bytes, slot.flow_packets,
                        slot.speed_bytes, slot.speed_packets, 0);
    assert(speed.bytes[natflow_speed_bin(start)] == total);
    natflow_speed_read(&speed, start + 4 * HZ, &bytes, &pkts);
    assert(bytes == expected && pkts == (count + 1) / 2);
    natflow_speed_read(&speed, start + 11 * HZ, &bytes, &pkts);
    assert(!bytes && !pkts);
    natflow_speed_add(&speed, start + 16 * HZ, 19, 3);
    natflow_speed_read(&speed, start + 20 * HZ, &bytes, &pkts);
    assert(bytes == 10 && pkts == 2);
}
int main(void)
{
    unsigned long t = sizeof(long) > 4 ? (unsigned long)UINT32_MAX + 1UL : 100 * HZ;
    struct natflow_speed hw = {};
    check_bins(t - 4 * HZ);
    check_bins(~0UL - 4 * HZ);
    check_idle();
    check(t - HZ, 2500000000ULL, 1250000000U);
    check(t + HZ, 6250000000ULL, 3125000000U);
    check(t + 2 * HZ, 12500000000ULL, UINT32_MAX);
    natflow_speed_merge(&hw, t + HZ, 3000000000UL, 301, NULL, NULL, 2);
    u64 bytes = 0;
    unsigned int pkts = 0;
    for (int i = 0; i < 4; i++) {
        bytes += hw.bytes[i];
        pkts += hw.packets[i];
    }
    assert(bytes == 3000000000UL && pkts == 301);
    check_actions();
    return 0;
}
"""
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "speed"
    for hz in (100, 250, 300, 1000):
        subprocess.run([*shlex.split(os.environ.get("CC", "cc")), "-Wall", "-Werror", "-O2",
                        f"-DHZ={hz}", "-x", "c", "-", "-o", exe],
                       input=fixture + prod + cases, text=True, check=True)
        subprocess.run([exe], check=True)
        print(f"PASS HZ={hz} idle bins, delayed samples, fastnat rollover, 10/25/50 Gbit/s hardware totals and offload actions")
