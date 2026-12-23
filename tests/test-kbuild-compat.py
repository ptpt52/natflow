#!/usr/bin/env python3
"""Run the real Makefile probes against small target header trees."""
from pathlib import Path
import subprocess
import tempfile


root = Path(__file__).resolve().parents[1]
region = "NATFLOW_HAVE_IP_SET_REGION_LOCK"
hooks = "NATFLOW_NF_HOOKS_HAVE_FAMILY_ARRAYS"


def check(tree, flags, expected):
    result = subprocess.run(
        ["make", "-s", "--no-print-directory", "-f", str(root / "Makefile"), "-f", "-",
         f"srctree={tree}", f"EXTRA_CFLAGS={flags}", "show-probes"],
        input="""show-probes:
\t@echo $(CFLAGS_natflow_common.o) $(CFLAGS_natflow_qos.o)
""", cwd=tree, text=True, stdout=subprocess.PIPE, check=True)
    assert result.stdout.split() == expected, (flags, result.stdout, expected)


with tempfile.TemporaryDirectory() as tmp:
    tree = Path(tmp)
    ipset = tree / "include/linux/netfilter/ipset/ip_set.h"
    netfilter = tree / "include/net/netns/netfilter.h"
    ipset.parent.mkdir(parents=True)
    netfilter.parent.mkdir(parents=True)
    check(tree, "", [])
    ipset.write_text("struct ip_set_type_variant {};\n")
    check(tree, "", [f"-D{region}=0"])
    ipset.write_text("struct ip_set_type_variant { bool region_lock; };\n")
    netfilter.write_text("struct nf_hook_entries *hooks_ipv4[5];\n")
    auto = [f"-D{region}=1", f"-D{hooks}=1"]
    check(tree, "", auto)
    for opt in ("-D", "-D ", "-D  \t"):
        check(tree, f"-Wall {opt}{region}=0", auto[1:])
        check(tree, f"{opt}{hooks}=0 -O2", auto[:1])
        check(tree, f"{opt}{region} {opt}{hooks}=1", [])
        check(tree, f"{opt}{region}_OTHER=0 {opt}{hooks}_OTHER", auto)
    print("PASS Kbuild ipset and Netfilter header probes, split and joined -D overrides")
