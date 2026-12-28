#!/usr/bin/env python3
"""Run the production CLI against simulated natflow devices without root."""
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
# Replace only calls from the CLI. The files hold actual wire-format records.
devices = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int __real_open(const char *, int, ...);
ssize_t __real_read(int, void *, size_t);
int __real_close(int);
static int current = -1, history = -1, at_eof;
static unsigned catalogs, controls, histories, scans, written, reads;
static const char *select_dpi;

static int mode(const char *s) { return !strcmp(getenv("MODE"), s); }

int __wrap_open(const char *path, int flags, ...)
{
    const char *file;
    int fd;
    assert(current == -1 && history == -1);
    at_eof = reads = written = 0;
    if (!strcmp(path, "/dev/natflow_dpi_ctl")) {
        assert((flags & O_ACCMODE) == O_RDONLY);
        controls++;
        file = ((mode("generation") || mode("reload")) && controls > 1) ||
               (mode("changing") && controls % 2 == 0) ? "next" : "ctl";
    } else if (!strcmp(path, "/dev/natflow_dpi_catalog")) {
        assert((flags & O_ACCMODE) == O_RDONLY);
        catalogs++;
        file = "catalog";
    } else if (!strcmp(path, "/dev/natflow_dpi_history")) {
        assert((flags & O_ACCMODE) == O_RDONLY);
        assert(!mode("nohistory"));
        histories++;
        file = histories == 1 ? "history" : "newhistory";
    } else {
        assert(!strcmp(path, "/dev/natflow_conntrackinfo_ctl"));
        assert((flags & O_ACCMODE) == O_RDWR);
        scans++;
        assert(scans <= histories || mode("nohistory"));
        select_dpi = mode("nohistory") || mode("paused") ? "dpi=1\n" : "dpi=usage\n";
        file = "current";
    }
    fd = __real_open(file, O_RDONLY);
    assert(fd >= 0);
    if (strstr(path, "history")) history = fd;
    if (strstr(path, "conntrack")) current = fd;
    return fd;
}

ssize_t __wrap_write(int fd, const void *buf, size_t n)
{
    static int writes;
    assert(fd == current && n == strlen(select_dpi) - written);
    assert(!memcmp(select_dpi + written, buf, n));
    if (mode("legacy") && !strcmp(select_dpi, "dpi=usage\n")) {
        select_dpi = "dpi=1\n";
        errno = EINVAL;
        return -1;
    }
    if (mode("unsupported")) { errno = EOPNOTSUPP; return -1; }
    if (mode("short")) {
        writes++;
        if (writes == 1) { errno = EINTR; return -1; }
        if (writes == 3) { written = 0; errno = EAGAIN; return -1; }
        if (n > 2) n = 2;
    }
    written += n;
    return n;
}

ssize_t __wrap_read(int fd, void *buf, size_t n)
{
    ssize_t ret;
    assert(!at_eof);
    if (fd == current) assert(written == strlen(select_dpi));
    reads++;
    if (fd == current && mode("timeout")) { errno = EAGAIN; return -1; }
    if (fd == history && reads == 2 && mode("stale") && histories == 1) {
        errno = ESTALE;
        return -1;
    }
    if (mode("short")) {
        if (reads == 2) { errno = EINTR; return -1; }
        if (reads == 4) { errno = EAGAIN; return -1; }
        if (n > 3) n = 3;
    }
    ret = __real_read(fd, buf, n);
    if (ret == 0) at_eof = 1;
    return ret;
}

int __wrap_clock_gettime(clockid_t clk, struct timespec *t)
{
    static long now;
    assert(clk == CLOCK_MONOTONIC);
    if (mode("timeout") && current >= 0) now += 5;
    t->tv_sec = now;
    t->tv_nsec = 0;
    return 0;
}

int __wrap_close(int fd)
{
    if (current == fd) current = -1;
    if (history == fd) history = -1;
    return __real_close(fd);
}

__attribute__((destructor)) static void check_calls(void)
{
    assert(current == -1 && history == -1);
    if (mode("short")) assert(controls == 2 && scans == 1 && histories == 1);
    if (mode("catalog")) assert(catalogs == 1 && histories == 1 && scans == 1);
    if (mode("reload")) assert(catalogs == 2 && histories == 2 && scans == 2);
    if (mode("changing")) assert(controls == 6 && scans == 3 && histories == 3);
    if (mode("stale")) assert(histories == 2 && scans == 1);
    if (mode("generation")) assert(histories == 2 && scans == 2);
}
"""

ctl = """# Version: test
#    history_enable=0|1 history_capacity=N history_clear
enable=1
catalog_revision=5
ct_final_upload_bytes=12345
history_available=1
history_allocated=1
history_enable=1
history_capacity=4096
history_entries=1
history_generation=1
history_insert_failed=2
history_chain_full=1
history_overflow_upload_packets=10
history_overflow_upload_bytes=99999
history_overflow_download_packets=10
history_overflow_download_bytes=55555
"""
unavailable = "enable=1\ncatalog_revision=3\nhistory_available=0\n"


def history(ip, app, up, state="matched"):
    return (f"ip={ip} app_id={app} state={state} connections=5 upload_bytes={up} "
            "download_bytes=70 upload_packets=7 download_packets=8\n")


def current(ip, app, up, down, direction=0, state="matched", acct=True):
    one = f"packets=11 bytes={up} " if acct else ""
    two = f"packets=12 bytes={down} " if acct else ""
    return (f"ipv4     2 tcp      6 30 ESTABLISHED src=198.18.0.2 dst=198.19.0.2 sport=80 dport=443 {one}"
            f"src=198.19.0.2 dst=198.18.0.2 sport=443 dport=80 {two}[ASSURED] mark=0 "
            f"user_ip={ip} upload_dir={direction} app_id={app} category_id=0 dpi_state={state} use=2\n")


with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    exe = work / "usage"
    (work / "devices.c").write_text(devices)
    (work / "next").write_text(ctl.replace("generation=1", "generation=2"))
    (work / "newhistory").write_text(history("192.0.2.2", 4, 20))
    subprocess.run([*shlex.split(os.getenv("CC", "cc")), "-std=c11", "-O2", "-Wall", "-Wextra",
                    "-Werror", "-U_FORTIFY_SOURCE", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all", "-no-pie",
                    root / "tools/natflow-dpi-usage.c", work / "devices.c",
                    "-Wl,--wrap=open,--wrap=read,--wrap=write,--wrap=close,--wrap=clock_gettime",
                    "-o", exe], check=True)

    def run(*args, mode="normal", code=0, text=False):
        flags = [] if text else ["--json"]
        res = subprocess.run([exe, *flags, *args], cwd=work, env=dict(os.environ, MODE=mode),
                             capture_output=True, text=True, timeout=10)
        assert res.returncode == code, (args, mode, res.returncode, res.stderr)
        if code:
            assert not res.stdout and res.stderr
            return res.stderr
        return res.stdout if text else json.loads(res.stdout)

    def data(rows="", old="", control=ctl):
        (work / "ctl").write_text(control)
        (work / "history").write_text(old)
        (work / "current").write_text(rows)

    ipv4, ipv6 = "192.0.2.1", "2001:db8::1"
    h = history(ipv4, 4097, 100)
    live = current(ipv4, 4097, 40, 50, 1)
    data(live + current(ipv6, 4097, 3, 4) + current(ipv6, 0, 2, 3, state="unknown") +
         current(ipv6, 0, 0, 0, state="pending") +
         current("-", 0, 0, 0, "-", "untracked") + current("-", 4, 3, 4, "-") +
         current(ipv4, 4, 3, 4, "-") + current(ipv4, 4, 0, 0, acct=False),
         h + history("2001:0db8:0:0:0:0:0:1", 4097, 12))
    out = run(mode="short")
    meta = out["meta"]
    assert meta["history_mode"] == "active" and meta["history_generation"] == "1"
    assert meta["history_rows"] == 2 and meta["live_rows"] == 8
    assert meta["history_insert_failed"] == "2" and meta["history_overflow_upload_bytes"] == "99999"
    assert meta["skipped"] == {"untracked": 1, "no_user": 1, "no_direction": 1, "no_acct": 1}
    u, v, unknown, pending = out["user_apps"]
    assert u["ip"] == ipv4 and u["app_name"] == "YOUTUBE"
    assert u["total"] == dict(connections="6", upload_bytes="150", download_bytes="110",
                              upload_packets="19", download_packets="19")
    assert v["ip"] == ipv6 and v["total"]["upload_bytes"] == "15"
    assert unknown["state"] == "unknown" and pending["state"] == "pending"
    assert pending["live"]["connections"] == "1"
    app = out["apps"][0]
    assert len(out["apps"]) == 3 and "ip" not in app and app["total"]["upload_bytes"] == "165"
    assert run("--user", "2001:db8:0::1", "--app", "0x1001")["user_apps"] == [v]
    assert run("--app", "0")["user_apps"] == [unknown, pending]
    assert run("--user", "192.0.2.99")["apps"] == []
    assert "user_apps" not in run("--apps")
    assert run("--app", "4097", "--top", "1", text=True).splitlines()[1].split("\t")[:3] == [ipv4, "4097", "YOUTUBE"]
    print("PASS short reads/writes, EINTR, EAGAIN, IPv4/IPv6, DNAT, states and diagnostics")

    raw = json.loads(run("--raw", mode="short", text=True))
    assert set(raw) == {"meta", "history", "connections"}
    assert "skipped" not in raw["meta"] and "app_groups" not in raw["meta"]
    assert len(raw["history"]) == 2 and len(raw["connections"]) == 8
    assert raw["history"][1]["ip"] == ipv6 and raw["history"][0]["connections"] == "5"
    first, _, _, zero, untracked, no_user, no_dir, no_acct = raw["connections"]
    assert first["user_ip"] == ipv4 and first["app_id"] == 4097 and first["category_id"] == 0
    assert first["protocol"] == 6 and first["family"] == 4 and first["upload_dir"] == 1
    assert first["timeout"] == 30 and first["transport_state"] == "ESTABLISHED"
    assert first["assured"] and not first["unreplied"] and first["mark"] == 0
    assert first["original"] == dict(src="198.18.0.2", dst="198.19.0.2", sport=80, dport=443,
                                     packets="11", bytes="40")
    assert first["reply"] == dict(src="198.19.0.2", dst="198.18.0.2", sport=443, dport=80,
                                  packets="12", bytes="50")
    assert zero["original"]["bytes"] == "0" and untracked["dpi_state"] == "untracked"
    assert no_user["user_ip"] is None and no_dir["upload_dir"] is None
    assert no_acct["original"]["bytes"] is None and no_acct["reply"]["packets"] is None
    one = run("--raw", "--user", ipv4, "--app", "4097")
    assert one["history"] == raw["history"][:1] and one["connections"] == [first]
    if shutil.which("node"):
        example = (root / "docs/examples/dpi-usage.mjs").as_uri()
        script = f"""
            import {{ createUsageViews }} from {json.dumps(example)};
            import assert from 'node:assert/strict';
            import {{ readFileSync }} from 'node:fs';
            const snapshot = JSON.parse(readFileSync(0, 'utf8'));
            const view = createUsageViews(snapshot);
            assert.equal(view.apps[0].app_id, 4097);
            assert.equal(view.userApps.get("2001:db8::1")[0].app_id, 4097);
            assert.equal(view.selectConnections().length, 8);
            assert.equal(view.selectConnections({{ip: null}}).length, 2);
            assert.equal(view.selectConnections({{ip: "192.0.2.1"}}).length, 3);
            const selected = view.selectConnections({{ip: "2001:db8::1", app_id: 0, state: "pending", protocol: 6}});
            assert.equal(selected.length, 1);
            assert.strictEqual(selected[0], snapshot.connections[3]);
            const h = snapshot.history[0];
            const tie = createUsageViews({{history: ['pending', 'unknown'].map(state =>
                ({{...h, state, app_id: 0, app_name: null, upload_bytes: '9007199254740993'}})), connections: []}});
            assert.deepEqual(tie.apps.map(a => a.state), ['unknown', 'pending']);
            assert.equal(tie.apps[0].total.upload_bytes, '9007199254740993');
            console.log(JSON.stringify({{apps: view.apps, user_apps: [...view.userApps.values()].flat()}}));
        """
        grouped = json.loads(subprocess.check_output(["node", "--input-type=module", "-e", script],
                                                    input=json.dumps(raw), text=True))
        assert grouped["apps"] == out["apps"]
        assert len(grouped["user_apps"]) == len(out["user_apps"])
        assert all(x in out["user_apps"] for x in grouped["user_apps"])
        print("PASS JavaScript aggregation matches CLI groups")
    v6 = (live.replace("ipv4     2 tcp      6", "ipv6     10 udp      17").replace("ESTABLISHED ", "")
          .replace("198.18.0.2", "2001:db8:18::2").replace("198.19.0.2", "2001:db8:19::2")
          .replace(ipv4, ipv6).replace("category_id=0", "category_id=11"))
    icmp = ("ipv4 2 icmp 1 20 src=192.0.2.1 dst=192.0.2.2 type=8 code=0 id=1 "
            "src=192.0.2.2 dst=192.0.2.1 type=0 code=0 id=1 "
            "user_ip=- upload_dir=- app_id=0 category_id=0 dpi_state=untracked use=1\n")
    other = icmp.replace("icmp 1 20 src=192.0.2.1 dst=192.0.2.2", "unknown 253 10")
    data(v6 + icmp + other)
    a, b, c = run("--raw")["connections"]
    assert a["family"] == 6 and a["protocol"] == 17 and a["category_id"] == 11
    assert a["original"]["src"] == "2001:db8:18::2" and b["reply"]["dport"] is None
    assert b["mark"] is None and b["transport_state"] is None and not b["assured"]
    assert c["original"]["src"] is None and c["reply"]["src"] == "192.0.2.2"
    data(live * 257, h * 129)
    many = run("--raw")
    assert many["connections"] == [first] * 257 and many["history"] == raw["history"][:1] * 129
    print("PASS raw history and individual connections, nulls, filters, tuples and block boundaries")

    plain = current(ipv4, 0, 12, 34, state="unknown")
    data(plain)
    assert "dpi_end" not in run("--raw")["connections"][0]
    for end in ("budget", "transport", "no_candidate", "acct_limit", "aborted", "unavailable"):
        data(plain.replace("user_ip=", f"dpi_end={end} dpi_miss=tls user_ip="))
        conn = run("--raw")["connections"][0]
        assert conn["dpi_end"] == end and conn["dpi_miss"] == "tls" and "dpi_reason" not in conn
    for end, miss, reason in (("budget", "none", "no_sni"), ("budget", "quic", "domain_miss"),
                              ("transport", "tls", "domain_miss"), ("budget", "none", "no_evidence"),
                              ("unavailable", "none", "unavailable")):
        diag = f"dpi_end={end} dpi_miss={miss} dpi_reason={reason} "
        data(plain.replace("user_ip=", diag + "user_ip="))
        conn = run("--raw")["connections"][0]
        assert (conn["dpi_end"], conn["dpi_miss"], conn["dpi_reason"]) == (end, miss, reason)
    for bad in ("dpi_end=transport", "dpi_miss=none", 'dpi_end=x" dpi_miss=tls',
                "dpi_end=budget dpi_miss=tls dpi_miss=quic", "dpi_reason=no_sni",
                "dpi_end=transport dpi_miss=none dpi_reason=no_sni dpi_reason=no_sni",
                "dpi_end=budget dpi_miss=none dpi_reason=domain_miss",
                "dpi_end=budget dpi_miss=tls dpi_reason=no_sni",
                "dpi_end=unavailable dpi_miss=none dpi_reason=no_evidence",
                'dpi_end=budget dpi_miss=none dpi_reason=no_sni"'):
        data(plain.replace("user_ip=", bad + " user_ip="))
        run("--raw", code=1)
    print("PASS legacy and current unknown-flow evidence, reasons and inconsistent fields")

    # Only the original destination port identifies the service. A translated
    # reply source and a reversed accounting direction must not change it.
    def hinted(port, diag, row=plain):
        return row.replace("dport=443", f"dport={port}").replace("user_ip=", diag + "user_ip=")

    udp = plain.replace("tcp      6", "udp     17").replace("ESTABLISHED ", "")
    no_evidence = "dpi_end=budget dpi_miss=none dpi_reason=no_evidence "
    details = ("no_initial", "unsupported_version", "incomplete", "parse_failed")
    data("".join(hinted(443, no_evidence + f"dpi_quic={q} ", udp) for q in details) +
         hinted(443, no_evidence, udp))
    rows = run("--raw")["connections"]
    assert [r.get("dpi_quic") for r in rows] == [*details, None]
    assert all(r["app_id"] == 0 and r["dpi_state"] == "unknown" for r in rows)
    totals = run("--apps")
    data(udp * 5)
    assert run("--apps") == totals
    q = no_evidence + "dpi_quic=incomplete "
    data(hinted(7844, q, udp) + hinted(443, q, udp))
    assert [r["dpi_quic"] for r in run("--raw")["connections"]] == ["incomplete", "incomplete"]
    for bad in (hinted(443, q), hinted(7844, q), hinted(444, q, udp), hinted(443, "dpi_quic=incomplete ", udp),
                hinted(443, q.replace("incomplete", "bad"), udp),
                hinted(443, q + "dpi_quic=no_initial ", udp),
                hinted(443, q.replace("no_evidence", "no_sni"), udp),
                hinted(443, q.replace("none dpi_reason=no_evidence", "quic dpi_reason=domain_miss"), udp)):
        data(bad)
        run("--raw", code=1)
    print("PASS UDP/443 and UDP/7844 diagnostics, optional fields and unchanged application totals")

    hello = "dpi_end=budget dpi_miss=none dpi_reason=no_sni "
    missed = "dpi_end=transport dpi_miss=tls dpi_reason=domain_miss "
    ports = {465: "SMTPS", 990: "FTPS", 993: "IMAPS", 995: "POP3S"}
    for evidence in (hello, missed, "dpi_end=transport dpi_miss=tls "):
        data("".join(hinted(p, evidence) for p in ports), history(ipv4, 0, 10, "unknown"))
        snapshot = run("--raw", "--app", "0")
        assert "dpi_hint" not in snapshot["history"][0]
        assert [c["dpi_hint"] for c in snapshot["connections"]] == list(ports.values())
        assert all(c["dpi_state"] == "unknown" and not c["app_id"] and not c["category_id"]
                   for c in snapshot["connections"])
        totals = run("--apps")
        data(plain * 4, history(ipv4, 0, 10, "unknown"))
        assert run("--apps") == totals
    reverse = plain.replace("upload_dir=0", "upload_dir=1").replace("sport=443", "sport=995")
    data(hinted(993, hello, reverse) + hinted(443, hello, reverse) +
         hinted(443, hello, plain.replace("sport=80", "sport=995")) +
         hinted(995, hello, plain.replace("tcp      6", "udp     17")) +
         hinted(995, "", live) + hinted(995, "", current(ipv4, 0, 10, 20, state="pending")) +
         "".join(hinted(995, d) for d in ("", "dpi_end=budget dpi_miss=none ",
                 "dpi_end=budget dpi_miss=none dpi_reason=no_evidence ",
                 missed.replace("tls", "http"), missed.replace("tls", "quic"),
                 hello.replace("budget", "aborted"), "dpi_end=unavailable dpi_miss=tls ")))
    first_hint, *others = run("--raw")["connections"]
    assert first_hint["dpi_hint"] == "IMAPS" and all("dpi_hint" not in c for c in others)
    print("PASS TLS hints, direction, port-only negatives and unchanged accounting")

    # Exercise both sides of every prefix, including adjacent /22 ranges and
    # the unused 2001:b28:f23e::/48 between two Telegram networks.
    networks = runpy.run_path(str(root / "tools/natflow-dpi-unknown.py"))["TELEGRAM_NETWORKS"]
    assert len(networks) == 14
    rows, expected = [], []
    for net in networks:
        for addr in (net.network_address - 1, net.network_address,
                     net.broadcast_address, net.broadcast_address + 1):
            row = plain
            if addr.version == 6:
                row = (row.replace("ipv4     2", "ipv6    10").replace(ipv4, ipv6)
                       .replace("198.18.0.2", "2001:db8:18::2"))
            rows.append(hinted(443, no_evidence, row.replace("198.19.0.2", str(addr))))
            expected.append("TELEGRAM" if any(addr in n for n in networks) else None)
    data("".join(rows))
    assert [c.get("dpi_hint") for c in run("--raw")["connections"]] == expected
    tg = plain.replace("dst=198.19.0.2", "dst=149.154.175.50")
    data(hinted(80, no_evidence, tg) + hinted(5222, no_evidence, tg) +
         hinted(22, no_evidence, tg) + hinted(443, missed, tg) + hinted(443, hello, tg) +
         hinted(443, no_evidence, tg.replace("bytes=34", "bytes=0")) +
         hinted(443, no_evidence, plain.replace("src=198.19.0.2", "src=149.154.175.50")) +
         hinted(443, no_evidence, udp.replace("198.19.0.2", "149.154.175.50")) +
         hinted(443, no_evidence.replace("budget", "aborted"), tg))
    snapshot = run("--raw")["connections"]
    assert [c.get("dpi_hint") for c in snapshot] == ["TELEGRAM"] * 2 + [None] * 7
    assert all(c["dpi_state"] == "unknown" and c["app_id"] == 0 for c in snapshot)
    print("PASS Telegram prefix boundaries, original destination and negative evidence")

    data(current(ipv4, 0x6001, 3, 4).replace("category_id=0", "category_id=15"),
         history(ipv4, 0x6001, 10))
    chat = run("--raw")
    assert chat["meta"]["catalog_revision"] == 5
    assert chat["history"][0]["app_name"] == chat["connections"][0]["app_name"] == "CHATGPT"
    assert chat["connections"][0]["category_id"] == 15
    app = run("--app", "0x6001")["apps"][0]
    assert app["app_name"] == "CHATGPT" and app["total"]["upload_bytes"] == "13"

    # The standalone tools must agree with the kernel's public IDs.
    def catalog(path, kind):
        entries = re.findall(rf"^\s*NATFLOW_DPI_{kind}_(\w+) = (\w+),",
                             (root / path).read_text(), re.M)
        return {int(value, 0): name for name, value in entries if name != "UNKNOWN"}

    names = catalog("natflow_dpi.h", "APP")
    categories = catalog("natflow_dpi.h", "CATEGORY")
    assert len(names) == 369 and names == catalog("tools/natflow-dpi-event.h", "APP")
    assert len(categories) == 23 and categories == catalog("tools/natflow-dpi-event.h", "CATEGORY")
    # Without a kernel catalog the CLI only knows the original 74 labels.
    legacy_ids = {i for last in (26, 0x1006, 0x200d, 0x4004, 0x5005, 0x6006, 0x700c, 0x8001, 0x9001)
                  for i in range((last & 0xf000) + 1, last + 1)}
    assert len(legacy_ids) == 74 and legacy_ids <= names.keys()
    legacy = {i: name if i in legacy_ids else None for i, name in names.items()}
    connections = "".join(current(ipv4, i, 3, 4) for i in names)
    historical = "".join(history(ipv4, i, 10) for i in names)
    data(connections, historical)
    raw = run("--raw")
    for rows in (raw["connections"], raw["history"]):
        assert {r["app_id"]: r["app_name"] for r in rows} == legacy
    assert run("--app", "0x7007")["apps"][0]["app_name"] == "WINDOWS_UPDATE"

    # Replay the current library's catalog, without adding new fallback labels.
    entries = re.findall(r'{\s*NATFLOW_DPI_APP_(\w+),\s*NATFLOW_DPI_CATEGORY_(\w+),\s*'
                         r'\w+,\s*"(\w+)"\s*}', (root / "natflow_dpi_lib.c").read_text())
    assert [n for n, _, _ in entries] == list(names.values())
    assert all(n == label for n, _, label in entries)
    category_id = {name: i for i, name in categories.items()}
    labels = "".join(f"app_id={i} category_id={category_id[c]} name={label}\n"
                     for i, (_, c, label) in zip(names, entries))
    (work / "catalog").write_text(labels)
    control = ctl.replace("catalog_revision=5", "catalog_revision=17") + (
        "library_generation=1\nlibrary_loaded=1\nlibrary_version=19\n"
        "library_abi=1\nstate_version=1\ncatalog_apps=369\ncatalog_entries=369\n")
    data(connections, historical, control)
    raw = run("--raw", mode="catalog")
    assert raw["meta"]["catalog_revision"] == 17 and raw["meta"]["library_version"] == 19
    assert run("--app", "0x102f", mode="catalog")["apps"][0]["app_name"] == "HONGGUO_DRAMA"
    assert run("--app", "0x707c", mode="catalog")["apps"][0]["app_name"] == "JIANYING"
    assert run("--app", "0x707d", mode="catalog")["apps"][0]["app_name"] == "WETYPE"
    assert run("--app", "0xa001", mode="catalog")["apps"][0]["app_name"] == "TOUTIAO"
    assert run("--app", "0xa002", mode="catalog")["apps"][0]["app_name"] == "FANQIE_NOVEL"
    assert run("--app", "0x3020", mode="catalog")["apps"][0]["app_name"] == "HONOR_OF_KINGS"
    assert run("--app", "0x3023", mode="catalog")["apps"][0]["app_name"] == "GENSHIN_IMPACT"
    assert run("--app", "0x3024", mode="catalog")["apps"][0]["app_name"] == "LOL_WILD_RIFT"
    assert run("--app", "0x302f", mode="catalog")["apps"][0]["app_name"] == "FANTASY_WESTWARD_JOURNEY"
    assert run("--app", "0x2002", mode="catalog")["apps"][0]["app_name"] == "WECHAT"
    assert run("--app", "0x2021", mode="catalog")["apps"][0]["app_name"] == "IMAPS"
    assert run("--app", "0x2022", mode="catalog")["apps"][0]["app_name"] == "WECOM"
    assert run("--app", "0x707a", mode="catalog")["apps"][0]["app_name"] == "GOOGLE_DOWNLOADS"
    assert run("--app", "0x707b", mode="catalog")["apps"][0]["app_name"] == "ALIPAY_RESOURCES"
    assert run("--app", "0x8008", mode="catalog")["apps"][0]["app_name"] == "HUATAI_SECURITIES"
    assert run("--app", "0x7077", mode="catalog")["apps"][0]["app_name"] == "INTEL_SERVICES"
    assert run("--app", "0x7078", mode="catalog")["apps"][0]["app_name"] == "VIVO_BROWSER"
    assert run("--app", "0x7079", mode="catalog")["apps"][0]["app_name"] == "OPENAI_RELEASES"
    assert run("--app", "0x8007", mode="catalog")["apps"][0]["app_name"] == "CHINA_MERCHANTS_BANK"
    assert run("--app", "0x7075", mode="catalog")["apps"][0]["app_name"] == "GOOGLE_CLOUD_STORAGE"
    assert run("--app", "0x7076", mode="catalog")["apps"][0]["app_name"] == "TENDA_SERVICES"
    assert run("--app", "0x7049", mode="catalog")["apps"][0]["app_name"] == "VIVO_SERVICES"
    assert run("--app", "0x704a", mode="catalog")["apps"][0]["app_name"] == "VIVO_APP_STORE"
    assert run("--app", "0x201e", mode="catalog")["apps"][0]["app_name"] == "FOXMAIL"
    assert run("--app", "0x201f", mode="catalog")["apps"][0]["app_name"] == "POP3S"
    assert run("--app", "0x2020", mode="catalog")["apps"][0]["app_name"] == "TENCENT_EXMAIL"
    assert run("--app", "0x7074", mode="catalog")["apps"][0]["app_name"] == "GREE_SMART_HOME"
    assert run("--app", "0x702d", mode="catalog")["apps"][0]["app_name"] == "GOOGLE_PHOTOS"
    assert run("--app", "0x702e", mode="catalog")["apps"][0]["app_name"] == "CLOUDFLARE_TUNNEL"
    assert run("--app", "0x7039", mode="catalog")["apps"][0]["app_name"] == "GITHUB_ACTIONS"
    assert run("--app", "0x9003", mode="catalog")["apps"][0]["app_name"] == "GOOGLE_MAPS"
    assert run("--app", "0x400e", mode="catalog")["apps"][0]["app_name"] == "DIDI_SERVICES"
    assert run("--app", "0x6013", mode="catalog")["apps"][0]["app_name"] == "APPLE_PCC"
    assert run("--app", "0x9004", mode="catalog")["apps"][0]["app_name"] == "WAZE"
    assert run("--app", "0x4005", mode="catalog")["apps"][0]["app_name"] == "JD"
    assert run("--app", "0x706c", mode="catalog")["apps"][0]["app_name"] == "CURSOR_VM"
    assert run("--app", "0x8002", mode="catalog")["apps"][0]["app_name"] == "WECHAT_PAY"
    assert run("--app", "0x9006", mode="catalog")["apps"][0]["app_name"] == "BAIDU_MAPS"
    for rows in (raw["connections"], raw["history"]):
        assert {r["app_id"]: r["app_name"] for r in rows} == names
    assert run("--app", "0x3001", mode="catalog")["apps"][0]["app_name"] == "STEAM"
    assert run("--app", "0x6010", mode="catalog")["apps"][0]["app_name"] == "OPENAI_API"
    print("PASS application names in kernel, event header, raw data and app filters")

    # An upgraded library can add an application absent from the CLI binary.
    dynamic = ctl + ("library_generation=1\nlibrary_loaded=1\nlibrary_version=2\n"
                     "library_abi=1\nstate_version=1\ncatalog_apps=2\ncatalog_entries=2\n")
    labels = "app_id=1 category_id=1 name=DNS\napp_id=70000 category_id=21 name=NEW_APP\n"
    (work / "catalog").write_text(labels)
    rows = current(ipv4, 70000, 3, 4)
    old = history(ipv4, 70000, 10)
    data(rows, old, dynamic)
    raw = run("--raw", mode="catalog")
    assert raw["connections"][0]["app_name"] == raw["history"][0]["app_name"] == "NEW_APP"
    assert raw["meta"]["library_version"] == 2
    assert run(mode="short")["apps"][0]["app_name"] == "NEW_APP"
    (work / "next").write_text(dynamic.replace("library_generation=1", "library_generation=3"))
    assert run("--raw", mode="reload")["meta"]["library_generation"] == 3
    (work / "next").write_text(ctl.replace("generation=1", "generation=2"))
    data(rows, old, dynamic.replace("library_loaded=1", "library_loaded=0").replace("catalog_apps=2", "catalog_apps=0"))
    assert run("--raw")["history"][0]["app_name"] == "NEW_APP"
    for bad in [labels.replace("70000", "1"), labels.replace("NEW_APP", 'A"'), labels[:-1],
                labels.replace("NEW_APP", "A" * 48), labels.splitlines()[0] + "\n"]:
        (work / "catalog").write_text(bad)
        run("--raw", code=1)
    print("PASS live library labels, single read, rollback, generation retry and invalid catalogs")

    data(current(ipv4, 4, 100, 0) + current(ipv4, 1, 60, 0) + current(ipv6, 1, 60, 0))
    out = run("--top", "1")
    assert len(out["user_apps"]) == len(out["apps"]) == 1
    assert out["user_apps"][0]["app_id"] == 4 and out["apps"][0]["app_id"] == 1
    assert out["meta"]["user_app_groups"] == 3 and out["meta"]["app_groups"] == 2
    assert run("--apps", text=True).splitlines()[1].startswith("-\t1\tDNS\t")
    data("".join(current(f"2001:db8::{i:x}", 50000 + i, 5, 8) for i in range(1, 1501)))
    out = run()
    assert len(out["user_apps"]) == len(out["apps"]) == 1500
    assert [a["app_id"] for a in out["apps"]] == list(range(50001, 51501))
    assert out["apps"][0]["app_name"] is None
    print("PASS rankings after aggregation, deterministic ties, large snapshots and dynamic growth")

    data(live, h, control=unavailable)
    out = run(mode="nohistory")
    assert out["meta"]["history_mode"] == "unavailable" and out["apps"][0]["total"]["upload_bytes"] == "50"
    assert run("--raw", mode="nohistory")["history"] == []
    paused = ctl.replace("history_enable=1", "history_enable=0")
    data("", h, paused)
    paused_report = run(mode="paused")
    assert paused_report["meta"]["history_mode"] == "paused" and paused_report["apps"][0]["total"]["connections"] == "5"
    data("", h, paused.replace("allocated=1", "allocated=0"))
    out = run(mode="nohistory")
    assert out["meta"]["history_mode"] == "disabled" and out["apps"] == out["user_apps"] == []
    data(live, h)
    for mode in ("stale", "generation"):
        out = run(mode=mode)
        assert [a["app_id"] for a in out["apps"]] == [4, 4097]
        assert out["apps"][1]["total"]["connections"] == "1"
        fresh = run("--raw", mode=mode)
        assert [x["app_id"] for x in fresh["history"]] == [4] and fresh["connections"] == [first]
    for mode in ("changing", "timeout", "unsupported"):
        run(mode=mode, code=1)
        run("--raw", mode=mode, code=1)
    print("PASS history modes, stale reads, generation switch, bounded retries and errors")

    # A sub-second live timeout also prints 0. Only an explicit marker means expired.
    last = live.replace("6 30 ", "6 0 ")
    expired = last.replace("user_ip=", "expired=1 user_ip=")
    data(last, h)
    initial = run()
    assert run(mode="legacy") == initial
    assert "expired" not in run("--raw", mode="legacy")["connections"][0]
    data(expired, h)
    waiting = run(mode="short")
    row = waiting["apps"][0]
    assert row["total"] == initial["apps"][0]["total"]
    assert row["settling"] == initial["apps"][0]["live"]
    assert row["live"]["connections"] == "0" and row["history"]["connections"] == "5"
    assert waiting["meta"]["expired_rows"] == 1 and waiting["meta"]["live_rows"] == 0
    data("", h.replace("connections=5", "connections=6").replace("upload_bytes=100", "upload_bytes=150")
         .replace("download_bytes=70", "download_bytes=110").replace("upload_packets=7", "upload_packets=19")
         .replace("download_packets=8", "download_packets=19"))
    assert run()["apps"][0]["total"] == row["total"]
    data(last + expired, h)
    mixed = run()
    raw = run("--raw", mode="short")
    assert len(raw["connections"]) == 2 and raw["connections"][1]["expired"] is True
    assert raw["meta"]["live_rows"] == 1 and raw["meta"]["expired_rows"] == 1
    if shutil.which("node"):
        script = f"""
            import {{ createUsageViews }} from {json.dumps(example)};
            import assert from 'node:assert/strict';
            import {{ readFileSync }} from 'node:fs';
            const raw = JSON.parse(readFileSync(0, 'utf8'));
            const view = createUsageViews(raw);
            assert.deepEqual(view.connections, [raw.connections[0]]);
            assert.deepEqual(view.selectConnections({{ip: "{ipv4}"}}), view.connections);
            assert.equal(view.selectConnections({{protocol: 6}}).length, 1);
            console.log(JSON.stringify([view.apps, view.userApps.get("{ipv4}")]));
        """
        grouped = json.loads(subprocess.check_output(["node", "--input-type=module", "-e", script],
                                                    input=json.dumps(raw), text=True))
        assert grouped == [mixed["apps"], mixed["user_apps"]]
    for marker in ("expired=0", "expired=1 expired=1"):
        data(expired.replace("expired=1", marker))
        run(code=1)
        run("--raw", code=1)
    data(last + expired, history(ipv4, 4097, 2**64 - 80))
    run(code=1)
    print("PASS usage-only expiry, fallback, settlement totals and active connection filters")

    max64 = 2**64 - 1
    data(current(ipv4, 4294967295, max64, max64) + current(ipv6, 1, max64, 0))
    app = run()["apps"][0]
    assert app["app_id"] == 4294967295 and app["total"]["upload_bytes"] == str(max64)
    for bad in [live.rstrip(), live.replace("bytes=40", ""), live.replace("packets=11", "packets=-1"),
                live.replace("4097", "4294967296"), live.replace(ipv4, "broken"),
                live.replace("40 ", f"{max64 + 1} "), live.replace("matched", "bad"),
                live.replace("user_ip=", "obsolete="), live.replace("app_id=", "app_id=1 app_id="),
                live.replace("mark=", "mark=\0"), "x" * 65536]:
        data(bad)
        run(code=1)
    for user in (ipv4, ipv6):
        data(live, history(user, 4097, max64))
        run(code=1)
        assert run("--raw")["history"][0]["upload_bytes"] == str(max64)
    for bad in [live.replace("sport=80", "sport=65536"), live.replace("category_id=0", ""),
                live.replace("ESTABLISHED", 'SYN"BAD'), live.replace("mark=0", "mark=-1"),
                live.replace("src=198.18.0.2", "src=bad"), live.replace("dport=443", ""),
                live.replace("tcp      6", "tcp      256"), live.replace("src=", "src=1 src=")]:
        data(live + bad, h)
        run("--raw", code=1)
    run("--raw", "--apps", code=2)
    run("--raw", "--top", "3", code=2)
    data(live, h.replace("connections=5", ""))
    run(code=1)
    data(live, h, ctl.replace("history_generation=1", ""))
    run(code=1)
    for args in [["--user", "abc"], ["--app", "-1"], ["--app", "4294967296"], ["--top", "0"],
                 ["--app"], ["--top", "1x"], ["--bad"]]:
        run(*args, code=2)
    print("PASS exact 64-bit values, counter overflow, invalid records and arguments")
