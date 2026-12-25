#!/usr/bin/env python3
"""Run the production CLI against simulated natflow devices without root."""
import json
import os
from pathlib import Path
import shlex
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
static unsigned controls, histories, scans, written, reads;
static const char select_dpi[] = "dpi=1\n";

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
        file = (mode("generation") && controls > 1) ||
               (mode("changing") && controls % 2 == 0) ? "next" : "ctl";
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
    assert(fd == current && n == sizeof(select_dpi) - 1 - written);
    assert(!memcmp(select_dpi + written, buf, n));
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
    if (fd == current) assert(written == sizeof(select_dpi) - 1);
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
    if (mode("changing")) assert(controls == 6 && scans == 3 && histories == 3);
    if (mode("stale")) assert(histories == 2 && scans == 1);
    if (mode("generation")) assert(histories == 2 && scans == 2);
}
"""

ctl = """# Version: test
#    history_enable=0|1 history_capacity=N history_clear
enable=1
catalog_revision=3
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
    paused = ctl.replace("history_enable=1", "history_enable=0")
    data("", h, paused)
    assert run()["meta"]["history_mode"] == "paused" and run()["apps"][0]["total"]["connections"] == "5"
    data("", h, paused.replace("allocated=1", "allocated=0"))
    out = run(mode="nohistory")
    assert out["meta"]["history_mode"] == "disabled" and out["apps"] == out["user_apps"] == []
    data(live, h)
    for mode in ("stale", "generation"):
        out = run(mode=mode)
        assert [a["app_id"] for a in out["apps"]] == [4, 4097]
        assert out["apps"][1]["total"]["connections"] == "1"
    for mode in ("changing", "timeout", "unsupported"):
        run(mode=mode, code=1)
    print("PASS history modes, stale reads, generation switch, bounded retries and errors")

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
    data(live, h.replace("connections=5", ""))
    run(code=1)
    data(live, h, ctl.replace("history_generation=1", ""))
    run(code=1)
    for args in [["--user", "abc"], ["--app", "-1"], ["--app", "4294967296"], ["--top", "0"],
                 ["--app"], ["--top", "1x"], ["--bad"]]:
        run(*args, code=2)
    print("PASS exact 64-bit values, counter overflow, invalid records and arguments")
