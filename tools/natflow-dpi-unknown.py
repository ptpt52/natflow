#!/usr/bin/env python3
"""Rank unknown connections using one Natflow snapshot and optional host evidence."""
import argparse
from collections import Counter
import csv
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network
import json
from pathlib import Path
import re
import subprocess
import sys


# Read completed rows first. A connection that unlinks in between can be
# missed for one poll, but it cannot be counted in both tables for that poll.
READ = r"""
set -e
if test -c /dev/natflow_dpi_unknown; then cat /dev/natflow_dpi_unknown; fi
echo '---live---'
natflow-dpi-usage --raw{app_filter}
echo
echo '---log---'
"""

# Opt in to a bounded observation before taking the snapshot. Only validated
# interface names and decimal integers are substituted. Never request a pcap,
# verbose decoding, ASCII or hex dumps. Keep only numeric endpoints and sizes.
READ_SIZES = r"""
set -e
cut -d' ' -f1 /proc/uptime
packets=$(LC_ALL=C timeout -s INT %d tcpdump -p -nn -t -q -l -i %s -s 128 -c 256 tcp port %d) ||
    { rc=$?; test "$rc" = 124 || exit "$rc"; }
printf '%%s\n' "$packets" | awk '
    /^IP6? / && $2 ~ /^[0-9a-fA-F:.]+$/ && $3 == ">" && $4 ~ /^[0-9a-fA-F:.]+:$/ &&
        $5 == "tcp" && $6 ~ /^[0-9]+$/ { sub(/:$/, "", $4); print $2, $4, $6; next }
    NF { print "-" }'
echo '---snapshot---'
"""

# Never transfer URI, query string, MAC or cookies. X-WRT tuple mode 0
# stores the original direction even for DNAT. Ignore malformed log lines.
READ_LOG = r"""
if ! test -r /tmp/url.log; then echo 'unavailable'
elif test "$(cat /proc/sys/urllogger_store/tuple_type)" != 0; then echo 'tuple_mode'
else
    date '+%Y-%m-%d %H:%M:%S'
    cut -d' ' -f1 /proc/uptime
    awk -F, 'NF>=12 && ($9=="HTTPS" || $9=="QUIC" || $9=="HTTP") &&
        $1 ~ /^[0-9: -]+$/ && $3 ~ /^[0-9a-fA-F:.]+$/ && $5 ~ /^[0-9a-fA-F:.]+$/ &&
        $4 ~ /^[0-9]+$/ && $6 ~ /^[0-9]+$/ {
        sub(/^"/,"",$12)
        split($12,h,"[/?:#]")
        if (h[1] ~ /^[A-Za-z0-9._-]+$/ && length(h[1])<=254)
            print $1 "," $3 "," $4 "," $5 "," $6 "," $9 "," h[1]
    }' /tmp/url.log
fi
"""

SOURCES = {"HTTP": ("http", 6), "HTTPS": ("tls", 6), "QUIC": ("quic", 17)}
ENDS = {"unavailable", "budget", "transport", "acct_limit", "no_candidate", "aborted"}
REASONS = ("no_sni", "domain_miss", "no_evidence", "unavailable")
QUIC_PORTS = (443, 7844)
QUIC_DETAILS = ("no_initial", "unsupported_version", "incomplete", "parse_failed")
TLS_HINTS = {465: "SMTPS", 990: "FTPS", 993: "IMAPS", 995: "POP3S"}
# Keep in sync with telegram_address() in natflow-dpi-usage.c.
TELEGRAM_NETWORKS = tuple(map(ip_network, (
    "91.108.56.0/22", "91.108.4.0/22", "91.108.8.0/22", "91.108.16.0/22",
    "91.108.12.0/22", "149.154.160.0/20", "91.105.192.0/23", "91.108.20.0/22",
    "185.76.151.0/24", "2001:b28:f23d::/48", "2001:b28:f23f::/48",
    "2001:67c:4e8::/48", "2001:b28:f23c::/48", "2a0a:f280::/32",
)))
DATE = "%Y-%m-%d %H:%M:%S"


def uint(value, limit=2**64 - 1):
    if not re.fullmatch(r"[0-9]{1,20}", str(value)) or int(value) > limit:
        raise ValueError("invalid unsigned counter or port")
    return int(value)


def address(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("expected an unscoped IP address")
    return ip_address(value)


def tuple_key(proto, src, sport, dst, dport):
    src, dst = address(src), address(dst)
    if src.version != dst.version or proto not in (6, 17):
        raise ValueError("invalid connection tuple")
    return proto, str(src), uint(sport, 65535), str(dst), uint(dport, 65535)


def service(value):
    match = re.fullmatch(r"(tcp|udp)/([0-9]{1,5})", value.lower())
    if not match or not 1 <= int(match[2]) <= 65535:
        raise argparse.ArgumentTypeError("expected tcp/PORT or udp/PORT with a port in 1..65535")
    return (6 if match[1] == "tcp" else 17), int(match[2])


def diagnostics(r):
    if not any(k in r for k in ("dpi_end", "dpi_miss", "dpi_reason")):
        return "unavailable", "unavailable", "unavailable"
    end, miss = r.get("dpi_end"), r.get("dpi_miss")
    if end not in ENDS or miss not in ("none", "http", "tls", "quic"):
        raise ValueError("invalid diagnostic field")
    if "dpi_reason" not in r:
        # Older snapshots prove a lookup, but 'none' cannot prove SNI absence.
        return end, miss, "domain_miss" if miss != "none" else "unavailable"
    reason = r["dpi_reason"]
    if (reason not in REASONS or (reason == "domain_miss") != (miss != "none") or
            (reason == "unavailable") != (end == "unavailable")):
        raise ValueError("inconsistent diagnostic fields")
    return end, miss, reason


def flow(r, key, up, down, ended=None):
    end, miss, reason = diagnostics(r)
    user = address(r["user_ip"])
    direction = uint(r["upload_dir"], 1)
    if user.version != ip_address(key[1]).version:
        raise ValueError("inconsistent user address family")
    up, down = uint(up), uint(down)
    row = dict(scope="live" if ended is None else "closed", user_ip=str(user),
               protocol=key[0], src=key[1], sport=key[2], dst=key[3], dport=key[4],
               upload_dir=direction, upload_bytes=str(up), download_bytes=str(down),
               total_bytes=str(up + down), dpi_end=end, dpi_miss=miss, dpi_reason=reason,
               ended_uptime=ended)
    if "dpi_quic" in r:
        if (key[0] != 17 or key[4] not in QUIC_PORTS or reason != "no_evidence" or
                r["dpi_quic"] not in QUIC_DETAILS):
            raise ValueError("invalid QUIC diagnostics")
        row["dpi_quic"] = r["dpi_quic"]
    # Closed samples and older snapshots lack the optional --raw hint.
    # Recompute from the same evidence, never from correlated URL logs.
    if (key[0] == 6 and key[4] in TLS_HINTS and end not in ("aborted", "unavailable")
            and (miss == "tls" or reason == "no_sni")):
        row["dpi_hint"] = TLS_HINTS[key[4]]
    elif (key[0] == 6 and key[4] in (80, 443, 5222) and up and down
          and reason == "no_evidence" and end not in ("aborted", "unavailable")):
        dst = ip_address(key[3])
        if any(dst in network for network in TELEGRAM_NETWORKS):
            row["dpi_hint"] = "TELEGRAM"
    return row


def read_closed(text, meta):
    if not text:
        meta["closed"] = None
        return
    lines = text.splitlines()
    if not lines[0].startswith("# "):
        raise ValueError("invalid closed snapshot header")
    header = dict(item.split("=", 1) for item in lines[0][2:].split())
    info = {k: uint(header[k]) for k in ("min_bytes", "recorded", "capacity")}
    if len(lines) - 1 != min(info["recorded"], info["capacity"]):
        raise ValueError("incomplete closed snapshot")
    info["overwritten"] = max(0, info["recorded"] - info["capacity"])
    meta["closed"] = info
    for line in lines[1:]:
        r = dict(item.split("=", 1) for item in line.split())
        key = tuple_key(int(r["protocol"]), r["src"], r["sport"], r["dst"], r["dport"])
        yield key, flow(r, key, r["upload_bytes"], r["download_bytes"], uint(r["ended"]))


def read_live(data, meta, include_all=False):
    meta["live_skipped"] = 0
    for r in data["connections"]:
        # Expired tuples can still make URL attribution ambiguous, but are no longer live.
        unknown = not r.get("expired") and r["dpi_state"] == "unknown"
        if not unknown and not include_all:
            continue
        if unknown and r["app_id"] != 0:
            raise ValueError("unknown connection has a nonzero application ID")
        if r["protocol"] not in (6, 17):
            if unknown:
                meta["live_skipped"] += 1
            continue
        orig = r["original"]
        key = tuple_key(r["protocol"], orig["src"], orig["sport"], orig["dst"], orig["dport"])
        if not unknown or (r["user_ip"] is None or r["upload_dir"] is None or
                           orig["bytes"] is None or r["reply"]["bytes"] is None):
            if unknown:
                meta["live_skipped"] += 1
            # Even a non-reportable connection can reuse a sampled tuple.
            if include_all:
                yield key, None
            continue
        reply = r["reply"]
        a, b = (reply, orig) if uint(r["upload_dir"], 1) else (orig, reply)
        yield key, flow(r, key, a["bytes"], b["bytes"])


def rules(path):
    # Explicit offline comparison only. A hot-reloaded library can differ.
    source = path.read_text(encoding="utf-8")
    _, start, rest = source.partition("natflow_dpi_static_domains[] = {")
    block, end, _ = rest.partition("};")
    entries = re.findall(r'NATFLOW_DPI_STATIC_DOMAIN\("([a-z0-9.-]+)",\s*'
                         r'NATFLOW_DPI_DOMAIN_(EXACT|SUFFIX),\s*NATFLOW_DPI_APP_([A-Z0-9_]+)\)', block)
    if not start or not end or not entries or len(entries) != block.count("NATFLOW_DPI_STATIC_DOMAIN("):
        raise ValueError("cannot parse domain table in --rules")
    return entries


def candidate(host, table):
    for name, kind, app in table:
        if host == name or (kind == "SUFFIX" and host.endswith("." + name)):
            return app
    return None


def log_rows(lines, compact):
    for row in csv.reader(lines):
        if not compact:
            if len(row) != 12:
                continue
            row = [row[i] for i in (0, 2, 3, 4, 5, 8, 11)]
        if len(row) != 7 or row[5] not in SOURCES:
            continue
        source, proto = SOURCES[row[5]]
        host = re.split(r"[/?:#]", row[6], 1)[0].lower().rstrip(".")
        if not re.fullmatch("[a-z0-9._-]{1,253}", host):
            continue
        try:
            stamp = datetime.strptime(row[0], DATE)
            key = tuple_key(proto, *row[1:5])
        except ValueError:
            continue
        yield key, stamp, source, host


def correlate(selected, counts, log, clock, meta, table):
    wanted = {key: row for key, row in selected if counts[key] == 1}
    hosts = {}
    for key, stamp, source, host in log:
        row = wanted.get(key)
        if not row:
            continue
        if clock and row["ended_uptime"] is not None:
            now, uptime = clock
            if stamp > now - timedelta(seconds=max(0, uptime - row["ended_uptime"])) + timedelta(seconds=1):
                continue
        # Keep one candidate or mark ambiguity. Never pick a winner on tuple reuse.
        if key not in hosts:
            hosts[key] = source, host
        elif hosts[key] != (source, host):
            hosts[key] = None
    for key, row in selected:
        evidence = meta["log"]
        row.update(host=None, host_source=None, rule_check="unchecked", rule_app=None)
        if evidence == "available":
            if counts[key] != 1 or (key in hosts and hosts[key] is None):
                evidence = "ambiguous"
            elif key not in hosts:
                evidence = "not_found"
            else:
                source, host = hosts[key]
                if (row["dpi_reason"] == "no_sni" or
                        row["dpi_miss"] not in ("unavailable", "none", source)):
                    evidence = "source_conflict"
                else:
                    evidence = "tuple_only"
                    row.update(host=host, host_source=source)
                    if table:
                        app = candidate(host, table)
                        row.update(rule_check="covered" if app else "missing", rule_app=app)
        row["log_evidence"] = evidence


def attach_sizes(text, selected, counts, meta, args):
    stamp, lines = text.split("\n", 1)
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", stamp):
        raise ValueError("invalid TCP sample start time")
    started = int(stamp.split(".")[0])
    port = args.service[1]
    # With identical ports either endpoint could be the original source.
    wanted = {key: row for key, row in selected if counts[key] == 1 and key[2] != port
              and (row["ended_uptime"] is None or row["ended_uptime"] >= started)}
    packets = lines.splitlines()
    invalid = 0
    for line in packets:
        try:
            src, dst, size = line.split()
            src, sport = src.rsplit(".", 1)
            dst, dport = dst.rsplit(".", 1)
            size = uint(size)
            reply = int(sport) == port
            if reply:
                src, sport, dst, dport = dst, dport, src, sport
            key = tuple_key(6, src, sport, dst, dport)
        except ValueError:
            invalid += 1
            continue
        if not size:
            continue
        row = wanted.get(key)
        if row is not None:
            sizes = row.setdefault("tcp_sizes", {"original": [], "reply": []})
            direction = sizes["reply" if reply else "original"]
            if len(direction) < 4:
                direction.append(size)
    meta["tcp_sample"] = dict(interface=args.interface, seconds_limit=args.tcp_sizes,
                              packets=len(packets), unparsed=invalid)


def collect(args):
    meta = {"log": "disabled", "min_bytes": str(args.min_bytes)}
    log, clock = (), None
    check_reuse = args.with_log or args.url_log is not None or bool(args.tcp_sizes)
    if args.snapshot:
        if args.snapshot == "-":
            data = json.load(sys.stdin)
        else:
            with Path(args.snapshot).open(encoding="utf-8") as f:
                data = json.load(f)
        closed = args.closed.read_text() if args.closed else ""
    else:
        cmd = ["sh", "-s"]
        if args.ssh:
            ssh = ["ssh", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
                   "-oClearAllForwardings=yes", "-oConnectTimeout=8"]
            if args.ssh_config:
                ssh.extend(["-F", str(args.ssh_config)])
            cmd = ssh + ["--", args.ssh] + cmd
        request = READ.format(app_filter="" if check_reuse else " --app 0")
        if args.tcp_sizes:
            request = READ_SIZES % (args.tcp_sizes, args.interface, args.service[1]) + request
        result = subprocess.run(cmd, input=request + (READ_LOG if args.with_log else ""),
                                text=True, encoding="utf-8", capture_output=True,
                                timeout=60 + (args.tcp_sizes or 0), check=True)
        output = result.stdout
        if args.tcp_sizes:
            size_log, output = output.split("---snapshot---\n", 1)
        closed, rest = output.split("---live---\n", 1)
        raw, text = rest.split("\n---log---\n", 1)
        data = json.loads(raw)
        if args.with_log:
            if text.strip() in ("unavailable", "tuple_mode"):
                meta["log"] = text.strip()
            else:
                lines = iter(text.splitlines())
                clock = datetime.strptime(next(lines), DATE), float(next(lines))
                meta["log"] = "available"
                log = log_rows(lines, True)
    if (not isinstance(data, dict) or not isinstance(data.get("connections"), list) or
            not isinstance(data.get("meta", {}), dict)):
        raise ValueError("expected a natflow-dpi-usage --raw snapshot")
    meta["library_version"] = data.get("meta", {}).get("library_version")
    meta["library_generation"] = data.get("meta", {}).get("library_generation")
    counts = Counter()
    reason_counts, reason_bytes = Counter(), Counter()
    hint_counts, hint_bytes = Counter(), Counter()
    quic_counts, quic_bytes = Counter(), Counter()
    quic_ports = set()
    selected = []
    for group in (read_closed(closed, meta), read_live(data, meta, check_reuse)):
        for key, row in group:
            if check_reuse:
                counts[key] += 1
            if row is None or int(row["total_bytes"]) < args.min_bytes:
                continue
            if args.user and str(args.user) != row["user_ip"]:
                continue
            if args.service and (key[0], key[4]) != args.service:
                continue
            reason_counts[row["dpi_reason"]] += 1
            reason_bytes[row["dpi_reason"]] += int(row["total_bytes"])
            if "dpi_hint" in row:
                hint_counts[row["dpi_hint"]] += 1
                hint_bytes[row["dpi_hint"]] += int(row["total_bytes"])
            if key[0] == 17 and key[4] in QUIC_PORTS:
                quic_ports.add(key[4])
                # Older snapshots can prove a lookup or an absent SNI, but
                # no_evidence alone says nothing about the Initial header.
                detail = row.get("dpi_quic", "unavailable")
                if row["dpi_reason"] == "no_sni" or row["dpi_miss"] == "quic":
                    detail = row["dpi_reason"]
                quic_counts[detail] += 1
                quic_bytes[detail] += int(row["total_bytes"])
            selected.append((key, row))
    meta["by_reason"] = {k: {"connections": reason_counts[k], "total_bytes": str(reason_bytes[k])}
                         for k in REASONS}
    meta["by_hint"] = {k: {"connections": hint_counts[k], "total_bytes": str(hint_bytes[k])}
                       for k in (*TLS_HINTS.values(), "TELEGRAM") if hint_counts[k]}
    meta["quic_ports"] = sorted(quic_ports)
    meta["by_quic"] = {k: {"connections": quic_counts[k], "total_bytes": str(quic_bytes[k])}
                       for k in QUIC_DETAILS + ("no_sni", "domain_miss", "unavailable") if quic_counts[k]}
    selected.sort(key=lambda p: (-int(p[1]["total_bytes"]), p[0]))
    meta["qualifying"] = len(selected)
    if args.service:
        proto, port = args.service
        meta["service"] = dict(protocol=proto, dport=port,
                               users=len({r["user_ip"] for _, r in selected}),
                               destinations=len({k[3] for k, _ in selected}),
                               upload_bytes=str(sum(int(r["upload_bytes"]) for _, r in selected)),
                               download_bytes=str(sum(int(r["download_bytes"]) for _, r in selected)))
    selected = selected[:args.top]
    meta["returned"] = len(selected)
    if args.tcp_sizes:
        attach_sizes(size_log, selected, counts, meta, args)
    table = rules(args.rules) if args.rules else None
    if args.url_log:
        meta["log"] = "available"
        with args.url_log.open(encoding="utf-8", newline="") as f:
            correlate(selected, counts, log_rows(f, False), None, meta, table)
    else:
        correlate(selected, counts, log, clock, meta, table)
    return {"meta": meta, "connections": [r for _, r in selected]}


def report(result):
    meta = result["meta"]
    info = meta["closed"]
    print("live_skipped=%d qualifying=%d returned=%d log=%s" %
          (meta["live_skipped"], meta["qualifying"], meta["returned"], meta["log"]))
    if info:
        print("closed_min_bytes={min_bytes} recorded={recorded} overwritten={overwritten}".format(**info))
    else:
        print("closed=unavailable")
    if "service" in meta:
        print("protocol={protocol} dport={dport} users={users} destinations={destinations} "
              "upload_bytes={upload_bytes} download_bytes={download_bytes}".format(**meta["service"]))
    if "tcp_sample" in meta:
        print("interface={interface} seconds_limit={seconds_limit} packets={packets} "
              "unparsed={unparsed}".format(**meta["tcp_sample"]))
    for reason, totals in meta["by_reason"].items():
        if totals["connections"]:
            print("dpi_reason=%s connections=%d total_bytes=%s" %
                  (reason, totals["connections"], totals["total_bytes"]))
    for hint, totals in meta["by_hint"].items():
        print("dpi_hint=%s connections=%d total_bytes=%s" %
              (hint, totals["connections"], totals["total_bytes"]))
    ports = meta["quic_ports"]
    label = f"udp{ports[0]}" if len(ports) == 1 else "quic"
    for detail, totals in meta["by_quic"].items():
        print("%s=%s connections=%d total_bytes=%s" %
              (label, detail, totals["connections"], totals["total_bytes"]))
    extra = " ORIGINAL_SIZES REPLY_SIZES" if "tcp_sample" in meta else ""
    print("TOTAL_BYTES UP DOWN SCOPE USER PROTO ORIGINAL_TUPLE END HOST_MISS REASON LOG HOST RULE_CHECK DPI_QUIC DPI_HINT" + extra)
    for r in result["connections"]:
        proto = "TCP" if r["protocol"] == 6 else "UDP"
        def endpoint(addr, port):
            return f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"
        orig = endpoint(r["src"], r["sport"]) + "->" + endpoint(r["dst"], r["dport"])
        host = (r["host_source"] + "/" + r["host"]) if r["host"] else "-"
        sizes = []
        if "tcp_sample" in meta:
            sizes = [",".join(map(str, r.get("tcp_sizes", {}).get(d, []))) or "-"
                     for d in ("original", "reply")]
        print(r["total_bytes"], r["upload_bytes"], r["download_bytes"], r["scope"],
              r["user_ip"], proto, orig, r["dpi_end"], r["dpi_miss"], r["dpi_reason"],
              r["log_evidence"], host, r["rule_app"] or r["rule_check"],
              r.get("dpi_quic", "-"), r.get("dpi_hint", "-"), *sizes)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--snapshot", metavar="FILE", help="offline natflow-dpi-usage --raw JSON, or -")
    mode.add_argument("--ssh", metavar="DEST", help="use an existing SSH login instead of local devices")
    p.add_argument("--ssh-config", type=Path, help="SSH client configuration for --ssh")
    p.add_argument("--closed", type=Path, help="offline /dev/natflow_dpi_unknown snapshot")
    logs = p.add_mutually_exclusive_group()
    logs.add_argument("--with-log", action="store_true", help="read X-WRT host log on target (tuple_type=0)")
    logs.add_argument("--url-log", type=Path,
                      help="local X-WRT CSV in original tuple mode")
    p.add_argument("--rules", type=Path, help="compare log hosts to a supplied natflow_dpi_lib.c")
    p.add_argument("--min-bytes", type=int, default=65536, help="minimum total bytes (default 65536)")
    p.add_argument("--top", type=int, default=20, help="maximum rows (default 20)")
    p.add_argument("--user", type=address, help="user IPv4 or IPv6 address")
    p.add_argument("--service", type=service, metavar="PROTO/PORT", help="filter by original protocol and destination port")
    p.add_argument("--tcp-sizes", type=int, metavar="SECONDS", help="observe up to 256 packets before taking a live TCP snapshot")
    p.add_argument("--interface", help="capture interface for --tcp-sizes (default br-lan)")
    p.add_argument("--json", action="store_true")
    args = p.parse_args()
    if args.interface is not None and args.tcp_sizes is None:
        p.error("--interface requires --tcp-sizes")
    if args.tcp_sizes is not None:
        if args.snapshot or not args.service or args.service[0] != 6 or not 1 <= args.tcp_sizes <= 300:
            p.error("--tcp-sizes needs a live --service tcp/PORT and 1..300 seconds")
        if args.interface is None:
            args.interface = "br-lan"
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", args.interface):
            p.error("invalid interface name")
    if args.min_bytes < 0 or args.top < 1:
        p.error("expected --min-bytes >= 0 and --top >= 1")
    if (args.closed and not args.snapshot) or (args.snapshot and args.with_log):
        p.error("use --closed with --snapshot and --with-log only on a live target")
    if args.ssh_config and not args.ssh:
        p.error("--ssh-config requires --ssh")
    if args.rules and not (args.url_log or args.with_log):
        p.error("--rules requires a host log")
    try:
        data = collect(args)
    except subprocess.CalledProcessError as exc:
        sys.exit(f"collection failed (exit {exc.returncode}): {exc.stderr.strip()}")
    except (OSError, ValueError, KeyError, TypeError, StopIteration, csv.Error, subprocess.TimeoutExpired) as exc:
        sys.exit(f"invalid or incomplete diagnostic input: {exc}")
    if args.json:
        print(json.dumps(data, separators=(",", ":")))
    else:
        report(data)


if __name__ == "__main__":
    main()
