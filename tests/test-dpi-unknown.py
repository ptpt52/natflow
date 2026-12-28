#!/usr/bin/env python3
"""Exercise the offline report and replay the target-side read protocol without SSH."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
tool = root / "tools/natflow-dpi-unknown.py"
rules = root / "natflow_dpi_lib.c"
client, server = "192.0.2.8", "198.51.100.9"
v6client, v6server = "2001:db8::1", "2001:db8::2"


def live(port, **extra):
    return dict({"dpi_state": "unknown", "app_id": 0, "protocol": 6, "user_ip": client,
                 "upload_dir": 0, "original": {"src": client, "sport": port, "dst": server,
                 "dport": 443, "bytes": "65535"}, "reply": {"bytes": "1"}}, **extra)


def url(port, name, kind="HTTPS", src=client, dst=server, stamp="2026-01-01 00:00:00"):
    return f'{stamp},-,{src},{port},{dst},443,-,-,{kind},-,-,"{name}/private?secret=1"\n'


with tempfile.TemporaryDirectory() as directory:
    tmp = Path(directory)
    raw, closed, log = (tmp / name for name in ("raw.json", "closed", "url.log"))
    rows = [live(1, upload_dir=1, user_ip="192.0.2.9"),
            live(2, dpi_end="transport", dpi_miss="http"), live(3), live(4), live(5),
            live(6, user_ip=None), live(7, upload_dir=None), live(8, reply={"bytes": None}),
            live(9, dpi_state="matched", app_id=1), live(10, dpi_state="pending"),
            live(11, dpi_state="untracked"), live(12, reply={"bytes": "0"})]
    data = {"meta": {"library_generation": 2}, "connections": rows, "history": [{"app_id": 0}]}
    raw.write_text(json.dumps(data))
    header = "# min_bytes=1024 recorded=3 capacity=2\n"
    first = (f"ended=100 protocol=17 user_ip={v6client} src={v6client} dst={v6server} "
             "sport=7 dport=443 upload_dir=1 upload_bytes=18446744073709551615 "
             "download_bytes=1 dpi_end=budget dpi_miss=quic\n")
    second = (f"ended=90 protocol=6 user_ip={client} src={client} dst={server} "
              "sport=5 dport=443 upload_dir=0 upload_bytes=10 download_bytes=2000 "
              "dpi_end=no_candidate dpi_miss=none\n")
    closed.write_text(header + first + second)
    log.write_text(url(1, "YouTu.Be.") + url(2, "conflict.invalid") +
                   url(3, "youtu.be") + url(3, "multiple.invalid") + url(4, "notyoutube.com") +
                   url(5, "reused.invalid") + url(7, "m.youtube.com", "QUIC", "2001:db8:0::1", v6server))

    def run(*args, offline=True, valid=True):
        opts = ["--snapshot", raw] if offline else []
        r = subprocess.run([sys.executable, tool, "--json", *opts, *args], text=True,
                           capture_output=True, cwd=tmp, env=dict(os.environ, PATH=directory + os.pathsep + os.environ["PATH"]))
        assert (r.returncode == 0) == valid and "Traceback" not in r.stderr, r.stderr
        assert "secret" not in r.stdout and "private" not in r.stdout
        if valid:
            return json.loads(r.stdout)

    opts = ["--closed", closed, "--url-log", log, "--rules", rules]
    result = run(*opts)
    meta = result["meta"]
    assert meta["library_generation"] == 2 and meta["closed"]["overwritten"] == 1
    assert meta["qualifying"] == meta["returned"] == 6 and meta["live_skipped"] == 3
    v6, reverse, conflict, multiple, missing, reused = result["connections"]
    assert v6["total_bytes"] == str(2**64) and v6["scope"] == "closed" and v6["ended_uptime"] == 100
    assert v6["dpi_miss"] == v6["host_source"] == "quic" and v6["rule_app"] == "YOUTUBE"
    assert v6["dpi_reason"] == conflict["dpi_reason"] == "domain_miss"
    assert reverse["dpi_reason"] == "unavailable"
    assert meta["by_reason"]["domain_miss"] == {"connections": 2, "total_bytes": str(2**64 + 65536)}
    assert meta["by_reason"]["unavailable"]["connections"] == 4
    assert run(*opts, "--top", "1")["meta"]["by_reason"] == meta["by_reason"]
    assert run(*opts, "--user", v6client)["meta"]["by_reason"]["domain_miss"]["connections"] == 1
    assert reverse["user_ip"] == "192.0.2.9" and reverse["src"] == client
    assert reverse["upload_bytes"] == "1" and reverse["download_bytes"] == "65535"
    assert reverse["host"] == "youtu.be" and reverse["rule_check"] == "covered"
    assert reverse["dpi_end"] == reverse["dpi_miss"] == "unavailable"
    assert conflict["log_evidence"] == "source_conflict" and conflict["host"] is None
    assert multiple["log_evidence"] == reused["log_evidence"] == "ambiguous"
    assert missing["rule_check"] == "missing" and missing["log_evidence"] == "tuple_only"
    assert run(*opts, "--top", "1")["connections"] == [v6]
    assert run(*opts, "--user", v6client)["connections"] == [v6]
    assert run("--min-bytes", "0")["meta"]["qualifying"] == 6
    assert run()["meta"]["closed"] is None
    assert "service" not in meta and "tcp_sample" not in meta
    udp_only = run(*opts, "--service", "UDP/443")
    assert udp_only["connections"] == [v6]
    assert udp_only["meta"]["service"] == dict(protocol=17, dport=443, users=1, destinations=1,
                                              upload_bytes=str(2**64 - 1), download_bytes="1")
    tcp_only = run(*opts, "--service", "tcp/443", "--top", "1")
    assert tcp_only["meta"]["service"] == dict(protocol=6, dport=443, users=2, destinations=1,
                                              upload_bytes=str(4 * 65535 + 1), download_bytes="65539")
    assert tcp_only["meta"]["qualifying"] == 5 and tcp_only["meta"]["by_quic"] == {}
    assert tcp_only["connections"] == [reverse]
    assert run(*opts, "--service", "tcp/55001")["meta"]["qualifying"] == 0
    for bad in ("443", "tcp/0", "tcp/65536", "tcp/443;id", "icmp/1", "udp/-1"):
        run("--service", bad, valid=False)
    run("--tcp-sizes", "5", "--service", "tcp/443", valid=False)
    log.write_text(url(1, "sub.youtu.be"))
    assert run(*opts)["connections"][1]["rule_check"] == "missing"

    # Replay a compact log newer than the connection's unlink time.
    ssh = tmp / "ssh"
    ssh.write_text('#!/bin/sh\ncat >request\ncat target\n')
    ssh.chmod(0o700)
    target = tmp / "target"
    prefix = closed.read_text() + "---live---\n" + raw.read_text() + "\n---log---\n"
    target.write_text(prefix + "2026-01-01 00:02:00\n120.0\n"
                      f"2026-01-01 00:01:59,{v6client},7,{v6server},443,QUIC,late.invalid\n")
    assert run("--ssh", "mock", "--with-log", offline=False)["connections"][0]["log_evidence"] == "not_found"
    target.write_text(prefix + "tuple_mode\n")
    assert run("--ssh", "mock", "--with-log", offline=False)["meta"]["log"] == "tuple_mode"

    # Rows hidden from the report still disqualify a reused original tuple.
    log.write_text(url(5, "new.invalid"))
    for other in (live(5, expired=True), live(5, dpi_state="matched", app_id=1), live(5, dpi_state="pending"),
                  live(5, dpi_state="untracked"), live(5, user_ip=None),
                  live(5, upload_dir=None), live(5, reply={"bytes": None})):
        raw.write_text(json.dumps({"connections": [other]}))
        result = run(*opts, "--min-bytes", "1", "--user", client)
        assert result["meta"]["live_skipped"] == int(other["dpi_state"] == "unknown" and not other.get("expired"))
        assert result["meta"]["qualifying"] == 1
        sample, = result["connections"]
        assert sample["scope"] == "closed" and sample["log_evidence"] == "ambiguous"
        assert sample["host"] is None and sample["rule_check"] == "unchecked"

    # Check the actual collection command for remote and local log evidence.
    raw.write_text(json.dumps({"connections": [live(5, dpi_state="matched", app_id=1)]}))
    prefix = closed.read_text() + "---live---\n" + raw.read_text() + "\n---log---\n"
    target.write_text(prefix + "2026-01-01 00:02:00\n120.0\n"
                      f"2026-01-01 00:01:30,{client},5,{server},443,HTTPS,new.invalid\n")
    for options in (("--with-log",), ("--url-log", log)):
        result = run("--ssh", "mock", *options, "--user", client, "--min-bytes", "1", offline=False)
        assert result["connections"][0]["log_evidence"] == "ambiguous"
        assert (tmp / "request").read_text().splitlines().count("natflow-dpi-usage --raw") == 1
    run("--ssh", "mock", offline=False)
    assert (tmp / "request").read_text().splitlines().count("natflow-dpi-usage --raw --app 0") == 1

    # Exercise the actual size-only capture script with a fake tcpdump.
    sample = ["--ssh", "mock", "--tcp-sizes", "2", "--service", "tcp/55001", "--min-bytes", "1"]
    for bad in (["--interface", "-x"], ["--interface", "wan;id"], ["--tcp-sizes", "301"],
                ["--tcp-sizes", "0"], ["--service", "udp/55001"]):
        run(*sample, *bad, offline=False, valid=False)
    tcp = tmp / "tcpdump"
    tcp.write_text('#!/bin/sh\nprintf "%s\\n" "$@" >tcpdump.args\ncat packets\n')
    tcp.chmod(0o700)
    (tmp / "packets").write_text(
        "".join(f"IP {client}.88 > {server}.55001: tcp {n}\n" for n in range(6)) +
        f"IP {server}.55001 > {client}.88: tcp 40\n"
        f"IP6 {v6server}.55001 > {v6client}.99: tcp 70\n"
        f"IP {client}.5 > {server}.55001: tcp 80\n"
        f"IP {client}.6 > {server}.55001: tcp 90\n"
        f"IP {client}.55001 > {server}.55001: tcp 100\n"
        "unexpected private secret\n")
    rows = [live(88, upload_dir=1), live(99, user_ip=v6client), live(55001),
            live(5, dpi_state="matched", app_id=1)]
    for entry in rows:
        entry["original"]["dport"] = 55001
    rows[1]["original"].update(src=v6client, dst=v6server)
    reused = second.replace("dport=443", "dport=55001")
    target.write_text(header + reused + reused.replace("sport=5", "sport=6").replace("ended=90", "ended=80") +
                      "---live---\n" + json.dumps({"connections": rows}) + "\n---log---\n")
    ssh.write_text('#!/bin/sh\ncat >request\n'
                   'sed -e "s|^cut .*/proc/uptime$|echo 85.00|" -e "/^echo .*snapshot---/q" request | sh -e || exit $?\n'
                   'cat target\n')
    result = run(*sample, "--interface", "lan.10", offline=False)
    assert result["meta"]["tcp_sample"] == dict(interface="lan.10", seconds_limit=2, packets=12, unparsed=1)
    sizes = {r["sport"]: r.get("tcp_sizes") for r in result["connections"]}
    assert sizes == {88: {"original": [1, 2, 3, 4], "reply": [40]},
                     99: {"original": [], "reply": [70]}, 5: None, 6: None, 55001: None}
    assert (tmp / "request").read_text().splitlines().count("natflow-dpi-usage --raw") == 1
    assert (tmp / "tcpdump.args").read_text().splitlines() == [
        "-p", "-nn", "-t", "-q", "-l", "-i", "lan.10", "-s", "128", "-c", "256", "tcp", "port", "55001"]
    tcp.write_text("#!/bin/sh\nexit 1\n")
    run(*sample, offline=False, valid=False)

    # Replay an older snapshot against the new catalog. Check that the report
    # keeps the same exact, suffix and shared-host boundaries as the library.
    hosts = {"y.qq.com": "QQ_MUSIC", "other.y.qq.com": "QQ",
             "pvp.qq.com": "HONOR_OF_KINGS", "m.pvp.qq.com": "QQ", "gp.qq.com": "GAME_FOR_PEACE",
             "df.qq.com": "DELTA_FORCE", "www.pubgmobile.com": "PUBG_MOBILE",
             "lolm.qq.com": "LOL_WILD_RIFT", "cfm.qq.com": "CROSSFIRE", "codm.qq.com": "COD_MOBILE",
             "dispatchcnglobal.yuanshen.com": "GENSHIN_IMPACT", "notyuanshen.com": None,
             "hkrpg-sdk.mihoyo.com": "HONKAI_STAR_RAIL", "other.mihoyo.com": "MIHOYO",
             "zenless.hoyoverse.com": "ZENLESS_ZONE_ZERO", "other.hoyoverse.com": "MIHOYO",
             "h55.update.netease.com": "IDENTITY_V", "ma75.update.netease.com": "SKY_CHILDREN_OF_LIGHT",
             "g18.proxima.nie.netease.com": "FANTASY_WESTWARD_JOURNEY", "other.update.netease.com": None,
             "party.163.com": "EGGY_PARTY", "mc.163.com": "MINECRAFT", "notminecraft.net": None,
             "speedm.qq.com": "QQ_SPEED", "huanle.qq.com": "HUANLE_DOUDIZHU",
             "www.toutiao.com": "TOUTIAO", "api.toutiaoapi.com": "TOUTIAO", "nottoutiao.com": None,
             "fanqienovel.com": "FANQIE_NOVEL", "api5-normal-sinfonlinea.fqnovel.com": None,
             "hongguoduanju.com": "HONGGUO_DRAMA", "novelquickapp.com": "HONGGUO_DRAMA",
             "www.capcut.cn": "JIANYING", "jimeng.jianying.com": None, "www.capcut.com": None,
             "wetype.weixin.qq.com": "WETYPE", "mp.weixin.qq.com": "WECHAT",
             "ltscsy.qq.com": "TENCENT_VIDEO", "vv.video.qq.com": "TENCENT_VIDEO",
             "finder.video.qq.com": "WECHAT", "other.video.qq.com": "QQ",
             "vcover-vt-pic.puui.qpic.cn": "TENCENT_VIDEO", "other.puui.qpic.cn": None,
             "c.y.qq.com": "QQ_MUSIC", "isure.stream.qqmusic.qq.com": "QQ_MUSIC",
             "notstream.qqmusic.qq.com": "QQ", "other.qqmusic.qq.com": "QQ",
             "gvt1.com": "GOOGLE_DOWNLOADS", "edgedl.me.gvt1.com": "GOOGLE_DOWNLOADS",
             "notgvt1.com": None, "gvt1.com.invalid": None, "gvt2.com": None,
             "cl4-cn.apple.com": "APPLE_SERVICES", "other.cl4-cn.apple.com": None,
             "c.zhangle.com": "HUATAI_SECURITIES", "m.zhangle.com": "HUATAI_SECURITIES",
             "geetest.htsc.com": "HUATAI_SECURITIES", "other.htsc.com": None, "other.zhangle.com": None,
             "gw.alipayobjects.com": "ALIPAY_RESOURCES", "appstoreisvpic.alipayobjects.com": "ALIPAY_RESOURCES",
             "other.alipayobjects.com": None, "www.alipay.com": "ALIPAY",
             "wework.qpic.cn": "WECOM", "other.qpic.cn": None, "mmbiz.qpic.cn": "WECHAT",
             "work.weixin.qq.com": "WECOM", "i.work.weixin.qq.com": "WECOM",
             "open.work.weixin.qq.com": "WECOM", "oss.work.weixin.qq.com": "WECOM",
             "other.work.weixin.qq.com": "QQ", "imap.qq.com": "QQ_MAIL", "imap.exmail.qq.com": "TENCENT_EXMAIL",
             "store-wx-apk7.lenovomm.cn": "LENOVO_SERVICES", "img.lenovomm.com": "LENOVO_SERVICES",
             "download.lenovo.com": "LENOVO_SERVICES", "sentry-lb.lenovo.com.cn": "LENOVO_SERVICES",
             "notlenovomm.cn": None, "lenovomm.com.invalid": None, "other.lenovo.com": None,
             "r.cc.cmbimg.com": "CHINA_MERCHANTS_BANK", "bill.cdcc.cmbchina.com": "CHINA_MERCHANTS_BANK",
             "notcmbchina.com": None, "cmbimg.com.invalid": None,
             "sur.telemetry.intel.com": "INTEL_SERVICES", "cache.api.intel.com": "INTEL_SERVICES",
             "dsadata.intel.com": "INTEL_DSA", "other.telemetry.intel.com": None,
             "browserplat.vivo.com.cn": "VIVO_BROWSER", "sub.browserplat.vivo.com.cn": None,
             "releases.openai.com": "OPENAI_RELEASES", "sub.releases.openai.com": None,
             "api.openai.com": "OPENAI_API", "chatgpt.com": "CHATGPT", "platform.openai.com": None,
             "storage.googleapis.com": "GOOGLE_CLOUD_STORAGE",
             "bucket.storage.googleapis.com": None, "storage.googleapis.com.invalid": None,
             "cl2-cn.apple.com": "APPLE_SERVICES", "x.cl2-cn.apple.com": None,
             "ai-remote.tenda.com.cn": "TENDA_SERVICES", "other.tenda.com.cn": None,
             "str-vcode-tracker-fenghuang-prd-bj.vivo.com.cn": "VIVO_SERVICES",
             "str-vcode-tracker-fenghuang-prd-example.vivo.com.cn": None,
             "smartsms.vivo.com.cn": "VIVO_SERVICES", "newfind.vivo.com": "VIVO_SERVICES",
             "appstoreort-stsdk.vivo.com.cn": "VIVO_APP_STORE",
             "other.vivo.com.cn": None, "x.smartsms.vivo.com.cn": None,
             "pan.baidu.com": "BAIDU_NETDISK", "cdn.bilivideo.com": "BILIBILI",
             "copilot-proxy.githubusercontent.com": "GITHUB_COPILOT",
             "avatars.githubusercontent.com": "GITHUB",
             "viewscreen.githubusercontent.com": "GITHUB",
             "collector.github.com": "GITHUB",
             "githubusercontent.com": None, "other.githubusercontent.com": None,
             "child.avatars.githubusercontent.com": None,
             "child.viewscreen.githubusercontent.com": None,
             "child.collector.github.com": None,
             "my.microsoftpersonalcontent.com": "ONEDRIVE",
             "sub.my.microsoftpersonalcontent.com": None,
             "other.microsoftpersonalcontent.com": None,
             "dns.weixin.qq.com.cn": "WECHAT", "weixin.qq.com.cn": None,
             "szextshort.weixin.qq.com": "WECHAT", "shlong.weixin.qq.com": "WECHAT",
             "short.weixin.qq.com": "WECHAT", "cube.weixinbridge.com": "WECHAT",
             "other.szextshort.weixin.qq.com": "QQ", "other.weixin.qq.com": "QQ",
             "other.weixinbridge.com": None, "child.cube.weixinbridge.com": None,
             "mobile.events.data.microsoft.com": "MICROSOFT_SERVICES",
             "other.events.data.microsoft.com": None,
             "update.googleapis.com": "GOOGLE_SERVICES", "www.googleapis.com": None,
             "ap2.googleusercontent.com": "GOOGLE_SERVICES", "ap1.googleusercontent.com": None,
             "photos.googleapis.com": "GOOGLE_PHOTOS", "child.photos.googleapis.com": None,
             "quic.cftunnel.com": "CLOUDFLARE_TUNNEL", "other.cftunnel.com": None,
             "api.cloudflareclient.com": "CLOUDFLARE_WARP", "cloudflare-ech.com": None,
             "relay.net.anydesk.com": "ANYDESK", "notnet.anydesk.com": None,
             "client.wns.windows.com": "WINDOWS_PUSH", "other.windows.com": None,
             "updates.cdn-apple.com": "APPLE_UPDATE", "other.cdn-apple.com": None,
             "android.googleapis.com": "GOOGLE_SERVICES", "child.android.googleapis.com": None,
             "release-assets.githubusercontent.com": "GITHUB",
             "runner.actions.githubusercontent.com": "GITHUB_ACTIONS",
             "npm.pkg.github.com": "GITHUB_PACKAGES", "ghcr.io": "GITHUB_PACKAGES",
             "mail.proton.me": "PROTON_MAIL", "drive.proton.me": "PROTON_DRIVE",
             "vpn-api.proton.me": "PROTON_VPN", "proton.me": None,
             "maps.google.com": "GOOGLE_MAPS", "aws.amazon.com": None,
             "clients2.googleusercontent.com": "GOOGLE_SERVICES",
             "lh3.googleusercontent.com": None, "graph.microsoft.com": "MICROSOFT_SERVICES",
             "api.udache.com": "DIDI_SERVICES", "notudache.com": None,
             "i.gtimg.cn": "TENCENT_SERVICES", "other.gtimg.cn": None,
             "p12-contacts.icloud.com.cn": "APPLE_ICLOUD", "guzzoni.apple.com": "APPLE_SIRI",
             "apple-relay.cloudflare.com": "APPLE_PCC", "cp4.cloudflare.com": "APPLE_PCC",
             "cp10.cloudflare.com": None, "a.nel.cloudflare.com": "CLOUDFLARE_NEL",
             "sub.a.nel.cloudflare.com": None, "other.nel.cloudflare.com": None,
             "alexa.amazon.com": "AMAZON_ALEXA", "sub.alexa.amazon.com": None,
             "cdn.claudeusercontent.com": "CLAUDE", "other.anthropic.com": None,
             "mars.jd.com": "JD", "ex.m.jd.com": "JD", "img11.360buyimg.com": "JD",
             "cloud.jd.com": None, "other.360buyimg.com": None, "child.mars.jd.com": None,
             "jr.jd.com": "JD_FINANCE", "aks.jdpay.com": "JD_PAY", "www.jdl.com": "JD_LOGISTICS",
             "paydns.wechatpay.cn": "WECHAT_PAY", "api.mch.weixin.qq.com": "WECHAT_PAY",
             "api2.mch.weixin.qq.com": "WECHAT_PAY", "child.api.mch.weixin.qq.com": "QQ",
             "other.mch.weixin.qq.com": "QQ", "hotpatch.cup.com.cn": "UNIONPAY",
             "map.baidu.com": "BAIDU_MAPS", "loc.map.baidu.com": "BAIDU_MAPS",
             "dispatcher.is.autonavi.com": "AMAP", "other.autonavi.com": None,
             "www.zoom.com": "ZOOM", "other.zoom.com": None,
             "worker.example.cursorvm.com": "CURSOR_VM", "example.cursor.com": "CURSOR",
             "launches.appsflyersdk.com": "APPSFLYER", "logs.ads.vungle.com": "VUNGLE",
             "other.alibaba.com": None, "other.tgalileo.com": None, "other.mi.com": None,
             "ocsp2.apple.com": "APPLE_SERVICES", "sub.ocsp2.apple.com": None,
             "datacollect.foxmail.com.cn": "FOXMAIL", "service.foxmail.com": "FOXMAIL",
             "other.foxmail.com": None, "pop.qq.com": "QQ_MAIL", "wx.mail.qq.com": "QQ_MAIL",
             "exmail.qq.com": "TENCENT_EXMAIL", "pop.exmail.qq.com": "TENCENT_EXMAIL",
             "other.exmail.qq.com": "QQ",
             "dis.gree.com": "GREE_SMART_HOME", "grih.gree.com": "GREE_SMART_HOME",
             "mqtt300.gree.com": "GREE_SMART_HOME", "mqtt303.gree.com": "GREE_SMART_HOME",
             "gree.com": None, "child.dis.gree.com": None, "mqtt999.gree.com": None,
             "example.github.io": None, "notdouyin.com": None}
    raw.write_text(json.dumps({"connections": [live(i) for i in range(100, 100 + len(hosts))]}))
    log.write_text("".join(url(i, host) for i, host in enumerate(hosts, 100)))
    report = run("--url-log", log, "--rules", rules, "--top", str(len(hosts)))
    assert {row["host"]: row["rule_app"] for row in report["connections"]} == hosts

    raw.write_text(json.dumps({"connections": [
        live(1, dpi_end="budget", dpi_miss="none", dpi_reason="no_sni"),
        live(2, dpi_end="transport", dpi_miss="tls", dpi_reason="domain_miss"),
        live(3, dpi_end="budget", dpi_miss="none", dpi_reason="no_evidence"),
        live(4, dpi_end="unavailable", dpi_miss="none", dpi_reason="unavailable"),
        live(5, dpi_end="budget", dpi_miss="none")]}))
    closed.write_text(header + first.rstrip() + " dpi_reason=domain_miss\n" +
                      second.rstrip() + " dpi_reason=no_sni\n")
    log.write_text(url(1, "youtu.be") + url(2, "test.invalid"))
    result = run(*opts, "--min-bytes", "0")
    no_sni, unlisted = result["connections"][1:3]
    assert no_sni["log_evidence"] == "source_conflict" and no_sni["host"] is None
    assert no_sni["rule_check"] == "unchecked" and unlisted["rule_check"] == "missing"
    assert result["meta"]["by_reason"] == {
        "no_sni": {"connections": 2, "total_bytes": str(65536 + 2010)},
        "no_evidence": {"connections": 1, "total_bytes": "65536"},
        "domain_miss": {"connections": 2, "total_bytes": str(2**64 + 65536)},
        "unavailable": {"connections": 2, "total_bytes": "131072"}}
    text = subprocess.check_output([sys.executable, tool, "--snapshot", raw, "--top", "1"], text=True)
    assert "dpi_reason=no_sni connections=1 total_bytes=65536" in text and "none no_sni" in text

    # Replay snapshots from before --raw exported hints, plus both kinds of
    # closed TLS evidence. The hint breakdown is a subset of reason totals.
    def tls(port, **extra):
        row = live(995, **dict({"dpi_end": "budget", "dpi_miss": "none",
                                "dpi_reason": "no_sni"}, **extra))
        row["original"]["dport"] = port
        return row

    raw.write_text(json.dumps({"connections": [
        tls(465, upload_dir=1), tls(990, dpi_miss="tls", dpi_reason="domain_miss"),
        tls(995), tls(995, protocol=17), tls(443), tls(995, dpi_end="aborted"),
        tls(995, dpi_reason="no_evidence", dpi_hint="POP3S"),
        tls(995, dpi_miss="http", dpi_reason="domain_miss")]}))
    v6tls = first.replace("protocol=17", "protocol=6").replace("443", "993").replace("quic", "tls")
    closed.write_text(header + v6tls + second.replace("443", "995").rstrip() + " dpi_reason=no_sni\n")
    result = run("--closed", closed, "--min-bytes", "0")
    assert [r.get("dpi_hint") for r in result["connections"]] == [
        "IMAPS", None, "SMTPS", "FTPS", "POP3S", None, None, None, None, "POP3S"]
    hints = result["meta"]["by_hint"]
    assert hints == {name: {"connections": n, "total_bytes": str(size)} for name, n, size in
                     [("IMAPS", 1, 2**64), ("POP3S", 2, 65536 + 2010),
                      ("FTPS", 1, 65536), ("SMTPS", 1, 65536)]}
    assert run("--closed", closed, "--min-bytes", "0", "--top", "1")["meta"]["by_hint"] == hints
    assert run("--closed", closed, "--user", v6client)["meta"]["by_hint"] == {"IMAPS": hints["IMAPS"]}
    text = subprocess.check_output([sys.executable, tool, "--snapshot", raw], text=True)
    assert "dpi_hint=POP3S connections=1 total_bytes=65536" in text and " POP3S\n" in text

    def telegram(port, dst, **extra):
        row = live(port, dpi_end="budget", dpi_miss="none", dpi_reason="no_evidence")
        row["original"]["dst"] = dst
        row.update(extra)
        return row

    raw.write_text(json.dumps({"connections": [
        telegram(1, "149.154.175.50"), telegram(2, "149.154.176.0"),
        telegram(3, "149.154.175.50", protocol=17, dpi_hint="TELEGRAM"),
        telegram(4, "91.108.56.1", dpi_end="aborted"),
        telegram(5, "91.108.56.1", reply={"bytes": "0"}),
        telegram(6, "91.108.56.1", dpi_reason="no_sni")]}))
    tg6 = v6tls.replace(v6server, "2001:b28:f23f::1").replace("993", "5222").replace(
        "dpi_miss=tls", "dpi_miss=none dpi_reason=no_evidence")
    closed.write_text(header + tg6 + second)
    report = run("--closed", closed, "--min-bytes", "0", "--top", "1")
    assert report["connections"][0]["dpi_hint"] == "TELEGRAM"
    assert report["meta"]["by_hint"] == {
        "TELEGRAM": {"connections": 2, "total_bytes": str(2**64 + 65536)}}

    def udp(port, **fields):
        return live(port, **dict({"protocol": 17, "dpi_end": "budget", "dpi_miss": "none",
                                  "dpi_reason": "no_evidence"}, **fields))

    details = ["no_initial", "unsupported_version", "parse_failed", "incomplete"]
    raw.write_text(json.dumps({"connections": [udp(i, dpi_quic=q) for i, q in enumerate(details, 1)] +
                               [udp(9), udp(10, dpi_reason="no_sni"), live(11)]}))
    fragment = first.replace("dpi_miss=quic", "dpi_miss=none dpi_reason=no_evidence dpi_quic=incomplete")
    closed.write_text(header + first + fragment.replace("sport=7", "sport=8"))
    result = run("--closed", closed)
    quic = result["meta"]["by_quic"]
    assert quic == {q: {"connections": 2 if q == "incomplete" else 1,
                        "total_bytes": str(2**64 if q == "domain_miss" else
                                           2**64 + 65536 if q == "incomplete" else 65536)}
                    for q in details + ["no_sni", "domain_miss", "unavailable"]}
    assert result["connections"][1]["dpi_quic"] == "incomplete"
    assert run("--closed", closed, "--top", "1")["meta"]["by_quic"] == quic
    assert run("--closed", closed, "--user", v6client)["meta"]["by_quic"]["incomplete"]["connections"] == 1
    assert run("--min-bytes", "65537")["meta"]["by_quic"] == {}
    text = subprocess.check_output([sys.executable, tool, "--snapshot", raw], text=True)
    assert "udp443=no_initial connections=1 total_bytes=65536" in text
    tunnel = udp(12, dpi_quic="no_initial")
    tunnel["original"]["dport"] = 7844
    raw.write_text(json.dumps({"connections": [udp(1, dpi_quic="no_initial"), tunnel]}))
    closed.write_text(header + second + fragment.replace("dport=443", "dport=7844"))
    mixed = run("--closed", closed, "--top", "1")["meta"]
    assert mixed["quic_ports"] == [443, 7844]
    assert mixed["by_quic"]["no_initial"] == {"connections": 2, "total_bytes": "131072"}
    filtered = run("--closed", closed, "--service", "udp/7844")["meta"]
    assert filtered["quic_ports"] == [7844] and filtered["by_quic"]["incomplete"]["connections"] == 1
    assert filtered["by_quic"]["no_initial"]["connections"] == 1
    text = subprocess.check_output([sys.executable, tool, "--snapshot", raw], text=True)
    assert "quic=no_initial connections=2" in text and "udp443=" not in text
    text = subprocess.check_output([sys.executable, tool, "--snapshot", raw, "--service", "udp/7844"], text=True)
    assert "udp7844=no_initial connections=1" in text
    tunnel["original"]["dport"] = 7845
    raw.write_text(json.dumps({"connections": [tunnel]}))
    run(valid=False)
    for bad in (udp(1, dpi_quic="invalid"), udp(2, dpi_quic="incomplete", protocol=6),
                udp(3, dpi_quic="no_initial", dpi_reason="no_sni")):
        raw.write_text(json.dumps({"connections": [bad]}))
        run(valid=False)
    raw.write_text(json.dumps({"connections": []}))
    closed.write_text(header + first)
    run("--closed", closed, valid=False)
    run("--rules", rules, valid=False)
    for invalid in ([], {"connections": [live(1, dpi_end="aborted")]},
                    {"connections": [live(1, dpi_reason="no_sni")]},
                    {"connections": [live(1, dpi_end="budget", dpi_miss="none", dpi_reason="unknown")]},
                    {"connections": [live(1, dpi_end="budget", dpi_miss="tls", dpi_reason="no_sni")]},
                    {"connections": [live(1, dpi_end="unavailable", dpi_miss="none", dpi_reason="no_evidence")]},
                    {"connections": [live(1, upload_dir=2)]}, {"connections": [live(1, app_id=1)]}):
        raw.write_text(json.dumps(invalid))
        run(valid=False)
print("PASS unknown report, direction, thresholds, IPv6, stale/conflicting evidence and legacy snapshots")
