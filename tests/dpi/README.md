# DPI Corpus

[All tests](../README.md) · [DPI controls](../../README.md#dpi) · [Event ABI](../../tools/natflow-dpi-event.h)

## Check fixtures without root

From the repository root, validate the case files without loading a module or changing networking. This checks fixture syntax only.

```sh
tests/dpi/run-corpus.sh --check tests/dpi/cases/*.cases
```

## Run the forwarding tests on an isolated host

`run-corpus.sh` creates two network namespaces and routes IPv4 or IPv6 traffic
through the root namespace so the loaded natflow `FORWARD` hook sees each
fixture. It enables the compiled-in protocol catalog, opens the DPI queue
before injection, and checks the v3 event against the fixed catalog revision,
`app_id`, category, `rule_id=0`, original tuple and expected evidence direction.

**The runner clears event counters and queued events.** Cleanup cannot recover them. The runner temporarily changes DPI enable, inserts two interface-specific firewall rules and temporarily
enables forwarding for the selected address family. Before reporting the final
PASS, cleanup restores and verifies the DPI enable value, forwarding value,
firewall-rule removal, namespace and
veth removal, and temporary-directory removal. Signal and failure exits
attempt the same cleanup and report any failed postcondition as `CLEANUP FAIL`.

Use a disposable Linux host with `CONFIG_NATFLOW_DPI` enabled, both `natflow.ko` and `natflow_dpi_lib.ko` loaded, exclusive access to the queue, a C compiler, `awk`, `ip` with network namespace support, and `iptables` or `ip6tables` for the selected family. Run one file or the full IPv4 suite as root.

```sh
sudo tests/dpi/run-corpus.sh tests/dpi/cases/dns-ssh.cases
sudo tests/dpi/run-corpus.sh tests/dpi/cases/*.cases
```

The interface-specific firewall rules include a conntrack state match so the
selected address family has conntrack enabled even when the natflow path is
globally disabled and no other firewall or NAT rule requires conntrack.

Run the same fixtures through an IPv6 routed topology with:

```sh
sudo tests/dpi/run-corpus.sh --ipv6 tests/dpi/cases/*.cases
```

IPv6 mode uses documentation-prefix addresses, `ip6tables`, and the IPv6
forwarding sysctl. It verifies the full 16-byte original tuple in each event.

<a id="library-reload"></a>

## Library reload

Use a disposable host with module unloading enabled. Build the two production
modules first and keep the generated `Module.symvers`. The fixture below is a
separate test module. It temporarily replaces the live classifier and adds a
test-only ID to the in-memory catalog until the core is unloaded.

```sh
make -C /lib/modules/$(uname -r)/build M="$PWD/tests/dpi" modules
cc -std=c11 -O2 tools/natflow-dpi-usage.c -o /tmp/natflow-dpi-usage
sudo tests/dpi/run-corpus.sh --library ./natflow_dpi_lib.ko \
    ./tests/dpi/natflow_dpi_fixture.ko /tmp/natflow-dpi-usage
sudo tests/dpi/run-corpus.sh --ipv6 --library ./natflow_dpi_lib.ko \
    ./tests/dpi/natflow_dpi_fixture.ko /tmp/natflow-dpi-usage
```

The test requires `insmod`, `rmmod` and `cmp`. It keeps a catalog descriptor
open during replacement and checks that a matched flow retains its category.
A pending flow must finish on its next packet in the gap. A fresh flow in that
gap must stay untracked. A second owner, incompatible interface or state,
conflicting category or name and duplicate ID must all be rejected. After
rollback, `--raw` must still show `RELOAD_TEST` for the new flow and the
production library must classify new STUN traffic again. The test restores
the original library and DPI configuration. Earlier events and counters
cannot be restored.

## Connection snapshots

Run these tests on the same isolated host with `dd` and read/write access to
[`/dev/natflow_conntrackinfo_ctl`](../../README.md#conntrack).

```sh
sudo tests/dpi/run-corpus.sh --conntrack
sudo tests/dpi/run-corpus.sh --ipv6 --conntrack
```

The test reads a connection created with DPI disabled, follows an unknown UDP
flow from `pending` to `unknown`, and checks the app and category IDs for STUN
and YouTube. Clearing events preserves a pending flow. The next packet while
DPI is disabled ends its wait with `aborted`, and re-enabling DPI keeps that
result. Existing matches survive both operations. The test also checks
independent opens, invalid input, a one-byte read, mode
changes during a scan and after EOF, and repeated scans on the same fd.
Only extended rows include `user_ip` and `upload_dir`. Unknown rows also
report [the detection outcome](../../README.md#dpi-unknown). The test checks
`budget/none` for UDP, `transport/http` for an unmatched HTTP Host and
`no_candidate/none` for an invalid SOCKS5 reply. HTTP checks cover GET and
the packet parser's PUT, OPTIONS and DELETE requests. A valid but unlisted
Host should yield `domain_miss`. An invalid Host should yield `no_evidence`,
and a PUT with a known Host should still match Gmail. Library reload checks
`aborted/none`, and the packet limit test checks `acct_limit/none`.
For the client-only TCP/995 fixtures, a known SNI should match Gmail.
A complete ClientHello without
server_name should report `dpi_reason=no_sni`, an unlisted SNI should report
`domain_miss`, and a truncated extension or an empty server_name should report
`no_evidence`. The [host test](../test-dpi-tls.py) also checks every prefix.
The UDP/443 checks send eight datagrams per tuple. Short headers and version
negotiation yield `no_initial`, a v2 long header yields `unsupported_version`,
and a truncated v1 Initial yields `parse_failed`. All retain `app_id=0`.
UDP/7844 repeats the short-header and truncated Initial checks. The port
alone must never result in a Cloudflare Tunnel match.
To check late activation, keep the test flow in the slow path with the URL
logger off. Enable DPI after TCP connect, first before sending the known
ClientHello, then on a fresh tuple after the peer acknowledges its payload.
Expect Gmail in the first case and `no_evidence` in the second once the
inspection budget expires. With sampling enabled, compare the same fields
in the live dump, raw JSON and the sample after unlink.
For direction checks with SNAT and DNAT and for [bulk export](../README.md#conntrack-export),
see the gateway tests in the [test guide](../README.md#forwarding).

## Local DNS and packet limits

Locally terminated DNS has a separate IPv4 integration test.

```sh
sudo tests/dpi/run-local-dns.sh
```

It sends A and SRV queries both directly to UDP/53 and through an iptables
`REDIRECT` to an unbound local high port. All four events must retain the
original destination and port 53 and classify as DNS. Only the two A queries
for `www.youtube.com` should trigger domain lookups and increment the intent
counter. The script temporarily changes DPI enable/event state and
installs INPUT/nat rules, so it is restricted to an isolated test host and
verifies cleanup before reporting PASS.

The conntrack packet-limit lifecycle can be tested with:

```sh
sudo tests/dpi/run-corpus.sh --packet-limit
```

This IPv4-only mode temporarily enables `net.netfilter.nf_conntrack_acct` and
restores its original value during cleanup. A server-first SSH banner must
end DPI before a subsequent HTTP Host can trigger a domain lookup.
On one UDP/53 tuple it checks that
a fifth query is skipped while a valid reply can classify the flow on payload
eight. With accounting off, seven originals and one reply must close the
window after just four original inspections and one reply inspection.
The runner derives a source port from its PID to avoid reusing recent
conntracks across runs. Different destination ports separate the test flows.
The UDP count server requests a 1 MiB receive buffer for its socket so a
burst of empty datagrams can queue without changing system defaults.
The test sends 256 and 257 empty UDP datagrams on separate flows, checks that
`events_clear` resets `context_cleared_acct_limit`, and injects valid
zero-payload TCP ACKs while the socket remains open. Empty packets must not
produce an event or increment either payload-inspection counter. TCP ACK
injection requires `CAP_NET_ADMIN` for TCP repair and `CAP_NET_RAW` for its raw
IPv4 socket.

## Queue pressure and streaming

Queue-full accounting and concurrent producer traffic can be tested with:

```sh
sudo tests/dpi/run-corpus.sh --queue-pressure
sudo tests/dpi/run-corpus.sh --queue-pressure 8 32
```

The optional values are the cache limit and number of generated flows. The
runner opens one reader, does not read while the flows run concurrently, then
requires exactly `cache` valid STUN events and verifies the ctl counters:
`matches=generated`, `events=cache`, `events_lost=generated-cache`,
`events_suppressed=0`, and the corresponding STUN source counters. This mode
has the same isolated-host, state-restoration, and final cleanup
requirements as the native-machine corpus.

Concurrent reader/producer operation can be tested with:

```sh
sudo tests/dpi/run-corpus.sh --queue-stream
sudo tests/dpi/run-corpus.sh --queue-stream 64 128 16
```

The optional values are the cache limit, total generated flows, and maximum
parallel flows per producer batch. One reader continuously polls and batch
reads while each producer batch runs. Every generated port must appear exactly
once, the queue must be empty afterward, and ctl must report
`matches=events=generated` with zero suppressed or lost events. The cache must
cover at least one parallel batch.

## Case format

Each non-comment record has seven required fields and an optional eighth field for the source port.

```text
name|proto|tcp-or-udp|original-or-reply-or-either|server-port|payload|positive-or-negative[|source_port]
```

Every case uses a new connection. Positive cases require the expected source,
fixed `app_id`, category, `rule_id=0`, catalog revision, original tuple, and evidence direction. `either` is only valid for a TCP sequence whose concurrent terminal direction is intentionally unspecified. A UDP reply accepts `request-hex/reply-hex` for a single exchange. A plain hex reply uses the default one-byte zero probe. For TCP, `seq:` introduces a comma-separated client-view TCP script where `sHEX` sends, `rHEX` receives, and `xCLIENTHEX/SERVERHEX` exchanges both payloads concurrently. Negative cases
fail on any DPI event for that tuple. IPv4 and base IPv6 TCP/UDP are supported;
IPv6 extension headers are outside the supported DPI scope. Exact TCP
segmentation, non-linear skb, and long-duration soak are deferred. Failure
injection remains separate integration work. Queue pressure, stream, and
packet-limit modes currently use the IPv4 topology.

The 1,929 cases include 51 for the A-tier DNS, SSH, WireGuard,
STUN/TURN, and BitTorrent subsets, 32 positive/negative cases for the 12
B-tier text, database, IoT, RDP, and SMB native machines, 29 HTTP Host/App
parser cases for the nine fixed applications, and 13 nDPI-derived DingTalk,
QQ/OICQ, and iQIYI native application cases. The second batch adds 36 common
application hostname/payload cases and 37 NTP, SNMP, RADIUS, TFTP, LDAP, NFS,
SOCKS, and CoAP cases. Six ChatGPT cases check HTTP Host, TLS SNI, label
boundaries, separation from the OpenAI API, and the DNS protocol result.
The 62 service-domain cases exercise all 28 applications added in catalog
revision 5, the additional YouTube API hostname, exact host priority and
unrelated siblings on shared infrastructure. Library version 2 adds two TLS
positives for the Google and Apple service hosts and four negative checks
for children and siblings. That release kept catalog revision 5.
Library version 3 (catalog revision 6) adds [199 cases](cases/extended-domains.cases)
covering all 141 new rules, 48 new applications, unrelated domains, label
boundaries and fallback to the QQ parent. A separate [HTTP sequence](cases/domain-apps.cases)
checks that a PUT miss still allows a later GET to match YouTube on the same connection.
The [18 dispatch cases](cases/dispatch.cases) exercise HTTP method lengths,
invalid headers, numeric IMAP tags, SIP and RTSP requests and responses,
overlapping UDP tokens and later matches after a skipped packet.
Library version 4 (catalog revision 7) adds [203 cases](cases/catalog-v4.cases)
for 137 new rules, five parent fallbacks and 61 non-matches. The existing
HTTP check for `api.openai.com` now requires OpenAI API (0x6010), distinct
from ChatGPT (0x6001).
Library version 5 keeps catalog revision 7. Its [34 cases](cases/service-v5.cases)
cover 14 exact TLS names, two mixed-case HTTP hosts and 18 negative controls.
Library version 6 adds [10 cases](cases/service-v6.cases) for three exact
GitHub hosts, one mixed-case HTTP Host and six negative controls.
Library version 7 adds [66 synthetic cases](cases/im-v7.cases) for QQ SSO 12
traffic, SSO 13 heartbeats, WeChat MMTLS records, HTTP short links and ten
exact WeChat hosts. The 26 positives check source IDs, directions and host
priority. The 40 negatives cover truncation, inconsistent lengths, unrelated
TLS, bare markers and neighboring hostnames. No client captures are required.
Library version 8 (catalog revision 8) adds [31 cases](cases/service-v8.cases)
for Google Photos, shared Google services and Cloudflare Tunnel. They include
13 exact TLS names, a mixed-case HTTP Host, 14 negative TLS checks and three
QUIC cases. The synthetic QUIC v1 Initials use aioquic 1.3.0 with ALPN
`argotunnel` and a 1200-byte datagram. The installed test needs no Python
QUIC library. With the updated core, check that `quic.cftunnel.com` matches
on UDP/7844, an unlisted SNI on that port does not match, and the same
positive datagram sent to UDP/7845 does not match.

To check consumer isolation, open the URL queue, set a positive cache limit
and enable URL logging. Replay the positive datagram on fresh tuples to
UDP/443 and UDP/7844. Both should yield app 28718 with DPI enabled. Only
UDP/443 should produce a URL event. Disable DPI and repeat on fresh tuples.
Neither flow should match an application and only UDP/443 should log.
An older core with library v8 can match the new names on UDP/443 and TCP,
but it does not inspect QUIC on UDP/7844.

Library version 9 (catalog revision 9) adds [172 cases](cases/service-v9.cases).
The suite checks all 115 added entries via TLS SNI, ten hosts below service
suffixes, three mixed-case HTTP Host headers with ports and 44 exclusions.
The exclusions cover similar names, siblings on shared platforms, and children
of exact names. GitHub release downloads, Actions, Packages and Copilot must
retain separate results. A match identifies the endpoint, not the client process.

Library version 10 (catalog revision 10) adds [193 cases](cases/service-v10.cases).
TLS checks cover all 65 names and their children. Since v15, four Lenovo
children and two siblings match LENOVO_SERVICES under the two dedicated
domains. The other exact names still exclude children. The suite also covers
partial labels, unrelated names and mixed-case HTTP Hosts with ports.
Check Apple PCC and Cloudflare NEL separately from WARP and Tunnel.

Library version 11 (catalog revision 11) adds [591 cases](cases/service-v11.cases).
They cover all 485 new rules with TLS, 29 subdomain and fallback checks,
eight mixed-case HTTP Hosts with ports and 69 exclusions. Two WeChat Pay
merchant names take precedence over QQ. Their children still match QQ.
Three earlier packets now check distinct results for Baidu Maps and Cursor VM.
The previous exclusions for JD Cloud and shared Google endpoints remain.

To test a live upgrade on an isolated v8 core with library v10, save its 240
catalog entries. Load only the v11 classifier and check for 333 active entries.
All previous IDs, labels and categories must be unchanged. Roll back to v10
and check for 240 active entries and 333 retained names. Restore v11 and
replay the fixtures with a reader built for catalog revision 11.

Library version 12 adds [51 cases](cases/gree.cases) for MQTT 3.1, Gree
discovery, MQTT profile selection and exact host matching. All client IDs
are synthetic. A valid CONNECT outside the Gree profile must still emit
MQTT. A DNS query must still emit DNS. The [36 mail cases](cases/mail-v12.cases)
check exact host precedence and the POP3S inference on TCP/995. Only a
well-framed ClientHello followed by a ServerHello on the same connection
can emit POP3S. Check both the overall extension size and individual
extension boundaries in each direction. A client-only handshake cannot
identify the mail client.

Upgrade v11 to v12 and verify all 333 previous entries plus GREE_SMART_HOME
(28788, category 9), FOXMAIL, POP3S and TENCENT_EXMAIL (8222–8224, category 7).
A rollback to v11 must preserve 337 retained names with 333 active entries.
For Telegram address hints run [the usage test](../test-dpi-usage.py) and
[the unknown report test](../test-dpi-unknown.py). Check both sides of each
prefix and confirm the hints leave the application ID and totals unchanged.

Library version 13 retains all 337 catalog entries and revision 12. Compare
`/dev/natflow_dpi_catalog` across a v12 → v13 → v12 reload. The
[33 vivo cases](cases/service-v13.cases) check 24 service endpoints, one
store endpoint, case folding and seven names that must stay unmatched.
Replay over IPv4 and IPv6.

Library version 14 adds [18 cases](cases/service-v14.cases) for Google Cloud
Storage, Tenda, Apple and vivo. Each exact TLS name has three negative
controls. Check HTTP Host case folding and port removal, and verify that
a DNS query for `storage.googleapis.com` still emits DNS. Compare the
catalog before and after loading v14. All 337 existing entries must remain
unchanged. Expect revision 13 and 339 entries including GOOGLE_CLOUD_STORAGE
(28789, category 16) and TENDA_SERVICES (28790, category 1). After a rollback
to v13, expect 337 active entries and 339 retained names.

Library version 15 adds [36 cases](cases/service-v15.cases). Check four
suffixes at their roots, at service hosts and across label boundaries. Test
the six exact names and their children, mixed-case HTTP Hosts with ports,
and a DNS query for a bank endpoint. Check that Intel DSA and OpenAI API
stay distinct from Intel services and OpenAI downloads. Load v15 over v14
and compare all 339 existing catalog rows. Expect revision 14 and 343 rows.
On rollback to v14, expect 339 active entries and 343 retained names.

Library version 16 adds [36 service cases](cases/service-v16.cases) and
[12 mail cases](cases/mail-v16.cases). Check the Google download suffix at
label boundaries, exact Apple, WeCom, Alipay resource and Huatai hosts,
and unchanged results for adjacent services. The v4 Alipay exclusion
uses an unlisted sibling because `gw.alipayobjects.com` now identifies
`ALIPAY_RESOURCES`. A DNS query must still classify as DNS.

On TCP/993, require a complete original ClientHello followed by a complete
reply ServerHello for IMAPS (8225, category 7, payload source 37). Test a
missing or unlisted SNI, reversed order, a single valid direction, malformed
records and another port. QQ Mail, Tencent Exmail and iCloud Mail must
retain their original SNI classifications. Rerun the TCP/995 cases to check
the shared wait state. Load v16 over v15, compare all 343 previous catalog
rows and expect revision 15 with 348 entries. On rollback to v15, expect
343 active entries and 348 retained names.

Library version 17 adds [63 app cases](cases/apps-v17.cases). Exercise every
new domain, including QQ Music streams, Tencent Video media hosts and the
WeChat Channels host. Check QQ fallback on unlisted siblings and avoid
assigning shared reading and video infrastructure to a single app.
Test mixed-case HTTP Hosts with ports and preserve DNS query semantics.
Load v17 over v16 and verify revision 16, 353 catalog entries, categories
22 and 23 and the first two IDs in group 0xa. On rollback to v16, expect
348 active entries and all 353 names to remain readable.

Library version 18 adds [129 game cases](cases/games-v18.cases). Verify the
16 new games in category 21, exact service hosts on shared domains, suffix
boundaries and the additional Call of Duty Mobile endpoint. Exercise the
[payload signatures](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md#games-v18)
with wrong ports, reversed directions, incomplete frames and conflicting
evidence. While waiting for a Wild Rift reply, a valid STUN reply must
still match STUN. Load v18 over v17 and verify revision 17 and 369 entries.
On rollback, expect 353 active entries and 369 retained names.

Library version 19 adds [106 WeChat cases](cases/wechat-v19.cases).
The 70 hostname cases cover the 43 new exact entries, HTTP Host, TLS SNI,
shared-domain fallback and siblings. The 36 synthetic UDP cases use inert
bodies with a CRC32 over the outer message. Run the full set with
`CONFIG_CRC32=y`. Check both business types, the 96/97, 120/121 and
299/300 byte boundaries, reverse traffic, malformed lengths and bad CRCs.
The relay check is disabled without built-in CRC32. Load v19 over v18 and
roll back. Both versions must report revision 17 and the same 369 entries.

For X-WRT, test the sampling threshold with history disabled and DPI enabled.
With `unknown_available=1`, set `natflow.dpi.unknown_min_bytes=65536`, commit
and reload `natflow-dpi`. After a qualifying flow ends, reload again and check
that `unknown_recorded` does not reset. On an isolated device, stop the service
and verify a zero threshold. Starting it again must restore 65536 with a fresh
ring. A kernel without the sampling device must still enable recognition.

<a id="quic-cpu"></a>

## Isolated QUIC check across CPUs

This manual check uses two vCPUs, veth forwarding and no RPS. It runs outside
the corpus. Use a QUIC v1 client such as aioquic to generate a ClientHello
split across two Initial datagrams, with the SNI requiring both fragments.
Use a fresh UDP five-tuple to port 443 for each pair. Test
`chatgpt.com`, `app.chatgpt.com`, `notchatgpt.com` and `api.openai.com`.

For each address family, compare counter deltas on an otherwise idle gateway
with DPI enabled. Pin both sends to CPU 0. Test in order, then in reverse
order. Finally, send in order with the first send on CPU 0 and the second
on CPU 1. Check both packets arrived.
Sender affinity is only a proxy for the receive CPU on this veth setup.

| CPU placement | Domain lookups | Expected QUIC matches in catalog 8 |
| --- | ---: | ---: |
| Same CPU, in order | 4 | 3 |
| Same CPU, reversed within the 4 KiB window | 4 | 3 |
| Split across CPUs with separate fragment caches | 0 | 0 |

For each fresh pair, check the [QUIC counters](../../README.md#dpi-quic-events).
The first arrival increments `quic_need_more` and `quic_cache_saved` once.
The second on the same CPU increments `quic_cache_hit` and `quic_reassembled`.
In reverse order, also expect one `quic_crypto_gap` on the first arrival
and one `quic_gap_recovered` on the second, with zero `quic_gap_skipped`.
The tail alone must produce no domain lookup or cache miss.

On split CPUs with empty caches, expect two saves, one `quic_cache_miss`,
one `quic_crypto_gap` and zero recoveries. Replace the second fragment with
a short datagram on another fresh tuple to exercise `quic_non_initial_stop`.

On one idle vCPU with an empty cache, send just the first fragment on 65
different tuples in less than four seconds. Expect 64 saves, one
`quic_cache_store_failed` and no `quic_crypto_nomem`. Clear events between
the two fragments of a separate pair to verify that counters reset while
the cached first fragment can still be consumed.

Expect two ChatGPT matches and one OpenAI API match on the same CPU.
The split result documents a current limitation. Single-datagram handshakes
and handshakes with the complete SNI in the first datagram do not exercise it.

For the diagnostic fields, send both Initial datagrams for `test.invalid`
on the same CPU. Use the same tuple for another six one-byte UDP payloads.
Check `dpi_end=budget dpi_miss=quic dpi_reason=domain_miss` in the extended
connection row. Repeat on fresh tuples with a complete ClientHello without
server_name and with only the first fragment of the two-part ClientHello.
Send enough one-byte payloads to reach eight in each case. Both should show
`dpi_miss=none`, with `no_sni` and `no_evidence` respectively. Only the
incomplete case should include `dpi_quic=incomplete`. Repeat with just the
second fragment. Verify the later one-byte datagrams do not replace this
evidence. A complete matched handshake must have no diagnostic fields.
On a separate tuple, send a TLS ClientHello with an unmatched SNI over TCP
and close the connection. Expect `dpi_end=transport dpi_miss=tls dpi_reason=domain_miss`.

## Fixture coverage

- `cases/domain-apps.cases`: static application exact/suffix matching, hostname
  normalization, root/subdomain acceptance, label-boundary negatives, and
  bounded HTTP App parser request/reply boundaries. The ChatGPT fixtures
  include a synthetic ClientHello and a DNS query.

- `cases/service-domains.cases` covers service-specific HTTP hosts and
  synthetic TLS ClientHello records. It checks that the three Private Relay
  hosts take precedence over iCloud, that a child of an exact relay host
  falls back to iCloud, and that lookalikes and shared CDNs do not match.

- `cases/catalog-v4.cases` covers the 44 new services and additions to five
  existing services. It checks exact overrides for WeChat, Tencent Docs
  and Grok, fallback to QQ or X on children, and unrelated shared domains.

- `cases/service-v5.cases` checks OneDrive, WeChat HTTPDNS and shared system
  endpoints for Microsoft, Google and Apple. The parent, sibling and child
  controls catch accidental expansion of an exact match to a suffix.

- `cases/service-v6.cases` checks the GitHub avatar, viewscreen and collector
  hosts. The existing Copilot cases in `cases/extended-domains.cases` verify
  that its proxy keeps its own application ID.

- `cases/mobile-apps.cases`: DingTalk TCP structure, QQ fixed UDP/OICQ forms,
  iQIYI UDP `PPStream`, both evidence directions, and length/constant/keyword
  negatives.

- `cases/common-apps-v2.cases`: ten common applications, Meta/Tencent child
  domain precedence, label-boundary negatives, WhatsApp segmented prefix, and
  Discord/Spotify/Zoom direct payload evidence. An optional eighth fixture
  field binds the injector source port for endpoint-sensitive signatures such
  as Spotify UDP.

- `cases/network-protocols-v2.cases`: eight added protocols, including strict
  BER/declared-length negatives, TCP/UDP NFS RPC, bidirectional evidence,
  dynamic-TID TFTP OACK, STUN/uTP/WireGuard collision precedence, SOCKS handshake
  ordering, and CoAP token/port boundaries.

- `cases/dns-ssh.cases`: DNS UDP/TCP original/reply, compressed question,
  malformed pointer/header/length and wrong-port negatives; SSH original/reply
  banners, supported version form, port-only, truncated and malformed banners.
- `cases/udp-protocols.cases`: WireGuard message types and length/reserved-byte
  negatives; STUN/TURN UDP/TCP headers, method, length and cookie cases;
  BitTorrent TCP handshake, UDP uTP and DHT positive/negative cases.
- `cases/b-tier.cases`: single-packet B-tier signatures plus RDP compact
  automaton sequences covering ordered, reversed, concurrent, retransmitted,
  budget-exhausted, transport-end, and malformed-confirm flows; SMB negatives
  include an NBSS header whose declared payload is too short for SMB2.
