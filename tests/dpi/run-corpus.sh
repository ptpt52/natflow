#!/bin/sh

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
CTL=${NATFLOW_DPI_CTL:-/dev/natflow_dpi_ctl}
QUEUE=${NATFLOW_DPI_QUEUE:-/dev/natflow_dpi_queue}
CONNTRACK_CTL=${NATFLOW_CONNTRACK_CTL:-/dev/natflow_conntrackinfo_ctl}
ACCT_CTL=${NATFLOW_CONNTRACK_ACCT_CTL:-/proc/sys/net/netfilter/nf_conntrack_acct}
CC=${CC:-cc}
CLIENT_IP=198.18.0.2
SERVER_IP=198.19.0.2
CLIENT_GW=198.18.0.1
SERVER_GW=198.19.0.1
ADDRESS_PREFIX=24
FIREWALL=iptables
FIREWALL_CTSTATE=NEW,ESTABLISHED,RELATED
FORWARD_CTL=/proc/sys/net/ipv4/ip_forward
CLIENT_NS=ndpc$$
SERVER_NS=ndps$$
CLIENT_IF=ndci$$
CLIENT_PEER=ndcp$$
SERVER_IF=ndsi$$
SERVER_PEER=ndsp$$
TMP_DIR=${TMPDIR:-/tmp}/natflow-dpi-corpus.$$
ASSERT_BIN=$TMP_DIR/natflow-dpi-corpus
TRAFFIC_BIN=$TMP_DIR/natflow-dpi-traffic
PRESSURE_BIN=$TMP_DIR/natflow-dpi-queue-pressure
PRESSURE_CACHE_DEFAULT=8
PRESSURE_EVENTS_DEFAULT=32
PRESSURE_PORT_BASE=42000
PRESSURE_PAYLOAD=000100002112a442000102030405060708090a0b
YOUTUBE_GET=474554202f20485454502f312e310d0a486f73743a207777772e796f75747562652e636f6d0d0a0d0a
STREAM_CACHE_DEFAULT=64
STREAM_EVENTS_DEFAULT=128
STREAM_PARALLEL_DEFAULT=16
STREAM_TIMEOUT_MS=15000
PACKET_LIMIT=256
PACKET_LIMIT_UDP_PORT=46000
PACKET_LIMIT_TCP_PORT=46002
# Root-namespace conntracks can outlive the veth pair. Keep one source port
# per run and use distinct destination ports for the individual flows.
PACKET_LIMIT_SOURCE_PORT=$((10000 + $$ % 20000))
original_enable=
original_forward=
original_acct=
topology_installed=0
firewall_installed=0
cleanup_done=0
pressure_mode=0
pressure_cache=$PRESSURE_CACHE_DEFAULT
pressure_events=$PRESSURE_EVENTS_DEFAULT
stream_mode=0
stream_cache=$STREAM_CACHE_DEFAULT
stream_events=$STREAM_EVENTS_DEFAULT
stream_parallel=$STREAM_PARALLEL_DEFAULT
ipv6_mode=0
conntrack_mode=0
library=
packet_limit_mode=0
tcp_ack_server_pid=
tcp_ack_client_pid=
tcp_ack_continue_file=

usage()
{
	cat <<EOF
Usage: $0 case-file [case-file ...]
       $0 --check case-file [case-file ...]
       $0 --ipv6 case-file [case-file ...]
       $0 [--ipv6] --conntrack
       $0 [--ipv6] --library natflow_dpi_lib.ko natflow_dpi_fixture.ko natflow-dpi-usage
       $0 --queue-pressure [cache [generated]]
       $0 --queue-stream [cache [generated [parallel]]]
       $0 --packet-limit

Case format, one pipe-separated record per line:
  name|proto|transport|direction|port|payload_hex|expectation[|source_port]

Blank lines and lines beginning with # are ignored. This destructive test
requires root privileges. Queue pressure defaults to
cache=$PRESSURE_CACHE_DEFAULT and generated=$PRESSURE_EVENTS_DEFAULT.
Queue stream defaults to cache=$STREAM_CACHE_DEFAULT,
generated=$STREAM_EVENTS_DEFAULT and parallel=$STREAM_PARALLEL_DEFAULT.
Packet-limit mode temporarily enables conntrack accounting and verifies the
256/257 packet boundary plus zero-payload TCP ACK handling.
EOF
}

fail()
{
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

need_command()
{
	command -v "$1" >/dev/null 2>&1 || fail "missing command: $1"
}

validate_count()
{
	name=$1
	value=$2

	case $value in
	??????*) fail "$name is too large: $value" ;;
	0|[1-9]|[1-9][0-9]*) ;;
	*) fail "invalid $name: $value" ;;
	esac
}

field()
{
	awk -F= -v key="$1" '$1 == key { print $2; found = 1; exit }
		END { if (!found) exit 1 }' "$CTL"
}

wait_field_value()
{
	key=$1
	expected=$2
	step=0

	while [ "$step" -lt 100 ]; do
		actual_value=$(field "$key") || return 1
		[ "$actual_value" = "$expected" ] && return 0
		step=$((step + 1))
		sleep 0.02
	done
	return 1
}

write_ctl()
{
	printf '%s\n' "$1" >"$CTL"
}

cleanup_error()
{
	printf 'CLEANUP FAIL: %s\n' "$*" >&2
	cleanup_failed=1
}

namespace_exists()
{
	printf '%s\n' "$2" |
		awk -v name="$1" '$1 == name { found = 1 }
			END { exit !found }'
}

cleanup_resources()
{
	cleanup_failed=0
	set +e
	if [ -n "$tcp_ack_continue_file" ]; then
		printf '\n' >"$tcp_ack_continue_file" 2>/dev/null
	fi
	if [ -n "$tcp_ack_client_pid" ]; then
		kill "$tcp_ack_client_pid" 2>/dev/null
		wait "$tcp_ack_client_pid" 2>/dev/null
		tcp_ack_client_pid=
	fi
	if [ -n "$tcp_ack_server_pid" ]; then
		kill "$tcp_ack_server_pid" 2>/dev/null
		wait "$tcp_ack_server_pid" 2>/dev/null
		tcp_ack_server_pid=
	fi

	if [ -n "$library" ]; then
		if [ -d /sys/module/natflow_dpi_fixture ]; then
			rmmod natflow_dpi_fixture || cleanup_error "fixture unload failed"
		fi
		if [ ! -d /sys/module/natflow_dpi_lib ]; then
			insmod "$library" || cleanup_error "library restore failed"
		fi
	fi
	if [ -n "$original_enable" ]; then
		if ! write_ctl "enable=$original_enable" 2>/dev/null; then
			cleanup_error "could not restore DPI enable=$original_enable"
		fi
	fi
	if [ -n "$original_acct" ]; then
		if ! printf '%s\n' "$original_acct" >"$ACCT_CTL" 2>/dev/null; then
			cleanup_error "could not restore nf_conntrack_acct=$original_acct"
		else
			actual_value=$(cat "$ACCT_CTL" 2>/dev/null)
			if [ "$actual_value" != "$original_acct" ]; then
				cleanup_error "nf_conntrack_acct is ${actual_value:-unreadable}, expected $original_acct"
			fi
		fi
	fi
	if [ -n "$original_enable" ]; then
		actual_value=$(field enable 2>/dev/null)
		if [ "$actual_value" != "$original_enable" ]; then
			cleanup_error "enable is ${actual_value:-unreadable}, expected $original_enable"
		fi
	fi

	if [ "$firewall_installed" = 1 ]; then
		"$FIREWALL" -D FORWARD -i "$CLIENT_IF" -o "$SERVER_IF" \
			-m conntrack --ctstate "$FIREWALL_CTSTATE" -j ACCEPT 2>/dev/null
		"$FIREWALL" -D FORWARD -i "$SERVER_IF" -o "$CLIENT_IF" \
			-m conntrack --ctstate "$FIREWALL_CTSTATE" -j ACCEPT 2>/dev/null
		if ! "$FIREWALL" -S FORWARD >/dev/null 2>&1; then
			cleanup_error "could not inspect the FORWARD chain"
		else
			if "$FIREWALL" -C FORWARD -i "$CLIENT_IF" -o "$SERVER_IF" \
				-m conntrack --ctstate "$FIREWALL_CTSTATE" \
				-j ACCEPT >/dev/null 2>&1; then
				cleanup_error "client-to-server FORWARD rule remains installed"
			fi
			if "$FIREWALL" -C FORWARD -i "$SERVER_IF" -o "$CLIENT_IF" \
				-m conntrack --ctstate "$FIREWALL_CTSTATE" \
				-j ACCEPT >/dev/null 2>&1; then
				cleanup_error "server-to-client FORWARD rule remains installed"
			fi
		fi
	fi

	if [ "$topology_installed" = 1 ]; then
		ip netns del "$CLIENT_NS" 2>/dev/null
		ip netns del "$SERVER_NS" 2>/dev/null
		ip link del "$CLIENT_IF" 2>/dev/null
		ip link del "$SERVER_IF" 2>/dev/null
		if [ -n "$original_forward" ]; then
			printf '%s\n' "$original_forward" >"$FORWARD_CTL" 2>/dev/null
		fi
		netns_list=$(ip netns list 2>/dev/null)
		netns_status=$?
		if [ "$netns_status" -ne 0 ]; then
			cleanup_error "could not inspect network namespaces"
		else
			if namespace_exists "$CLIENT_NS" "$netns_list"; then
				cleanup_error "network namespace $CLIENT_NS still exists"
			fi
			if namespace_exists "$SERVER_NS" "$netns_list"; then
				cleanup_error "network namespace $SERVER_NS still exists"
			fi
		fi
		if ! ip link show >/dev/null 2>&1; then
			cleanup_error "could not inspect root network interfaces"
		else
			if ip link show dev "$CLIENT_IF" >/dev/null 2>&1; then
				cleanup_error "root interface $CLIENT_IF still exists"
			fi
			if ip link show dev "$SERVER_IF" >/dev/null 2>&1; then
				cleanup_error "root interface $SERVER_IF still exists"
			fi
		fi
		if [ -n "$original_forward" ]; then
			actual_value=$(cat "$FORWARD_CTL" 2>/dev/null)
			if [ "$actual_value" != "$original_forward" ]; then
				cleanup_error "IP forwarding is ${actual_value:-unreadable}, expected $original_forward"
			fi
		fi
	fi

	rm -rf "$TMP_DIR"
	if [ -e "$TMP_DIR" ]; then
		cleanup_error "temporary directory $TMP_DIR still exists"
	fi
	cleanup_done=1
	[ "$cleanup_failed" = 0 ]
}

exit_cleanup()
{
	status=$?
	trap - EXIT HUP INT TERM
	set +e
	if [ "$cleanup_done" != 1 ]; then
		cleanup_resources
		cleanup_status=$?
		if [ "$status" -eq 0 ] && [ "$cleanup_status" -ne 0 ]; then
			status=1
		fi
	fi
	exit "$status"
}

finish_cleanup()
{
	set +e
	cleanup_resources
	cleanup_status=$?
	set -e
	[ "$cleanup_status" -eq 0 ] ||
		fail "corpus cleanup verification failed"
	printf 'PASS: cleanup restored DPI and network state\n'
}

dump_failure_state()
{
	printf '%s\n' '--- DPI ctl failure snapshot ---' >&2
	cat "$CTL" >&2
	printf '%s\n' '--- FORWARD failure snapshot ---' >&2
	"$FIREWALL" -vnL FORWARD 2>/dev/null |
		awk -v client="$CLIENT_IF" -v server="$SERVER_IF" \
			'NR <= 2 || index($0, client) || index($0, server)' >&2
	if [ "$ipv6_mode" = 1 ] && command -v conntrack >/dev/null 2>&1; then
		printf '%s\n' '--- IPv6 conntrack failure snapshot ---' >&2
		conntrack -L -f ipv6 2>/dev/null |
			awk -v client="$CLIENT_IP" -v server="$SERVER_IP" \
				'index($0, client) || index($0, server)' >&2
	fi
}

proto_values()
{
	case $1 in
	dns) printf '%s\n' '4 1 1 0' ;;
	ssh) printf '%s\n' '5 2 2 0' ;;
	wireguard) printf '%s\n' '6 3 3 0' ;;
	stun) printf '%s\n' '7 4 4 0' ;;
	turn) printf '%s\n' '8 5 4 0' ;;
	bittorrent) printf '%s\n' '9 6 5 0' ;;
	ftp) printf '%s\n' '10 7 6 0' ;;
	smtp) printf '%s\n' '11 8 7 0' ;;
	pop3) printf '%s\n' '12 9 7 0' ;;
	imap) printf '%s\n' '13 10 7 0' ;;
	sip) printf '%s\n' '14 11 8 0' ;;
	rtsp) printf '%s\n' '15 12 4 0' ;;
	mqtt) printf '%s\n' '16 13 9 0' ;;
	resp) printf '%s\n' '17 14 10 0' ;;
	mysql) printf '%s\n' '18 15 10 0' ;;
	postgresql) printf '%s\n' '19 16 10 0' ;;
	rdp) printf '%s\n' '20 17 2 0' ;;
	smb) printf '%s\n' '21 18 5 0' ;;
	ntp) printf '%s\n' '25 19 1 0' ;;
	snmp) printf '%s\n' '26 20 1 0' ;;
	radius) printf '%s\n' '27 21 1 0' ;;
	tftp) printf '%s\n' '28 22 6 0' ;;
	ldap) printf '%s\n' '29 23 1 0' ;;
	nfs) printf '%s\n' '30 24 5 0' ;;
	socks) printf '%s\n' '31 25 3 0' ;;
	coap) printf '%s\n' '32 26 9 0' ;;
	youtube) printf '%s\n' '1 4097 11 0' ;;
	netflix) printf '%s\n' '1 4098 11 0' ;;
	tencent-video) printf '%s\n' '1 4100 11 0' ;;
	tencent-video-tls) printf '%s\n' '2 4100 11 0' ;;
	hongguo-drama-tls) printf '%s\n' '2 4143 11 0' ;;
	spotify-host) printf '%s\n' '1 4101 11 0' ;;
	telegram) printf '%s\n' '1 8193 12 0' ;;
	wechat) printf '%s\n' '1 8194 12 0' ;;
	wechat-tls) printf '%s\n' '2 8194 12 0' ;;
	pop3s) printf '%s\n' '37 8223 7 0' ;;
	imaps) printf '%s\n' '37 8225 7 0' ;;
	wecom-tls) printf '%s\n' '2 8226 12 0' ;;
	foxmail-tls) printf '%s\n' '2 8222 7 0' ;;
	qq-mail-tls) printf '%s\n' '2 8212 7 0' ;;
	tencent-exmail-tls) printf '%s\n' '2 8224 7 0' ;;
	gree-payload) printf '%s\n' '37 28788 9 0' ;;
	gree-tls) printf '%s\n' '2 28788 9 0' ;;
	gree-http) printf '%s\n' '1 28788 9 0' ;;
	wechat-payload|wechat-relay) printf '%s\n' '37 8194 12 0' ;;
	qq-host) printf '%s\n' '1 8195 12 0' ;;
	dingtalk-host) printf '%s\n' '1 8196 12 0' ;;
	whatsapp-host) printf '%s\n' '1 8197 12 0' ;;
	messenger) printf '%s\n' '1 8198 12 0' ;;
	discord-host) printf '%s\n' '1 8199 12 0' ;;
	zoom-host) printf '%s\n' '1 8200 4 0' ;;
	iqiyi-host) printf '%s\n' '1 4099 11 0' ;;
	taobao) printf '%s\n' '1 16385 14 0' ;;
	tiktok) printf '%s\n' '1 20481 13 0' ;;
	facebook) printf '%s\n' '1 20482 13 0' ;;
	instagram) printf '%s\n' '1 20483 13 0' ;;
	twitter) printf '%s\n' '1 20484 13 0' ;;
	weibo) printf '%s\n' '1 20485 13 0' ;;
	chatgpt) printf '%s\n' '1 24577 15 0' ;;
	chatgpt-tls) printf '%s\n' '2 24577 15 0' ;;
	apple-tv) printf '%s\n' '1 4102 11 0' ;;
	google-meet) printf '%s\n' '1 8201 4 0' ;;
	google-chat) printf '%s\n' '1 8202 12 0' ;;
	ms-teams-tls) printf '%s\n' '2 8203 18 0' ;;
	gmail) printf '%s\n' '1 8204 7 0' ;;
	outlook) printf '%s\n' '1 8205 7 0' ;;
	aliexpress) printf '%s\n' '1 16386 14 0' ;;
	temu) printf '%s\n' '1 16387 14 0' ;;
	shein) printf '%s\n' '1 16388 14 0' ;;
	deepseek) printf '%s\n' '1 24578 15 0' ;;
	gemini-tls) printf '%s\n' '2 24579 15 0' ;;
	claude) printf '%s\n' '1 24580 15 0' ;;
	perplexity) printf '%s\n' '1 24581 15 0' ;;
	notebooklm) printf '%s\n' '1 24582 15 0' ;;
	apple-push-tls) printf '%s\n' '2 28673 1 0' ;;
	apple-icloud) printf '%s\n' '1 28674 16 0' ;;
	icloud-private-relay) printf '%s\n' '1 28675 3 0' ;;
	apple-app-store) printf '%s\n' '1 28676 17 0' ;;
	google-play) printf '%s\n' '1 28677 17 0' ;;
	google-services) printf '%s\n' '1 28678 1 0' ;;
	google-services-tls) printf '%s\n' '2 28678 1 0' ;;
	windows-update-tls) printf '%s\n' '2 28679 17 0' ;;
	google-drive-tls) printf '%s\n' '2 28680 16 0' ;;
	google-cloud-storage) printf '%s\n' '1 28789 16 0' ;;
	google-cloud-storage-tls) printf '%s\n' '2 28789 16 0' ;;
	google-docs) printf '%s\n' '1 28681 18 0' ;;
	huawei-cloud) printf '%s\n' '1 28682 16 0' ;;
	apple-services) printf '%s\n' '1 28683 1 0' ;;
	apple-services-tls) printf '%s\n' '2 28683 1 0' ;;
	microsoft-services) printf '%s\n' '1 28684 1 0' ;;
	alipay) printf '%s\n' '1 32769 19 0' ;;
	baidu-search) printf '%s\n' '1 36865 20 0' ;;
	bilibili-tls) printf '%s\n' '2 4103 11 0' ;;
	youku) printf '%s\n' '1 4104 11 0' ;;
	netease-music-tls) printf '%s\n' '2 4105 11 0' ;;
	qq-music) printf '%s\n' '1 4106 11 0' ;;
	qq-music-tls) printf '%s\n' '2 4106 11 0' ;;
	apple-music-tls) printf '%s\n' '2 4107 11 0' ;;
	twitch) printf '%s\n' '1 4108 11 0' ;;
	prime-video-tls) printf '%s\n' '2 4109 11 0' ;;
	disney-plus) printf '%s\n' '1 4110 11 0' ;;
	hulu-tls) printf '%s\n' '2 4111 11 0' ;;
	vimeo) printf '%s\n' '1 4112 11 0' ;;
	soundcloud-tls) printf '%s\n' '2 4113 11 0' ;;
	signal) printf '%s\n' '1 8206 12 0' ;;
	line-tls) printf '%s\n' '2 8207 12 0' ;;
	slack) printf '%s\n' '1 8208 18 0' ;;
	webex-tls) printf '%s\n' '2 8209 4 0' ;;
	feishu) printf '%s\n' '1 8210 18 0' ;;
	tencent-meeting-tls) printf '%s\n' '2 8211 4 0' ;;
	qq-mail) printf '%s\n' '1 8212 7 0' ;;
	steam-tls) printf '%s\n' '2 12289 21 0' ;;
	epic-games) printf '%s\n' '1 12290 21 0' ;;
	xbox-tls) printf '%s\n' '2 12291 21 0' ;;
	playstation) printf '%s\n' '1 12292 21 0' ;;
	battle-net-tls) printf '%s\n' '2 12293 21 0' ;;
	roblox) printf '%s\n' '1 12294 21 0' ;;
	nintendo-tls) printf '%s\n' '2 12295 21 0' ;;
	jd) printf '%s\n' '1 16389 14 0' ;;
	pinduoduo-tls) printf '%s\n' '2 16390 14 0' ;;
	ebay) printf '%s\n' '1 16391 14 0' ;;
	douyin-tls) printf '%s\n' '2 20486 13 0' ;;
	kuaishou) printf '%s\n' '1 20487 13 0' ;;
	xiaohongshu-tls) printf '%s\n' '2 20488 13 0' ;;
	zhihu) printf '%s\n' '1 20489 13 0' ;;
	linkedin-tls) printf '%s\n' '2 20490 13 0' ;;
	reddit) printf '%s\n' '1 20491 13 0' ;;
	pinterest-tls) printf '%s\n' '2 20492 13 0' ;;
	doubao) printf '%s\n' '1 24583 15 0' ;;
	github-copilot-tls) printf '%s\n' '2 24584 15 0' ;;
	github) printf '%s\n' '1 28685 18 0' ;;
	gitlab-tls) printf '%s\n' '2 28686 18 0' ;;
	dropbox) printf '%s\n' '1 28687 16 0' ;;
	baidu-netdisk-tls) printf '%s\n' '2 28688 16 0' ;;
	google-classroom) printf '%s\n' '1 28689 18 0' ;;
	icloud-mail-tls) printf '%s\n' '2 8213 7 0' ;;
	google-ai-code-tls) printf '%s\n' '2 24585 15 0' ;;
	apple-update-tls) printf '%s\n' '2 28690 17 0' ;;
	google-public-dns-tls) printf '%s\n' '2 28691 1 0' ;;
	cloudflare-dns-tls) printf '%s\n' '2 28692 1 0' ;;
	sogou-services-tls) printf '%s\n' '2 28693 1 0' ;;
	github-tls) printf '%s\n' '2 28685 18 0' ;;
	microsoft-services-tls) printf '%s\n' '2 28684 1 0' ;;
	mgtv-tls) printf '%s\n' '2 4114 11 0' ;;
	migu-video) printf '%s\n' '1 4115 11 0' ;;
	xigua-video-tls) printf '%s\n' '2 4116 11 0' ;;
	huya) printf '%s\n' '1 4117 11 0' ;;
	douyu-tls) printf '%s\n' '2 4118 11 0' ;;
	wegame) printf '%s\n' '1 12296 21 0' ;;
	mihoyo-tls) printf '%s\n' '2 12297 21 0' ;;
	netease-games) printf '%s\n' '1 12298 21 0' ;;
	riot-games-tls) printf '%s\n' '2 12299 21 0' ;;
	meituan) printf '%s\n' '1 16392 14 0' ;;
	eleme-tls) printf '%s\n' '2 16393 14 0' ;;
	xianyu) printf '%s\n' '1 16394 14 0' ;;
	vipshop-tls) printf '%s\n' '2 16395 14 0' ;;
	ctrip) printf '%s\n' '1 16396 14 0' ;;
	qwen-tls) printf '%s\n' '2 24586 15 0' ;;
	kimi) printf '%s\n' '1 24587 15 0' ;;
	wenxin-tls) printf '%s\n' '2 24588 15 0' ;;
	tencent-yuanbao) printf '%s\n' '1 24589 15 0' ;;
	grok-tls) printf '%s\n' '2 24590 15 0' ;;
	cursor) printf '%s\n' '1 24591 15 0' ;;
	openai-api-tls) printf '%s\n' '2 24592 15 0' ;;
	openai-releases-tls) printf '%s\n' '2 28793 17 0' ;;
	aliyun-drive) printf '%s\n' '1 28694 16 0' ;;
	quark-drive-tls) printf '%s\n' '2 28695 16 0' ;;
	onedrive) printf '%s\n' '1 28696 16 0' ;;
	onedrive-tls) printf '%s\n' '2 28696 16 0' ;;
	tianyi-cloud-tls) printf '%s\n' '2 28697 16 0' ;;
	netdisk-115) printf '%s\n' '1 28698 16 0' ;;
	mega-tls) printf '%s\n' '2 28699 16 0' ;;
	netdisk-123) printf '%s\n' '1 28700 16 0' ;;
	wps-tls) printf '%s\n' '2 28701 18 0' ;;
	microsoft-365) printf '%s\n' '1 28702 18 0' ;;
	tencent-docs-tls) printf '%s\n' '2 28703 18 0' ;;
	notion) printf '%s\n' '1 28704 18 0' ;;
	adobe-services-tls) printf '%s\n' '2 28705 18 0' ;;
	canva) printf '%s\n' '1 28706 18 0' ;;
	xunlei-tls) printf '%s\n' '2 28707 5 0' ;;
	idm) printf '%s\n' '1 28708 6 0' ;;
	docker-hub-tls) printf '%s\n' '2 28709 17 0' ;;
	npm) printf '%s\n' '1 28710 17 0' ;;
	pypi-tls) printf '%s\n' '2 28711 17 0' ;;
	gitee) printf '%s\n' '1 28712 18 0' ;;
	hugging-face-tls) printf '%s\n' '2 28713 15 0' ;;
	ookla-speedtest) printf '%s\n' '1 28714 1 0' ;;
	cloudflare-speed-tls) printf '%s\n' '2 28715 1 0' ;;
	xwrt-services) printf '%s\n' '1 28716 1 0' ;;
	google-photos) printf '%s\n' '1 28717 16 0' ;;
	google-photos-tls) printf '%s\n' '2 28717 16 0' ;;
	cloudflare-tunnel-tls) printf '%s\n' '2 28718 3 0' ;;
	cloudflare-tunnel-quic) printf '%s\n' '3 28718 3 0' ;;
	hbo-max-tls) printf '%s\n' '2 4119 11 0' ;;
	dazn-tls) printf '%s\n' '2 4120 11 0' ;;
	dailymotion-tls) printf '%s\n' '2 4121 11 0' ;;
	tidal-tls) printf '%s\n' '2 4122 11 0' ;;
	deezer-tls) printf '%s\n' '2 4123 11 0' ;;
	tunein-tls) printf '%s\n' '2 4124 11 0' ;;
	pandora-tls) printf '%s\n' '2 4125 11 0' ;;
	paramount-plus-tls) printf '%s\n' '2 4126 11 0' ;;
	peacock-tls) printf '%s\n' '2 4127 11 0' ;;
	kick-tls) printf '%s\n' '2 4128 11 0' ;;
	viber-tls) printf '%s\n' '2 8214 12 0' ;;
	proton-mail-tls) printf '%s\n' '2 8215 7 0' ;;
	proton-meet-tls) printf '%s\n' '2 8216 12 0' ;;
	ea-tls) printf '%s\n' '2 12300 21 0' ;;
	supercell-tls) printf '%s\n' '2 12301 21 0' ;;
	activision-tls) printf '%s\n' '2 12302 21 0' ;;
	rockstar-games-tls) printf '%s\n' '2 12303 21 0' ;;
	free-fire-tls) printf '%s\n' '2 12304 21 0' ;;
	geforce-now-tls) printf '%s\n' '2 12305 21 0' ;;
	nexon-tls) printf '%s\n' '2 12306 21 0' ;;
	amazon-tls) printf '%s\n' '2 16397 14 0' ;;
	snapchat-tls) printf '%s\n' '2 20493 13 0' ;;
	bluesky-tls) printf '%s\n' '2 20494 13 0' ;;
	threads-tls) printf '%s\n' '2 20495 13 0' ;;
	character-ai-tls) printf '%s\n' '2 24593 15 0' ;;
	proton-lumo-tls) printf '%s\n' '2 24594 15 0' ;;
	teamviewer-tls) printf '%s\n' '2 28719 2 0' ;;
	anydesk-tls) printf '%s\n' '2 28720 2 0' ;;
	syncthing-tls) printf '%s\n' '2 28721 5 0' ;;
	tailscale-tls) printf '%s\n' '2 28722 3 0' ;;
	cloudflare-warp-tls) printf '%s\n' '2 28723 3 0' ;;
	proton-vpn-tls) printf '%s\n' '2 28724 3 0' ;;
	proton-drive-tls) printf '%s\n' '2 28725 16 0' ;;
	proton-pass-tls) printf '%s\n' '2 28726 1 0' ;;
	proton-calendar-tls) printf '%s\n' '2 28727 18 0' ;;
	proton-docs-tls) printf '%s\n' '2 28728 18 0' ;;
	github-actions-tls) printf '%s\n' '2 28729 18 0' ;;
	github-packages-tls) printf '%s\n' '2 28730 17 0' ;;
	windows-push-tls) printf '%s\n' '2 28731 1 0' ;;
	xiaomi-services-tls) printf '%s\n' '2 28732 1 0' ;;
	mozilla-services-tls) printf '%s\n' '2 28733 1 0' ;;
	ubiquiti-tls) printf '%s\n' '2 28734 1 0' ;;
	tenda-services-tls) printf '%s\n' '2 28790 1 0' ;;
	opendns-tls) printf '%s\n' '2 28735 1 0' ;;
	nordvpn-tls) printf '%s\n' '2 28736 3 0' ;;
	surfshark-tls) printf '%s\n' '2 28737 3 0' ;;
	mullvad-tls) printf '%s\n' '2 28738 3 0' ;;
	duckduckgo-tls) printf '%s\n' '2 36866 20 0' ;;
	google-maps-tls) printf '%s\n' '2 36867 20 0' ;;
	telegram-tls) printf '%s\n' '2 8193 12 0' ;;
	signal-tls) printf '%s\n' '2 8206 12 0' ;;
	netease-games-tls) printf '%s\n' '2 12298 21 0' ;;
	github-actions) printf '%s\n' '1 28729 18 0' ;;
	proton-mail) printf '%s\n' '1 8215 7 0' ;;
	apple-update) printf '%s\n' '1 28690 17 0' ;;
	lastfm-tls) printf '%s\n' '2 4129 11 0' ;;
	espn-tls) printf '%s\n' '2 4130 11 0' ;;
	adobe-connect-tls) printf '%s\n' '2 8217 4 0' ;;
	gotomeeting-tls) printf '%s\n' '2 8218 4 0' ;;
	gotowebinar-tls) printf '%s\n' '2 8219 4 0' ;;
	dota2-tls) printf '%s\n' '2 12307 21 0' ;;
	path-of-exile-tls) printf '%s\n' '2 12308 21 0' ;;
	elder-scrolls-online-tls) printf '%s\n' '2 12309 21 0' ;;
	cod-mobile-tls) printf '%s\n' '2 12310 21 0' ;;
	honor-of-kings-tls) printf '%s\n' '2 12320 21 0' ;;
	game-for-peace-tls) printf '%s\n' '2 12321 21 0' ;;
	delta-force-tls) printf '%s\n' '2 12322 21 0' ;;
	genshin-impact-tls) printf '%s\n' '2 12323 21 0' ;;
	lol-wild-rift-tls) printf '%s\n' '2 12324 21 0' ;;
	crossfire-tls) printf '%s\n' '2 12325 21 0' ;;
	honkai-star-rail-tls) printf '%s\n' '2 12326 21 0' ;;
	zenless-zone-zero-tls) printf '%s\n' '2 12327 21 0' ;;
	identity-v-tls) printf '%s\n' '2 12328 21 0' ;;
	sky-children-of-light-tls) printf '%s\n' '2 12329 21 0' ;;
	eggy-party-tls) printf '%s\n' '2 12330 21 0' ;;
	minecraft-tls) printf '%s\n' '2 12331 21 0' ;;
	pubg-mobile-tls) printf '%s\n' '2 12332 21 0' ;;
	qq-speed-tls) printf '%s\n' '2 12333 21 0' ;;
	huanle-doudizhu-tls) printf '%s\n' '2 12334 21 0' ;;
	fantasy-westward-journey-tls) printf '%s\n' '2 12335 21 0' ;;
	game-for-peace) printf '%s\n' '1 12321 21 0' ;;
	honor-of-kings-payload) printf '%s\n' '37 12320 21 0' ;;
	genshin-impact-payload) printf '%s\n' '37 12323 21 0' ;;
	lol-wild-rift-payload) printf '%s\n' '37 12324 21 0' ;;
	crossfire-payload) printf '%s\n' '37 12325 21 0' ;;
	qq-speed-payload) printf '%s\n' '37 12333 21 0' ;;
	huanle-doudizhu-payload) printf '%s\n' '37 12334 21 0' ;;
	netease-games-payload) printf '%s\n' '37 12298 21 0' ;;
	gaijin-tls) printf '%s\n' '2 12311 21 0' ;;
	lagofast-tls) printf '%s\n' '2 12312 21 0' ;;
	gearup-booster-tls) printf '%s\n' '2 12313 21 0' ;;
	blacknut-tls) printf '%s\n' '2 12314 21 0' ;;
	boosteroid-tls) printf '%s\n' '2 12315 21 0' ;;
	didi-services-tls) printf '%s\n' '2 16398 14 0' ;;
	apple-pcc-tls) printf '%s\n' '2 24595 15 0' ;;
	apple-siri-tls) printf '%s\n' '2 24596 15 0' ;;
	tencent-services-tls) printf '%s\n' '2 28739 1 0' ;;
	lenovo-services) printf '%s\n' '1 28740 1 0' ;;
	lenovo-services-tls) printf '%s\n' '2 28740 1 0' ;;
	intel-dsa-tls) printf '%s\n' '2 28741 17 0' ;;
	intel-services-tls) printf '%s\n' '2 28791 1 0' ;;
	ubuntu-connectivity-tls) printf '%s\n' '2 28742 1 0' ;;
	cloudflare-nel-tls) printf '%s\n' '2 28743 1 0' ;;
	amazon-alexa-tls) printf '%s\n' '2 28744 9 0' ;;
	waze-tls) printf '%s\n' '2 36868 20 0' ;;
	apple-icloud-tls) printf '%s\n' '2 28674 16 0' ;;
	twitch-tls) printf '%s\n' '2 4108 11 0' ;;
	claude-tls) printf '%s\n' '2 24580 15 0' ;;
	ubuntu-connectivity) printf '%s\n' '1 28742 1 0' ;;
	didi-services) printf '%s\n' '1 16398 14 0' ;;
	kugou-tls) printf '%s\n' '2 4131 11 0' ;;
	kuwo-tls) printf '%s\n' '2 4132 11 0' ;;
	ximalaya-tls) printf '%s\n' '2 4133 11 0' ;;
	xiaoyuzhou-tls) printf '%s\n' '2 4134 11 0' ;;
	qishui-music-tls) printf '%s\n' '2 4135 11 0' ;;
	iheartradio-tls) printf '%s\n' '2 4136 11 0' ;;
	siriusxm-tls) printf '%s\n' '2 4137 11 0' ;;
	directv-tls) printf '%s\n' '2 4138 11 0' ;;
	rutube-tls) printf '%s\n' '2 4139 11 0' ;;
	rumble-tls) printf '%s\n' '2 4140 11 0' ;;
	plex-tls) printf '%s\n' '2 4141 11 0' ;;
	yandex-music-tls) printf '%s\n' '2 4142 11 0' ;;
	kik-tls) printf '%s\n' '2 8220 12 0' ;;
	yandex-mail-tls) printf '%s\n' '2 8221 7 0' ;;
	bilibili-games-tls) printf '%s\n' '2 12316 21 0' ;;
	world-of-warcraft-tls) printf '%s\n' '2 12317 21 0' ;;
	xbox-game-pass-tls) printf '%s\n' '2 12318 21 0' ;;
	dofus-touch-tls) printf '%s\n' '2 12319 21 0' ;;
	dianping-tls) printf '%s\n' '2 16399 14 0' ;;
	dewu-tls) printf '%s\n' '2 16400 14 0' ;;
	smzdm-tls) printf '%s\n' '2 16401 14 0' ;;
	qunar-tls) printf '%s\n' '2 16402 14 0' ;;
	rail-12306-tls) printf '%s\n' '2 16403 14 0' ;;
	maoyan-tls) printf '%s\n' '2 16404 14 0' ;;
	alibaba-1688-tls) printf '%s\n' '2 16405 14 0' ;;
	jd-logistics-tls) printf '%s\n' '2 16406 14 0' ;;
	mafengwo-tls) printf '%s\n' '2 16407 14 0' ;;
	yandex-market-tls) printf '%s\n' '2 16408 14 0' ;;
	douban-tls) printf '%s\n' '2 20496 13 0' ;;
	hupu-tls) printf '%s\n' '2 20497 13 0' ;;
	likee-tls) printf '%s\n' '2 20498 13 0' ;;
	tumblr-tls) printf '%s\n' '2 20499 13 0' ;;
	badoo-tls) printf '%s\n' '2 20500 13 0' ;;
	vk-tls) printf '%s\n' '2 20501 13 0' ;;
	workbuddy-tls) printf '%s\n' '2 24597 15 0' ;;
	opencode-tls) printf '%s\n' '2 24598 15 0' ;;
	codebuddy-tls) printf '%s\n' '2 24599 15 0' ;;
	grammarly-tls) printf '%s\n' '2 24600 15 0' ;;
	openrouter-tls) printf '%s\n' '2 24601 15 0' ;;
	xiaoai-tls) printf '%s\n' '2 24602 15 0' ;;
	janitor-ai-tls) printf '%s\n' '2 24603 15 0' ;;
	vivo-services-tls) printf '%s\n' '2 28745 1 0' ;;
	vivo-app-store-tls) printf '%s\n' '2 28746 17 0' ;;
	vivo-browser-tls) printf '%s\n' '2 28792 1 0' ;;
	google-downloads) printf '%s\n' '1 28794 17 0' ;;
	google-downloads-tls) printf '%s\n' '2 28794 17 0' ;;
	alipay-resources) printf '%s\n' '1 28795 1 0' ;;
	alipay-resources-tls) printf '%s\n' '2 28795 1 0' ;;
	huatai-securities-tls) printf '%s\n' '2 32776 19 0' ;;
	samsung-services-tls) printf '%s\n' '2 28747 1 0' ;;
	sina-services-tls) printf '%s\n' '2 28748 1 0' ;;
	naver-services-tls) printf '%s\n' '2 28749 1 0' ;;
	kakao-services-tls) printf '%s\n' '2 28750 1 0' ;;
	accuweather-tls) printf '%s\n' '2 28751 1 0' ;;
	duolingo-tls) printf '%s\n' '2 28752 18 0' ;;
	tesla-services-tls) printf '%s\n' '2 28753 9 0' ;;
	sonos-tls) printf '%s\n' '2 28754 9 0' ;;
	google-nest-tls) printf '%s\n' '2 28755 9 0' ;;
	synology-services-tls) printf '%s\n' '2 28756 1 0' ;;
	yandex-disk-tls) printf '%s\n' '2 28757 16 0' ;;
	google-calendar-tls) printf '%s\n' '2 28758 18 0' ;;
	google-translate-tls) printf '%s\n' '2 28759 20 0' ;;
	microsoft-edge-tls) printf '%s\n' '2 28760 1 0' ;;
	msn-tls) printf '%s\n' '2 28761 1 0' ;;
	firebase-tls) printf '%s\n' '2 28762 1 0' ;;
	crashlytics-tls) printf '%s\n' '2 28763 1 0' ;;
	google-analytics-tls) printf '%s\n' '2 28764 1 0' ;;
	yandex-metrika-tls) printf '%s\n' '2 28765 1 0' ;;
	appsflyer-tls) printf '%s\n' '2 28766 1 0' ;;
	adjust-tls) printf '%s\n' '2 28767 1 0' ;;
	vungle-tls) printf '%s\n' '2 28768 1 0' ;;
	inmobi-tls) printf '%s\n' '2 28769 1 0' ;;
	pangle-tls) printf '%s\n' '2 28770 1 0' ;;
	pubmatic-tls) printf '%s\n' '2 28771 1 0' ;;
	amazon-ads-tls) printf '%s\n' '2 28772 1 0' ;;
	bidmachine-tls) printf '%s\n' '2 28773 1 0' ;;
	microsoft-clarity-tls) printf '%s\n' '2 28774 1 0' ;;
	ip-lookup-tls) printf '%s\n' '2 28775 1 0' ;;
	ocsp-endpoint-tls) printf '%s\n' '2 28776 1 0' ;;
	crl-endpoint-tls) printf '%s\n' '2 28777 1 0' ;;
	nvidia-services-tls) printf '%s\n' '2 28778 1 0' ;;
	bytedance-services-tls) printf '%s\n' '2 28779 1 0' ;;
	cursor-vm-tls) printf '%s\n' '2 28780 16 0' ;;
	tgalileo-tls) printf '%s\n' '2 28781 1 0' ;;
	iroh-relay-tls) printf '%s\n' '2 28782 1 0' ;;
	qnap-services-tls) printf '%s\n' '2 28783 1 0' ;;
	razer-services-tls) printf '%s\n' '2 28784 1 0' ;;
	alibaba-services-tls) printf '%s\n' '2 28785 1 0' ;;
	amazon-services-tls) printf '%s\n' '2 28786 1 0' ;;
	google-ads-tls) printf '%s\n' '2 28787 1 0' ;;
	wechat-pay-tls) printf '%s\n' '2 32770 19 0' ;;
	jd-pay-tls) printf '%s\n' '2 32771 19 0' ;;
	jd-finance-tls) printf '%s\n' '2 32772 19 0' ;;
	unionpay-tls) printf '%s\n' '2 32773 19 0' ;;
	china-merchants-bank) printf '%s\n' '1 32775 19 0' ;;
	china-merchants-bank-tls) printf '%s\n' '2 32775 19 0' ;;
	proton-wallet-tls) printf '%s\n' '2 32774 19 0' ;;
	amap-tls) printf '%s\n' '2 36869 20 0' ;;
	baidu-maps-tls) printf '%s\n' '2 36870 20 0' ;;
	bing-tls) printf '%s\n' '2 36871 20 0' ;;
	wikipedia-tls) printf '%s\n' '2 36872 20 0' ;;
	jd-tls) printf '%s\n' '2 16389 14 0' ;;
	zoom-tls) printf '%s\n' '2 8200 4 0' ;;
	kuaishou-tls) printf '%s\n' '2 20487 13 0' ;;
	temu-tls) printf '%s\n' '2 16387 14 0' ;;
	shein-tls) printf '%s\n' '2 16388 14 0' ;;
	iqiyi-tls) printf '%s\n' '2 4099 11 0' ;;
	microsoft-365-tls) printf '%s\n' '2 28702 18 0' ;;
	google-play-tls) printf '%s\n' '2 28677 17 0' ;;
	qq-tls) printf '%s\n' '2 8195 12 0' ;;
	wetype-tls) printf '%s\n' '2 28797 23 0' ;;
	jianying-tls) printf '%s\n' '2 28796 23 0' ;;
	toutiao-tls) printf '%s\n' '2 40961 22 0' ;;
	fanqie-novel-tls) printf '%s\n' '2 40962 22 0' ;;
	wechat-pay) printf '%s\n' '1 32770 19 0' ;;
	baidu-maps) printf '%s\n' '1 36870 20 0' ;;
	cursor-vm) printf '%s\n' '1 28780 16 0' ;;
	zoom-http) printf '%s\n' '1 8200 4 0' ;;
	xiaomi-services) printf '%s\n' '1 28732 1 0' ;;
	openai-api) printf '%s\n' '1 24592 15 0' ;;
	dingtalk) printf '%s\n' '22 8196 12 0' ;;
	qq) printf '%s\n' '23 8195 12 0' ;;
	iqiyi) printf '%s\n' '24 4099 11 0' ;;
	whatsapp) printf '%s\n' '33 8197 12 0' ;;
	discord) printf '%s\n' '34 8199 12 0' ;;
	spotify) printf '%s\n' '35 4101 11 0' ;;
	zoom) printf '%s\n' '36 8200 4 0' ;;
	*) return 1 ;;
	esac
}

validate_hex_payload()
{
	case_name=$1
	hex=$2
	case $hex in
	""|*[!0-9a-fA-F]*) fail "invalid payload hex in $case_name" ;;
	esac
	[ $((${#hex} % 2)) -eq 0 ] ||
		fail "odd payload hex length in $case_name"
}

validate_sequence()
{
	case_name=$1
	sequence=${2#seq:}
	old_ifs=$IFS
	IFS=,
	set -f
	set -- $sequence
	set +f
	IFS=$old_ifs
	[ "$#" -gt 0 ] && [ "$#" -le 16 ] ||
		fail "invalid sequence step count in $case_name"

	for sequence_step in "$@"; do
		case $sequence_step in
		s*|r*)
			validate_hex_payload "$case_name" "${sequence_step#?}"
			;;
		x*)
			sequence_pair=${sequence_step#?}
			case $sequence_pair in
			*/*) ;;
			*) fail "missing exchange separator in $case_name" ;;
			esac
			sequence_client=${sequence_pair%%/*}
			sequence_server=${sequence_pair#*/}
			case $sequence_server in
			*/*) fail "multiple exchange separators in $case_name" ;;
			esac
			validate_hex_payload "$case_name" "$sequence_client"
			validate_hex_payload "$case_name" "$sequence_server"
			;;
		*) fail "invalid sequence operation in $case_name" ;;
		esac
	done
}

validate_case()
{
	case_file=$1
	name=$2
	proto=$3
	l4=$4
	direction=$5
	port=$6
	payload=$7
	expectation=$8
	source_port=$9
	extra=${10}

	[ -n "$name" ] || fail "$case_file: empty case name"
	[ -z "$extra" ] || fail "$case_file: malformed case: $name"
	values=$(proto_values "$proto") ||
		fail "$case_file: unknown protocol in $name"
	set -- $values
	source_id=$1
	app_id=$2
	category_id=$3
	rule_id=$4
	case $l4 in tcp|udp) ;; *) fail "$case_file: invalid L4 in $name" ;; esac
	case $proto:$l4 in
		ssh:udp|wireguard:tcp|ftp:udp|smtp:udp|pop3:udp|pop3s:udp|imaps:udp|imap:udp|rtsp:udp|mqtt:udp|resp:udp|mysql:udp|postgresql:udp|rdp:udp|smb:udp|ntp:tcp|snmp:tcp|radius:tcp|tftp:tcp|socks:udp|coap:tcp)
			fail "$case_file: invalid protocol/L4 pair in $name" ;;
		dingtalk:udp|gree-payload:udp|wechat-payload:udp|wechat-relay:tcp|iqiyi:tcp|whatsapp:udp|discord:tcp|zoom:tcp)
		fail "$case_file: invalid application/L4 pair in $name" ;;
		honor-of-kings-payload:udp|qq-speed-payload:udp|huanle-doudizhu-payload:udp|netease-games-payload:tcp)
			fail "$case_file: invalid game/L4 pair in $name" ;;
	esac
	case $direction in original|reply|either) ;; *) fail "$case_file: invalid direction in $name" ;; esac
	case $port in ""|*[!0-9]*) fail "$case_file: invalid port in $name" ;; esac
	[ "$port" -gt 0 ] && [ "$port" -le 65535 ] ||
		fail "$case_file: port out of range in $name"
	if [ -n "$source_port" ]; then
		case $source_port in
		*[!0-9]*) fail "$case_file: invalid source port in $name" ;;
		esac
		[ "$source_port" -gt 0 ] && [ "$source_port" -le 65535 ] ||
			fail "$case_file: source port out of range in $name"
	fi
	case $payload in
	seq:*)
		[ "$l4" = tcp ] || fail "$case_file: sequence requires TCP in $name"
		validate_sequence "$name" "$payload"
		;;
	*/*)
		[ "$l4:$direction" = udp:reply ] ||
			fail "$case_file: request/reply pair requires UDP reply in $name"
		validate_hex_payload "$name" "${payload%%/*}"
		validate_hex_payload "$name" "${payload#*/}"
		;;
	*)
		[ "$direction" != either ] ||
			fail "$case_file: either direction requires a sequence in $name"
		validate_hex_payload "$name" "$payload"
		;;
	esac
	case $expectation in
	positive) negative= ;;
	negative) negative=-N ;;
	*) fail "$case_file: invalid expectation in $name" ;;
	esac
}

check_case_files()
{
	check_count=0
	for case_file in "$@"; do
		[ -r "$case_file" ] || fail "cannot read case file: $case_file"
		while IFS='|' read -r name proto l4 direction port payload expectation source_port extra; do
			case $name in
			""|'#'*) continue ;;
			esac
			validate_case "$case_file" "$name" "$proto" "$l4" \
				"$direction" "$port" "$payload" "$expectation" \
				"$source_port" "$extra"
			check_count=$((check_count + 1))
		done <"$case_file"
	done
	[ "$check_count" -gt 0 ] || fail "no corpus cases were loaded"
	printf 'PASS: checked %u DPI corpus case(s)\n' "$check_count"
}

wait_ready()
{
	ready_count=0
	while [ ! -e "$1" ]; do
		ready_count=$((ready_count + 1))
		[ "$ready_count" -le 100 ] || return 1
		sleep 0.02
	done
}

inject_case()
{
	l4=$1
	direction=$2
	port=$3
	payload=$4
	source_port=${5:-}
	ready_file=$TMP_DIR/ready.$$.${port}

	rm -f "$ready_file"
	case $payload in
	seq:*)
		sequence=${payload#seq:}
		ip netns exec "$SERVER_NS" "$TRAFFIC_BIN" server-sequence tcp \
			"$SERVER_IP" "$port" "$sequence" "$ready_file" &
		;;
	*)
		ip netns exec "$SERVER_NS" "$TRAFFIC_BIN" server "$l4" \
			"$SERVER_IP" "$port" "$direction" "$payload" "$ready_file" &
		;;
	esac
	server_pid=$!
	if ! wait_ready "$ready_file"; then
		kill "$server_pid" 2>/dev/null || true
		wait "$server_pid" 2>/dev/null || true
		fail "traffic server did not become ready"
	fi
	case $payload in
	seq:*)
		if ! ip netns exec "$CLIENT_NS" "$TRAFFIC_BIN" client-sequence tcp \
			"$SERVER_IP" "$port" "$sequence"; then
			traffic_failed=1
		else
			traffic_failed=0
		fi
		;;
	*)
		if [ -n "$source_port" ]; then
			client_source_arg=$source_port
		else
			client_source_arg=
		fi
		if ! ip netns exec "$CLIENT_NS" "$TRAFFIC_BIN" client "$l4" \
			"$SERVER_IP" "$port" "$direction" "$payload" \
			${client_source_arg:+"$client_source_arg"}; then
			traffic_failed=1
		else
			traffic_failed=0
		fi
		;;
	esac
	if [ "$traffic_failed" = 1 ]; then
		kill "$server_pid" 2>/dev/null || true
		wait "$server_pid" 2>/dev/null || true
		fail "traffic client failed"
	fi
	wait "$server_pid" || fail "traffic server failed"
}

expect_conntrack_dpi()
{
	awk -v tuple="sport=$1 dport=$2 " \
		-v fields="app_id=$3 category_id=$4 dpi_state=$5 " '
		index($0, tuple) { seen++; if (index($0, fields)) matched++ }
		END { exit !(seen == 1 && matched == 1) }
	' <&3 || fail "expected $5 ($3/$4) on $1 -> $2"
}

expect_unknown_reason()
{
	awk -v tuple="sport=$1 dport=$2 " -v diag="dpi_end=$3 dpi_miss=$4 dpi_reason=$5 " '
		$0 ~ tuple { seen++; if (index($0, diag) && / dpi_state=unknown /) matched++ }
		END { exit !(seen == 1 && matched == 1) }
	' <&3 || fail "expected unknown ($3/$4/$5) on $1 -> $2"
}

expect_plain_conntrack()
{
	awk '/ (user_ip|upload_dir|app_id|category_id|dpi_state|dpi_end|dpi_miss|dpi_reason|dpi_quic)=/ { bad++ }
		END { exit (NR == 0 || bad) }' ||
		fail "missing conntrack rows or unexpected DPI fields"
}

check_quic_diag()
{
	# Only the first datagram reaches the host parser in these cases.
	inject_case udp original "$2" "$3" "$1"
	expect_conntrack_dpi "$1" "$2" 0 0 pending
	for i in 2 3 4 5 6 7 8; do
		inject_case udp original "$2" 00 "$1"
	done
	awk -v tuple="sport=$1 dport=$2 " -v detail="dpi_quic=$4 " '
		index($0, tuple) { seen++; if (index($0, detail) &&
			/ dpi_end=budget dpi_miss=none dpi_reason=no_evidence / &&
			/ app_id=0 category_id=0 dpi_state=unknown /) matched++ }
		END { exit !(seen == 1 && matched == 1) }
	' <&3 || fail "expected UDP/$2 $4 on $1"
}

check_library()
{
	base=$((51000 + ($$ % 500) * 8))
	generation=$(field library_generation)
	catalog=/dev/natflow_dpi_catalog
	entries=$(field catalog_entries)
	exec 3<>"$CONNTRACK_CTL"
	printf 'dpi=1\n' >&3
	inject_case udp original 46100 00 "$base"
	inject_case udp original 46100 "$PRESSURE_PAYLOAD" "$((base + 1))"
	expect_conntrack_dpi "$base" 46100 0 0 pending
	expect_conntrack_dpi "$((base + 1))" 46100 4 4 matched
	# seq_open can return valid data even when it triggers a kernel warning.
	taint_before=$(cat /proc/sys/kernel/tainted)
	cat "$catalog" >"$TMP_DIR/before"
	exec 4<"$catalog"
	taint_after=$(cat /proc/sys/kernel/tainted)
	[ "$(( (taint_after & ~taint_before) & (1 << 9) ))" -eq 0 ] ||
		fail "new kernel warning (TAINT_WARN) while opening the DPI catalog"
	if insmod "$fixture" 2>/dev/null; then fail "accepted a second library"; fi
	rmmod natflow_dpi_lib
	[ "$(field library_loaded)" = 0 ] || fail "library still loaded"
	[ "$(field enable)" = 1 ] || fail "configuration changed"
	inject_case udp original 46100 00 "$base"
	inject_case udp original 46100 "$PRESSURE_PAYLOAD" "$((base + 2))"
	expect_conntrack_dpi "$base" 46100 0 0 unknown
	expect_unknown_reason "$base" 46100 aborted none no_evidence
	expect_conntrack_dpi "$((base + 1))" 46100 4 4 matched
	expect_conntrack_dpi "$((base + 2))" 46100 0 0 untracked
	for fault in 1 2 3 4 5; do
		if insmod "$fixture" fault="$fault" 2>/dev/null; then
			fail "bad library accepted for fault $fault"
		fi
	done
	[ "$(field library_generation)" = "$((generation + 1))" ] || fail "rejected library published"
	insmod "$fixture"
	[ "$(field library_version)" = 77 ] || fail "version not reported"
	cat <&4 >"$TMP_DIR/pinned"
	exec 4<&-
	cmp "$TMP_DIR/before" "$TMP_DIR/pinned" || fail "open catalog changed"
	grep -qx 'app_id=70000 category_id=21 name=RELOAD_TEST' "$catalog" || fail "missing new name"
	# HTTP GET for reload.example
	inject_case tcp original 46101 474554202f20485454502f312e310d0a486f73743a2072656c6f61642e6578616d706c650d0a0d0a "$((base + 3))"
	expect_conntrack_dpi "$((base + 3))" 46101 70000 21 matched
	expect_conntrack_dpi "$((base + 1))" 46100 4 4 matched
	rmmod natflow_dpi_fixture
	insmod "$library"
	[ "$(field library_generation)" = "$((generation + 4))" ] || fail "wrong reload count"
	[ "$(field catalog_entries)" -ge "$entries" ] || fail "catalog shrank"
	expect_conntrack_dpi "$((base + 3))" 46101 70000 21 matched
	"$usage_bin" --raw >"$TMP_DIR/usage"
	grep -q '"app_id":70000,"app_name":"RELOAD_TEST"' "$TMP_DIR/usage" ||
		fail "new name lost after rollback"
	inject_case udp original 46100 "$PRESSURE_PAYLOAD" "$((base + 4))"
	expect_conntrack_dpi "$((base + 4))" 46100 4 4 matched
	exec 3>&-
}

check_conntrack()
{
	# Avoid stale tuples when re-running the test on the same host.
	base=$((47000 + ($$ % 250) * 16))
	write_ctl enable=0
	inject_case udp original 46100 00 "$base"
	write_ctl enable=1
	inject_case udp original 46100 00 "$((base + 1))"
	inject_case udp original 46100 "$PRESSURE_PAYLOAD" "$((base + 2))"
	inject_case tcp original 46101 "$YOUTUBE_GET" "$((base + 3))"

	exec 3<>"$CONNTRACK_CTL"
	if printf 'dpi=2\n' >&3 2>/dev/null; then
		fail "invalid DPI display mode accepted"
	fi
	printf 'dpi=1\n' >&3
	expect_plain_conntrack <"$CONNTRACK_CTL"
	dd bs=1 count=1 <&3 >"$TMP_DIR/first" 2>/dev/null
	if printf 'dpi=usage\n' >&3 2>/dev/null; then
		fail "usage mode accepted during a short read"
	fi
	if printf 'dpi=0\n' >&3 2>/dev/null; then
		fail "format changed during a short read"
	fi
	cat <&3 >>"$TMP_DIR/first"
	printf 'dpi=usage\n' >&3
	cat <&3 >"$TMP_DIR/usage-scan"
	grep -q 'dpi_state=matched ' "$TMP_DIR/usage-scan" || fail "missing DPI usage rows"
	printf 'dpi=1\n' >&3
	awk '!/^ipv[46] .* user_ip=[^ ]+ upload_dir=[01-] app_id=[0-9]+ category_id=[0-9]+ dpi_state=[a-z]+ use=[0-9]+$/ { bad++ }
		END { exit (NR < 4 || bad) }' "$TMP_DIR/first" ||
		fail "incomplete extended conntrack rows after a short read"
	expect_conntrack_dpi "$base" 46100 0 0 untracked
	expect_conntrack_dpi "$((base + 1))" 46100 0 0 pending
	expect_conntrack_dpi "$((base + 2))" 46100 4 4 matched
	expect_conntrack_dpi "$((base + 3))" 46101 4097 11 matched
	for i in 2 3 4 5 6 7 8; do
		inject_case udp original 46100 00 "$((base + 1))"
	done
	expect_conntrack_dpi "$((base + 1))" 46100 0 0 unknown
	expect_unknown_reason "$((base + 1))" 46100 budget none no_evidence
	# An HTTP host without a rule. TCP close ends packet inspection.
	inject_case tcp original 46102 474554202f20485454502f312e310d0a486f73743a20746573742e696e76616c69640d0a0d0a "$((base + 4))"
	expect_unknown_reason "$((base + 4))" 46102 transport http domain_miss
	# PUT, OPTIONS and DELETE only reach the packet classifier. A valid
	# unlisted Host must be distinguishable from an unusable one.
	request=202f20485454502f312e310d0a486f73743a20
	unlisted=746573742e696e76616c69640d0a0d0a
	offset=11
	for method in 505554 4f5054494f4e53 44454c455445; do
		inject_case tcp original 46102 "$method$request$unlisted" "$((base + offset))"
		expect_unknown_reason "$((base + offset))" 46102 transport http domain_miss
		offset=$((offset + 1))
	done
	# PUT with mail.google.com, then an invalid host with an empty label.
	inject_case tcp original 46102 "505554${request}6d61696c2e676f6f676c652e636f6d0d0a0d0a" "$((base + 14))"
	expect_conntrack_dpi "$((base + 14))" 46102 8204 7 matched
	inject_case tcp original 46102 "505554${request}612e2e620d0a0d0a" "$((base + 15))"
	expect_unknown_reason "$((base + 15))" 46102 transport none no_evidence
	# A SOCKS5 request claims the machine, then an invalid reply excludes it.
	# The sequence client chooses its own ephemeral source port.
	inject_case tcp reply "$((base + 5))" seq:s050100,r00
	expect_unknown_reason '[0-9]+' "$((base + 5))" no_candidate none no_evidence
	# TCP/995 only supplies a port. Check the first ClientHello itself.
	hello=0303000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f000002002f0100
	with_sni="160301004f0100004b${hello}0020000a00040002001d00000014001200000f"
	without_sni="160301003701000033${hello}0008000a00040002001d"
	# mail.google.com and unknown.invalid have equal lengths.
	inject_case tcp original 995 "${with_sni}6d61696c2e676f6f676c652e636f6d" "$((base + 6))"
	expect_conntrack_dpi "$((base + 6))" 995 8204 7 matched
	inject_case tcp original 995 "$without_sni" "$((base + 7))"
	expect_unknown_reason "$((base + 7))" 995 transport none no_sni
	inject_case tcp original 995 "${with_sni}756e6b6e6f776e2e696e76616c6964" "$((base + 8))"
	expect_unknown_reason "$((base + 8))" 995 transport tls domain_miss
	# A truncated extension and a present but empty server_name prove neither.
	inject_case tcp original 995 "${without_sni%??}" "$((base + 9))"
	expect_unknown_reason "$((base + 9))" 995 transport none no_evidence
	inject_case tcp original 995 "16030100330100002f${hello}000400000000" "$((base + 10))"
	expect_unknown_reason "$((base + 10))" 995 transport none no_evidence
	# Short header, version negotiation, v2 long header and truncated v1 Initial.
	check_quic_diag "$((base + 1))" 443 4001020304050607 no_initial
	check_quic_diag "$((base + 2))" 443 c00000000008010203040506070800 no_initial
	check_quic_diag "$((base + 3))" 443 d06b3343cf08010203040506070800 unsupported_version
	check_quic_diag "$((base + 4))" 443 c00000000108010203040506070800 parse_failed
	check_quic_diag "$((base + 5))" 7844 4001020304050607 no_initial
	check_quic_diag "$((base + 6))" 7844 c00000000108010203040506070800 parse_failed
	[ "$(field quic_cache_miss)" = 0 ] && [ "$(field quic_non_initial_stop)" = 0 ] ||
		fail "a first datagram was counted as a failed continuation"
	# Clearing events preserves the wait. Disabling DPI ends it lazily,
	# even when the classifier stays loaded, without rearming on enable.
	inject_case udp original 46103 00 "$base"
	expect_conntrack_dpi "$base" 46103 0 0 pending
	write_ctl events_clear
	for counter in cache_saved cache_hit cache_miss crypto_gap crypto_nomem \
		cache_store_failed non_initial_stop reassembled need_more gap_recovered gap_skipped; do
		[ "$(field quic_$counter)" = 0 ] || fail "events_clear did not reset quic_$counter"
	done
	inject_case udp original 46103 00 "$base"
	expect_conntrack_dpi "$base" 46103 0 0 pending
	write_ctl enable=0
	expect_conntrack_dpi "$base" 46103 0 0 pending
	inject_case udp original 46103 "$PRESSURE_PAYLOAD" "$base"
	expect_unknown_reason "$base" 46103 aborted none no_evidence
	expect_conntrack_dpi "$((base + 2))" 46100 4 4 matched
	write_ctl enable=1
	inject_case udp original 46103 "$PRESSURE_PAYLOAD" "$base"
	expect_unknown_reason "$base" 46103 aborted none no_evidence
	printf 'dpi=0\n' >&3
	expect_plain_conntrack <&3
	exec 3>&-
}

inject_pressure()
{
	count=$1
	base_port=$2
	payload=$3
	pids=
	failed=0
	index=0

	while [ "$index" -lt "$count" ]; do
		inject_case udp original "$((base_port + index))" "$payload" &
		pids="$pids $!"
		index=$((index + 1))
	done
	for child_pid in $pids; do
		wait "$child_pid" || failed=1
	done
	[ "$failed" = 0 ] || fail "one or more pressure flows failed"
}

inject_stream()
{
	count=$1
	base_port=$2
	payload=$3
	parallel=$4
	index=0

	while [ "$index" -lt "$count" ]; do
		pids=
		failed=0
		batch=0
		while [ "$batch" -lt "$parallel" ] &&
			[ "$index" -lt "$count" ]; do
			inject_case udp original "$((base_port + index))" \
				"$payload" &
			pids="$pids $!"
			index=$((index + 1))
			batch=$((batch + 1))
		done
		for child_pid in $pids; do
			wait "$child_pid" || failed=1
		done
		[ "$failed" = 0 ] ||
			fail "one or more stream flows failed"
	done
}

inject_udp_count()
{
	count=$1
	port=$2
	source_port=$3
	ready_file=$TMP_DIR/udp-count-ready.$port

	rm -f "$ready_file"
	ip netns exec "$SERVER_NS" "$TRAFFIC_BIN" udp-count-server \
		"$SERVER_IP" "$port" "$count" "$ready_file" &
	server_pid=$!
	if ! wait_ready "$ready_file"; then
		kill "$server_pid" 2>/dev/null || true
		wait "$server_pid" 2>/dev/null || true
		fail "UDP count server did not become ready"
	fi
	if ! ip netns exec "$CLIENT_NS" "$TRAFFIC_BIN" udp-count-client \
		"$SERVER_IP" "$port" "$count" "$source_port"; then
		kill "$server_pid" 2>/dev/null || true
		wait "$server_pid" 2>/dev/null || true
		fail "UDP count client failed"
	fi
	wait "$server_pid" || fail "UDP count server failed"
}

start_tcp_ack_injection()
{
	count=$1
	ready_file=$TMP_DIR/tcp-ack-ready
	tcp_ack_done_file=$TMP_DIR/tcp-ack-done
	tcp_ack_continue_file=$TMP_DIR/tcp-ack-continue

	rm -f "$ready_file" "$tcp_ack_done_file" "$tcp_ack_continue_file"
	ip netns exec "$SERVER_NS" "$TRAFFIC_BIN" tcp-ack-server \
		"$SERVER_IP" "$PACKET_LIMIT_TCP_PORT" "$ready_file" &
	tcp_ack_server_pid=$!
	if ! wait_ready "$ready_file"; then
		kill "$tcp_ack_server_pid" 2>/dev/null || true
		wait "$tcp_ack_server_pid" 2>/dev/null || true
		tcp_ack_server_pid=
		fail "TCP ACK server did not become ready"
	fi
	ip netns exec "$CLIENT_NS" "$TRAFFIC_BIN" tcp-ack-client \
		"$SERVER_IP" "$PACKET_LIMIT_TCP_PORT" "$count" \
		"$PACKET_LIMIT_SOURCE_PORT" "$tcp_ack_done_file" \
		"$tcp_ack_continue_file" &
	tcp_ack_client_pid=$!
	if ! wait_ready "$tcp_ack_done_file"; then
		kill "$tcp_ack_client_pid" "$tcp_ack_server_pid" 2>/dev/null || true
		wait "$tcp_ack_client_pid" 2>/dev/null || true
		wait "$tcp_ack_server_pid" 2>/dev/null || true
		tcp_ack_client_pid=
		tcp_ack_server_pid=
		fail "TCP ACK client did not finish injection"
	fi
}

if [ "${1:-}" = __inject ]; then
	shift
	[ "$#" -eq 10 ] || fail "invalid internal injector arguments"
	CLIENT_NS=$1
	SERVER_NS=$2
	TRAFFIC_BIN=$3
	TMP_DIR=$4
	SERVER_IP=$5
	shift 5
	inject_case "$@"
	exit 0
fi

if [ "${1:-}" = __pressure_inject ]; then
	shift
	[ "$#" -eq 7 ] || fail "invalid internal pressure injector arguments"
	CLIENT_NS=$1
	SERVER_NS=$2
	TRAFFIC_BIN=$3
	TMP_DIR=$4
	pressure_events=$5
	pressure_port_base=$6
	pressure_payload=$7
	inject_pressure "$pressure_events" "$pressure_port_base" "$pressure_payload"
	exit 0
fi

if [ "${1:-}" = __stream_inject ]; then
	shift
	[ "$#" -eq 8 ] || fail "invalid internal stream injector arguments"
	CLIENT_NS=$1
	SERVER_NS=$2
	TRAFFIC_BIN=$3
	TMP_DIR=$4
	stream_events=$5
	stream_port_base=$6
	stream_payload=$7
	stream_parallel=$8
	inject_stream "$stream_events" "$stream_port_base" \
		"$stream_payload" "$stream_parallel"
	exit 0
fi

case ${1:-} in
-h|--help)
	usage
	exit 0
	;;
"")
	usage >&2
	exit 2
	;;
esac

if [ "$1" = --check ]; then
	shift
	[ "$#" -gt 0 ] || fail "no case files supplied"
	check_case_files "$@"
	exit 0
fi

if [ "$1" = --ipv6 ]; then
	ipv6_mode=1
	shift
	[ "$#" -gt 0 ] || fail "no IPv6 corpus case files supplied"
	CLIENT_IP=2001:db8:18::2
	SERVER_IP=2001:db8:19::2
	CLIENT_GW=2001:db8:18::1
	SERVER_GW=2001:db8:19::1
	ADDRESS_PREFIX=64
	FIREWALL=ip6tables
	FORWARD_CTL=/proc/sys/net/ipv6/conf/all/forwarding
	case ${1:-} in
	--queue-pressure|--queue-stream|--packet-limit)
		fail "IPv6 cannot be combined with queue pressure, stream, or packet-limit mode"
		;;
	esac
fi

if [ "${1:-}" = --library ]; then
	[ "$#" -eq 4 ] && [ -r "$2" ] && [ -r "$3" ] && [ -x "$4" ] ||
		fail "expected library, fixture and executable CLI paths"
	need_command insmod
	need_command rmmod
	need_command cmp
	[ -d /sys/module/natflow_dpi_lib ] && [ "$(field library_loaded)" = 1 ] ||
		fail "start with the production library loaded"
	library=$2
	fixture=$3
	usage_bin=$4
	shift 4
fi

if [ "${1:-}" = --conntrack ]; then
	conntrack_mode=1
	shift
	[ "$#" -eq 0 ] || fail "conntrack mode accepts no arguments"
	if [ ! -r "$CONNTRACK_CTL" ] || [ ! -w "$CONNTRACK_CTL" ]; then
		fail "$CONNTRACK_CTL is not readable and writable"
	fi
	need_command dd
fi

if [ "${1:-}" = --packet-limit ]; then
	packet_limit_mode=1
	shift
	[ "$#" -eq 0 ] || fail "packet-limit mode accepts no arguments"
fi

if [ "${1:-}" = --queue-pressure ]; then
	pressure_mode=1
	shift
	[ "$#" -le 2 ] || fail "queue pressure accepts at most cache and generated"
	if [ "$#" -ge 1 ]; then
		pressure_cache=$1
	fi
	if [ "$#" -eq 2 ]; then
		pressure_events=$2
	fi
	validate_count "queue pressure cache" "$pressure_cache"
	validate_count "generated event count" "$pressure_events"
	[ "$pressure_cache" -gt 0 ] ||
		fail "queue pressure cache must be positive"
	[ "$pressure_events" -gt "$pressure_cache" ] ||
		fail "generated events must exceed the cache limit"
	[ "$pressure_events" -le 256 ] ||
		fail "queue pressure is limited to 256 concurrent flows"
	[ "$((PRESSURE_PORT_BASE + pressure_events))" -le 65535 ] ||
		fail "queue pressure port range exceeds 65535"
fi

if [ "${1:-}" = --queue-stream ]; then
	stream_mode=1
	shift
	[ "$#" -le 3 ] ||
		fail "queue stream accepts at most cache, generated, and parallel"
	if [ "$#" -ge 1 ]; then
		stream_cache=$1
	fi
	if [ "$#" -ge 2 ]; then
		stream_events=$2
	fi
	if [ "$#" -eq 3 ]; then
		stream_parallel=$3
	fi
	validate_count "queue stream cache" "$stream_cache"
	validate_count "stream event count" "$stream_events"
	validate_count "stream parallel count" "$stream_parallel"
	[ "$stream_cache" -gt 0 ] ||
		fail "queue stream cache must be positive"
	[ "$stream_cache" -le 256 ] ||
		fail "queue stream cache is limited to 256 events"
	[ "$stream_events" -gt 0 ] ||
		fail "stream event count must be positive"
	[ "$stream_events" -le 256 ] ||
		fail "queue stream is limited to 256 flows"
	[ "$stream_parallel" -gt 0 ] &&
		[ "$stream_parallel" -le 64 ] ||
		fail "stream parallel count must be between 1 and 64"
	[ "$stream_parallel" -le "$stream_events" ] ||
		fail "stream parallel count exceeds generated events"
	[ "$stream_cache" -ge "$stream_parallel" ] ||
		fail "queue stream cache must cover one parallel batch"
	[ "$((PRESSURE_PORT_BASE + stream_events))" -le 65535 ] ||
		fail "queue stream port range exceeds 65535"
fi

[ "$(id -u)" = 0 ] || fail "root privileges are required"
[ -r "$CTL" ] && [ -w "$CTL" ] || fail "$CTL is not readable and writable"
[ -r "$QUEUE" ] && [ -w "$QUEUE" ] || fail "$QUEUE is not readable and writable"
if [ "$packet_limit_mode" = 1 ]; then
	[ -r "$ACCT_CTL" ] && [ -w "$ACCT_CTL" ] ||
		fail "$ACCT_CTL is not readable and writable"
fi
need_command awk
need_command ip
need_command "$FIREWALL"
need_command "$CC"

original_enable=$(field enable) || fail "missing DPI enable field"
[ "$original_enable" = 0 ] || [ "$original_enable" = 1 ] ||
	fail "invalid DPI enable field: $original_enable"
original_forward=$(cat "$FORWARD_CTL")
if [ "$packet_limit_mode" = 1 ]; then
	original_acct=$(cat "$ACCT_CTL")
	[ "$original_acct" = 0 ] || [ "$original_acct" = 1 ] ||
		fail "invalid nf_conntrack_acct value: $original_acct"
fi

mkdir "$TMP_DIR" || fail "temporary directory already exists: $TMP_DIR"
trap exit_cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if [ "$packet_limit_mode" = 1 ]; then
	printf '1\n' >"$ACCT_CTL"
fi

"$CC" -std=c11 -O2 -Wall -Wextra -Werror \
	-o "$ASSERT_BIN" "$REPO_DIR/tools/natflow-dpi-corpus.c"
"$CC" -std=c11 -O2 -Wall -Wextra -Werror \
	-o "$TRAFFIC_BIN" "$REPO_DIR/tools/natflow-dpi-traffic.c"
if [ "$pressure_mode" = 1 ] || [ "$stream_mode" = 1 ]; then
	"$CC" -std=c11 -O2 -Wall -Wextra -Werror \
		-o "$PRESSURE_BIN" \
		"$REPO_DIR/tools/natflow-dpi-queue-pressure.c"
fi

ip netns add "$CLIENT_NS"
topology_installed=1
ip netns add "$SERVER_NS"
ip link add "$CLIENT_IF" type veth peer name "$CLIENT_PEER"
ip link set "$CLIENT_PEER" netns "$CLIENT_NS"
ip link add "$SERVER_IF" type veth peer name "$SERVER_PEER"
ip link set "$SERVER_PEER" netns "$SERVER_NS"
ip link set "$CLIENT_IF" up
ip link set "$SERVER_IF" up
ip -n "$CLIENT_NS" link set lo up
ip -n "$CLIENT_NS" link set "$CLIENT_PEER" up
ip -n "$SERVER_NS" link set lo up
ip -n "$SERVER_NS" link set "$SERVER_PEER" up
if [ "$ipv6_mode" = 1 ]; then
	ip -6 address add "$CLIENT_GW/$ADDRESS_PREFIX" dev "$CLIENT_IF" nodad
	ip -6 address add "$SERVER_GW/$ADDRESS_PREFIX" dev "$SERVER_IF" nodad
	ip -n "$CLIENT_NS" -6 address add \
		"$CLIENT_IP/$ADDRESS_PREFIX" dev "$CLIENT_PEER" nodad
	ip -n "$CLIENT_NS" -6 route add default via "$CLIENT_GW"
	ip -n "$SERVER_NS" -6 address add \
		"$SERVER_IP/$ADDRESS_PREFIX" dev "$SERVER_PEER" nodad
	ip -n "$SERVER_NS" -6 route add default via "$SERVER_GW"
else
	ip address add "$CLIENT_GW/$ADDRESS_PREFIX" dev "$CLIENT_IF"
	ip address add "$SERVER_GW/$ADDRESS_PREFIX" dev "$SERVER_IF"
	ip -n "$CLIENT_NS" address add \
		"$CLIENT_IP/$ADDRESS_PREFIX" dev "$CLIENT_PEER"
	ip -n "$CLIENT_NS" route add default via "$CLIENT_GW"
	ip -n "$SERVER_NS" address add \
		"$SERVER_IP/$ADDRESS_PREFIX" dev "$SERVER_PEER"
	ip -n "$SERVER_NS" route add default via "$SERVER_GW"
fi
printf '1\n' >"$FORWARD_CTL"
"$FIREWALL" -I FORWARD -i "$CLIENT_IF" -o "$SERVER_IF" \
	-m conntrack --ctstate "$FIREWALL_CTSTATE" -j ACCEPT
firewall_installed=1
"$FIREWALL" -I FORWARD -i "$SERVER_IF" -o "$CLIENT_IF" \
	-m conntrack --ctstate "$FIREWALL_CTSTATE" -j ACCEPT

write_ctl enable=0
write_ctl events_clear
write_ctl enable=1

if [ -n "$library" ]; then
	check_library
	finish_cleanup
	printf 'PASS: DPI library unload, rejection, upgrade and rollback\n'
	exit 0
fi

if [ "$conntrack_mode" = 1 ]; then
	check_conntrack
	finish_cleanup
	printf 'PASS: conntrack DPI snapshots and per-open format\n'
	exit 0
fi

if [ "$packet_limit_mode" = 1 ]; then
	# Server-first SSH completes DPI before the client's HTTP Host arrives.
	ssh_banner=5353482d322e302d4f70656e5353485f392e360d0a
	inject_case tcp reply 46007 "seq:r$ssh_banner,s$YOUTUBE_GET"
	[ "$(field matches_ssh)" -eq 1 ] && [ "$(field domain_lookups)" -eq 0 ] ||
		fail "DPI domain lookup continued after the SSH reply classified the flow"
	write_ctl events_clear

	# Reuse one tuple. The fifth query is valid but past the original budget.
	for i in 1 2 3 4; do
		inject_case udp original 53 00 "$PACKET_LIMIT_SOURCE_PORT"
	done
	inject_case udp original 53 123401000001000000000000076578616d706c6503636f6d0000010001 "$PACKET_LIMIT_SOURCE_PORT"
	[ "$(field packet_inspect_original)" -eq 4 ] && [ "$(field matches)" -eq 0 ] ||
		fail "DNS inspected or classified a query after the original budget"
	# The probe is the seventh payload. The first reply can match on the eighth.
	inject_case udp original 53 00 "$PACKET_LIMIT_SOURCE_PORT"
	inject_case udp reply 53 123481800001000000000000076578616d706c6503636f6d0000010001 "$PACKET_LIMIT_SOURCE_PORT"
	[ "$(field packet_inspect_original)" -eq 4 ] &&
		[ "$(field packet_inspect_reply)" -eq 1 ] &&
		[ "$(field packet_match_reply)" -eq 1 ] && [ "$(field matches_dns)" -eq 1 ] ||
		fail "DNS reply did not retain its own inspection budget"
	write_ctl events_clear

	# One reply plus seven originals exhausts the flow even without acct.
	printf '0\n' >"$ACCT_CTL"
	inject_case udp reply 46005 00 "$PACKET_LIMIT_SOURCE_PORT"
	for i in 1 2 3 4 5; do
		inject_case udp original 46005 00 "$PACKET_LIMIT_SOURCE_PORT"
	done
	[ "$(field context_cleared_budget)" -eq 0 ] ||
		fail "asymmetric flow terminated before its eighth payload"
	inject_case udp original 46005 00 "$PACKET_LIMIT_SOURCE_PORT"
	[ "$(field context_cleared_budget)" -eq 1 ] &&
		[ "$(field packet_inspect_original)" -eq 4 ] &&
		[ "$(field packet_inspect_reply)" -eq 1 ] ||
		fail "asymmetric flow did not exit after eight payloads with 4/1 inspections"
	printf '1\n' >"$ACCT_CTL"
	write_ctl events_clear

	inject_udp_count "$PACKET_LIMIT" "$PACKET_LIMIT_UDP_PORT" \
		"$PACKET_LIMIT_SOURCE_PORT"
	actual_limit=$(field context_cleared_acct_limit)
	[ "$actual_limit" -eq 0 ] ||
		fail "packet 256 cleared context, context_cleared_acct_limit=$actual_limit"

	inject_udp_count "$((PACKET_LIMIT + 1))" \
		"$((PACKET_LIMIT_UDP_PORT + 1))" \
		"$PACKET_LIMIT_SOURCE_PORT"
	actual_limit=$(field context_cleared_acct_limit)
	actual_matches=$(field matches)
	actual_events=$(field events)
	actual_original_inspect=$(field packet_inspect_original)
	actual_reply_inspect=$(field packet_inspect_reply)
	[ "$actual_limit" -eq 1 ] ||
		fail "packet 257 did not clear context, context_cleared_acct_limit=$actual_limit"
	exec 3<>"$CONNTRACK_CTL"
	printf 'dpi=1\n' >&3
	expect_unknown_reason "$PACKET_LIMIT_SOURCE_PORT" "$((PACKET_LIMIT_UDP_PORT + 1))" acct_limit none no_evidence
	exec 3>&-
	[ "$actual_matches" -eq 0 ] && [ "$actual_events" -eq 0 ] ||
		fail "empty UDP packet-limit traffic produced a DPI match or event"
	[ "$actual_original_inspect" -eq 0 ] &&
		[ "$actual_reply_inspect" -eq 0 ] ||
		fail "empty UDP packet-limit traffic entered a payload parser"

	write_ctl events_clear
	actual_limit=$(field context_cleared_acct_limit)
	[ "$actual_limit" -eq 0 ] ||
		fail "events_clear did not reset context_cleared_acct_limit"

	start_tcp_ack_injection "$((PACKET_LIMIT + 4))"
	if ! wait_field_value context_cleared_acct_limit 1; then
		actual_limit=$(field context_cleared_acct_limit)
		printf '\n' >"$tcp_ack_continue_file"
		wait "$tcp_ack_client_pid" 2>/dev/null || true
		wait "$tcp_ack_server_pid" 2>/dev/null || true
		tcp_ack_client_pid=
		tcp_ack_server_pid=
		fail "zero-payload TCP ACKs did not clear context, context_cleared_acct_limit=$actual_limit"
	fi
	actual_limit=$(field context_cleared_acct_limit)
	actual_matches=$(field matches)
	actual_events=$(field events)
	actual_original_inspect=$(field packet_inspect_original)
	actual_reply_inspect=$(field packet_inspect_reply)
	printf '\n' >"$tcp_ack_continue_file"
	if ! wait "$tcp_ack_client_pid"; then
		tcp_ack_client_pid=
		fail "TCP ACK client failed"
	fi
	tcp_ack_client_pid=
	if ! wait "$tcp_ack_server_pid"; then
		tcp_ack_server_pid=
		fail "TCP ACK server failed"
	fi
	tcp_ack_server_pid=
	tcp_ack_continue_file=
	[ "$actual_matches" -eq 0 ] && [ "$actual_events" -eq 0 ] ||
		fail "zero-payload TCP ACKs produced a DPI match or event"
	[ "$actual_original_inspect" -eq 0 ] &&
		[ "$actual_reply_inspect" -eq 0 ] ||
		fail "zero-payload TCP ACKs entered a payload parser"

	finish_cleanup
	printf 'PASS: DPI packet limit boundary=%u and TCP ACK lifecycle\n' \
		"$PACKET_LIMIT"
	exit 0
fi

if [ "$pressure_mode" = 1 ]; then
	"$PRESSURE_BIN" -d "$QUEUE" -c "$pressure_cache" \
		-n "$pressure_events" -S "$CLIENT_IP" -T "$SERVER_IP" \
		-p "$PRESSURE_PORT_BASE" -a 4 -C 4 -r 0 -- \
		"$0" __pressure_inject "$CLIENT_NS" "$SERVER_NS" \
		"$TRAFFIC_BIN" "$TMP_DIR" "$pressure_events" \
		"$PRESSURE_PORT_BASE" "$PRESSURE_PAYLOAD"

	expected_lost=$((pressure_events - pressure_cache))
	actual_matches=$(field matches)
	actual_events=$(field events)
	actual_suppressed=$(field events_suppressed)
	actual_lost=$(field events_lost)
	actual_matches_stun=$(field matches_stun)
	actual_events_stun=$(field events_stun)
	[ "$actual_matches" -eq "$pressure_events" ] ||
		fail "matches=$actual_matches, expected $pressure_events"
	[ "$actual_events" -eq "$pressure_cache" ] ||
		fail "events=$actual_events, expected $pressure_cache"
	[ "$actual_suppressed" -eq 0 ] ||
		fail "events_suppressed=$actual_suppressed, expected 0"
	[ "$actual_lost" -eq "$expected_lost" ] ||
		fail "events_lost=$actual_lost, expected $expected_lost"
	[ "$actual_matches_stun" -eq "$pressure_events" ] ||
		fail "matches_stun=$actual_matches_stun, expected $pressure_events"
	[ "$actual_events_stun" -eq "$pressure_cache" ] ||
		fail "events_stun=$actual_events_stun, expected $pressure_cache"
	[ "$actual_matches" -eq \
		"$((actual_events + actual_suppressed + actual_lost))" ] ||
		fail "DPI event counters violate the accounting invariant"

	finish_cleanup
	printf 'PASS: DPI queue pressure cache=%u generated=%u lost=%u\n' \
		"$pressure_cache" "$pressure_events" "$expected_lost"
	exit 0
fi

if [ "$stream_mode" = 1 ]; then
	"$PRESSURE_BIN" -d "$QUEUE" -c "$stream_cache" \
		-n "$stream_events" -S "$CLIENT_IP" -T "$SERVER_IP" \
		-p "$PRESSURE_PORT_BASE" -a 4 -C 4 -r 0 \
		-w "$STREAM_TIMEOUT_MS" -- \
		"$0" __stream_inject "$CLIENT_NS" "$SERVER_NS" \
		"$TRAFFIC_BIN" "$TMP_DIR" "$stream_events" \
		"$PRESSURE_PORT_BASE" "$PRESSURE_PAYLOAD" "$stream_parallel"

	actual_matches=$(field matches)
	actual_events=$(field events)
	actual_suppressed=$(field events_suppressed)
	actual_lost=$(field events_lost)
	actual_matches_stun=$(field matches_stun)
	actual_events_stun=$(field events_stun)
	[ "$actual_matches" -eq "$stream_events" ] ||
		fail "matches=$actual_matches, expected $stream_events"
	[ "$actual_events" -eq "$stream_events" ] ||
		fail "events=$actual_events, expected $stream_events"
	[ "$actual_suppressed" -eq 0 ] ||
		fail "events_suppressed=$actual_suppressed, expected 0"
	[ "$actual_lost" -eq 0 ] ||
		fail "events_lost=$actual_lost, expected 0"
	[ "$actual_matches_stun" -eq "$stream_events" ] ||
		fail "matches_stun=$actual_matches_stun, expected $stream_events"
	[ "$actual_events_stun" -eq "$stream_events" ] ||
		fail "events_stun=$actual_events_stun, expected $stream_events"
	[ "$actual_matches" -eq \
		"$((actual_events + actual_suppressed + actual_lost))" ] ||
		fail "DPI event counters violate the accounting invariant"

	finish_cleanup
	printf 'PASS: DPI queue stream cache=%u generated=%u parallel=%u\n' \
		"$stream_cache" "$stream_events" "$stream_parallel"
	exit 0
fi

case_count=0
for case_file in "$@"; do
	[ -r "$case_file" ] || fail "cannot read case file: $case_file"
	while IFS='|' read -r name proto l4 direction port payload expectation source_port extra; do
		case $name in
		""|'#'*) continue ;;
		esac
		validate_case "$case_file" "$name" "$proto" "$l4" \
			"$direction" "$port" "$payload" "$expectation" \
			"$source_port" "$extra"

		printf 'CASE: %s\n' "$name"
		if ! "$ASSERT_BIN" -d "$QUEUE" -S "$CLIENT_IP" -T "$SERVER_IP" \
			-P "$l4" -p "$port" -s "$source_id" -D "$direction" \
			-a "$app_id" -c "$category_id" -r "$rule_id" $negative -- \
			"$0" __inject "$CLIENT_NS" "$SERVER_NS" "$TRAFFIC_BIN" \
			"$TMP_DIR" "$SERVER_IP" "$l4" "$direction" "$port" "$payload" \
			"$source_port"; then
			dump_failure_state
			fail "corpus case failed: $name"
		fi
		case_count=$((case_count + 1))
	done <"$case_file"
done

[ "$case_count" -gt 0 ] || fail "no corpus cases were loaded"
finish_cleanup
if [ "$ipv6_mode" = 1 ]; then
	printf 'PASS: %u IPv6 DPI corpus case(s)\n' "$case_count"
else
	printf 'PASS: %u DPI corpus case(s)\n' "$case_count"
fi
