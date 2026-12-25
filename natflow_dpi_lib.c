/* Replaceable classifier. No Netfilter hooks, device files or connection ownership. */
#include <linux/module.h>
#include <linux/in.h>
#include <linux/string.h>
#include "natflow_dpi.h"
#include "natflow_dpi_lib.h"
#include "natflow_l7.h"

enum natflow_dpi_domain_kind {
	NATFLOW_DPI_DOMAIN_EXACT = 0,
	NATFLOW_DPI_DOMAIN_SUFFIX = 1,
};

enum natflow_dpi_proto {
	NATFLOW_DPI_PROTO_DNS = 1,
	NATFLOW_DPI_PROTO_SSH = 2,
	NATFLOW_DPI_PROTO_WIREGUARD = 3,
	NATFLOW_DPI_PROTO_STUN = 4,
	NATFLOW_DPI_PROTO_TURN = 5,
	NATFLOW_DPI_PROTO_BITTORRENT = 6,
	NATFLOW_DPI_PROTO_FTP = 7,
	NATFLOW_DPI_PROTO_SMTP = 8,
	NATFLOW_DPI_PROTO_POP3 = 9,
	NATFLOW_DPI_PROTO_IMAP = 10,
	NATFLOW_DPI_PROTO_SIP = 11,
	NATFLOW_DPI_PROTO_RTSP = 12,
	NATFLOW_DPI_PROTO_MQTT = 13,
	NATFLOW_DPI_PROTO_RESP = 14,
	NATFLOW_DPI_PROTO_MYSQL = 15,
	NATFLOW_DPI_PROTO_POSTGRESQL = 16,
	NATFLOW_DPI_PROTO_RDP = 17,
	NATFLOW_DPI_PROTO_SMB = 18,
	NATFLOW_DPI_PROTO_NTP = 19,
	NATFLOW_DPI_PROTO_SNMP = 20,
	NATFLOW_DPI_PROTO_RADIUS = 21,
	NATFLOW_DPI_PROTO_TFTP = 22,
	NATFLOW_DPI_PROTO_LDAP = 23,
	NATFLOW_DPI_PROTO_NFS = 24,
	NATFLOW_DPI_PROTO_SOCKS = 25,
	NATFLOW_DPI_PROTO_COAP = 26,
};

#define NATFLOW_DPI_PROTO_BIT(proto) (1U << ((proto) - 1))
#define NATFLOW_DPI_PROTO_ALL_MASK \
	((1U << NATFLOW_DPI_PROTO_COAP) - 1)

/* These bits only compact discovery state; dispatch is explicit below. */
enum natflow_dpi_machine_class_id {
	NATFLOW_DPI_MACHINE_CLASS_DNS,
	NATFLOW_DPI_MACHINE_CLASS_STUN_TURN,
	NATFLOW_DPI_MACHINE_CLASS_SSH,
	NATFLOW_DPI_MACHINE_CLASS_WIREGUARD,
	NATFLOW_DPI_MACHINE_CLASS_BITTORRENT,
	NATFLOW_DPI_MACHINE_CLASS_TEXT,
	NATFLOW_DPI_MACHINE_CLASS_DATABASE,
	NATFLOW_DPI_MACHINE_CLASS_BINARY,
	NATFLOW_DPI_MACHINE_CLASS_MAX,
};

#define NATFLOW_DPI_MACHINE_CLASS_BIT(id) (1U << (id))
#define NATFLOW_DPI_IQIYI_PAYLOAD_MIN 121
#define NATFLOW_DPI_IQIYI_PAYLOAD_MAX 299

#define NATFLOW_DPI_AUTOMATON_DISCOVERY_MASK 0x00ffu
#define NATFLOW_DPI_AUTOMATON_MACHINE_MASK 0x7f00u
#define NATFLOW_DPI_AUTOMATON_MACHINE_SHIFT 8
#define NATFLOW_DPI_AUTOMATON_STATE_MASK 0x00ffu

enum natflow_dpi_automaton_machine {
	NATFLOW_DPI_AUTOMATON_MACHINE_NONE,
	NATFLOW_DPI_AUTOMATON_MACHINE_RDP,
	NATFLOW_DPI_AUTOMATON_MACHINE_SOCKS,
	NATFLOW_DPI_AUTOMATON_MACHINE_WHATSAPP,
};

enum natflow_dpi_rdp_state {
	NATFLOW_DPI_RDP_HAVE_REQUEST = 0x01,
	NATFLOW_DPI_RDP_HAVE_CONFIRM = 0x02,
	NATFLOW_DPI_RDP_COMPLETE = NATFLOW_DPI_RDP_HAVE_REQUEST |
	                           NATFLOW_DPI_RDP_HAVE_CONFIRM,
};

enum natflow_dpi_socks_state {
	NATFLOW_DPI_SOCKS_VERSION_4 = 0x04,
	NATFLOW_DPI_SOCKS_VERSION_5 = 0x05,
};

#define NATFLOW_DPI_WHATSAPP_MATCHED_MASK 0x0fu
#define NATFLOW_DPI_WHATSAPP_REPLY_STATE 0x10u

static bool natflow_dpi_automaton_claimed(unsigned int automaton)
{
	return (automaton & NATFLOW_DPI_AUTOMATON_CLAIMED) != 0;
}

static unsigned int natflow_dpi_automaton_machine(unsigned int automaton)
{
	return (automaton & NATFLOW_DPI_AUTOMATON_MACHINE_MASK) >>
	       NATFLOW_DPI_AUTOMATON_MACHINE_SHIFT;
}

static unsigned int natflow_dpi_automaton_word(unsigned int machine,
        unsigned int state)
{
	return NATFLOW_DPI_AUTOMATON_CLAIMED |
	       ((machine << NATFLOW_DPI_AUTOMATON_MACHINE_SHIFT) &
	        NATFLOW_DPI_AUTOMATON_MACHINE_MASK) |
	       (state & NATFLOW_DPI_AUTOMATON_STATE_MASK);
}

struct natflow_dpi_payload_app_result {
	u32 app_id;
	unsigned int source;
	bool excluded;
};

struct natflow_dpi_http_message_view {
	struct natflow_l7_data_view start_line;
	struct natflow_l7_data_view headers;
	struct natflow_l7_data_view host;
	struct natflow_l7_data_view user_agent;
	struct natflow_l7_data_view content_type;
	struct natflow_l7_data_view body;
	bool request;
	bool response;
};

enum natflow_dpi_native_machine_status {
	NATFLOW_DPI_NATIVE_MACHINE_PENDING,
	NATFLOW_DPI_NATIVE_MACHINE_TERMINAL,
	NATFLOW_DPI_NATIVE_MACHINE_EXCLUDED,
};

struct natflow_dpi_native_machine_result {
	unsigned int proto;
	unsigned char status;
};

struct natflow_dpi_static_domain {
	const char *host;
	unsigned short host_len;
	unsigned char kind;
	unsigned int app_id;
};

#define NATFLOW_DPI_STATIC_DOMAIN(_host, _kind, _app_id) \
	{ (_host), sizeof(_host) - 1, (_kind), (_app_id) }

/* Sorted by published app_id. The protocol prefix is also indexed by proto - 1. */
static const struct natflow_dpi_app_meta natflow_dpi_app_catalog[] = {
	{	NATFLOW_DPI_APP_DNS, NATFLOW_DPI_CATEGORY_INFRASTRUCTURE,
		NATFLOW_DPI_PROTO_DNS, "DNS"
	},
	{	NATFLOW_DPI_APP_SSH, NATFLOW_DPI_CATEGORY_REMOTE_ACCESS,
		NATFLOW_DPI_PROTO_SSH, "SSH"
	},
	{	NATFLOW_DPI_APP_WIREGUARD, NATFLOW_DPI_CATEGORY_VPN_TUNNEL,
		NATFLOW_DPI_PROTO_WIREGUARD, "WIREGUARD"
	},
	{	NATFLOW_DPI_APP_STUN, NATFLOW_DPI_CATEGORY_REALTIME,
		NATFLOW_DPI_PROTO_STUN, "STUN"
	},
	{	NATFLOW_DPI_APP_TURN, NATFLOW_DPI_CATEGORY_REALTIME,
		NATFLOW_DPI_PROTO_TURN, "TURN"
	},
	{	NATFLOW_DPI_APP_BITTORRENT, NATFLOW_DPI_CATEGORY_FILE_SHARING,
		NATFLOW_DPI_PROTO_BITTORRENT, "BITTORRENT"
	},
	{	NATFLOW_DPI_APP_FTP, NATFLOW_DPI_CATEGORY_FILE_TRANSFER,
		NATFLOW_DPI_PROTO_FTP, "FTP"
	},
	{	NATFLOW_DPI_APP_SMTP, NATFLOW_DPI_CATEGORY_EMAIL,
		NATFLOW_DPI_PROTO_SMTP, "SMTP"
	},
	{	NATFLOW_DPI_APP_POP3, NATFLOW_DPI_CATEGORY_EMAIL,
		NATFLOW_DPI_PROTO_POP3, "POP3"
	},
	{	NATFLOW_DPI_APP_IMAP, NATFLOW_DPI_CATEGORY_EMAIL,
		NATFLOW_DPI_PROTO_IMAP, "IMAP"
	},
	{	NATFLOW_DPI_APP_SIP, NATFLOW_DPI_CATEGORY_VOIP,
		NATFLOW_DPI_PROTO_SIP, "SIP"
	},
	{	NATFLOW_DPI_APP_RTSP, NATFLOW_DPI_CATEGORY_REALTIME,
		NATFLOW_DPI_PROTO_RTSP, "RTSP"
	},
	{	NATFLOW_DPI_APP_MQTT, NATFLOW_DPI_CATEGORY_IOT,
		NATFLOW_DPI_PROTO_MQTT, "MQTT"
	},
	{	NATFLOW_DPI_APP_RESP, NATFLOW_DPI_CATEGORY_DATABASE,
		NATFLOW_DPI_PROTO_RESP, "RESP"
	},
	{	NATFLOW_DPI_APP_MYSQL, NATFLOW_DPI_CATEGORY_DATABASE,
		NATFLOW_DPI_PROTO_MYSQL, "MYSQL"
	},
	{	NATFLOW_DPI_APP_POSTGRESQL, NATFLOW_DPI_CATEGORY_DATABASE,
		NATFLOW_DPI_PROTO_POSTGRESQL, "POSTGRESQL"
	},
	{	NATFLOW_DPI_APP_RDP, NATFLOW_DPI_CATEGORY_REMOTE_ACCESS,
		NATFLOW_DPI_PROTO_RDP, "RDP"
	},
	{	NATFLOW_DPI_APP_SMB, NATFLOW_DPI_CATEGORY_FILE_SHARING,
		NATFLOW_DPI_PROTO_SMB, "SMB"
	},
	{	NATFLOW_DPI_APP_NTP, NATFLOW_DPI_CATEGORY_INFRASTRUCTURE,
		NATFLOW_DPI_PROTO_NTP, "NTP"
	},
	{	NATFLOW_DPI_APP_SNMP, NATFLOW_DPI_CATEGORY_INFRASTRUCTURE,
		NATFLOW_DPI_PROTO_SNMP, "SNMP"
	},
	{	NATFLOW_DPI_APP_RADIUS, NATFLOW_DPI_CATEGORY_INFRASTRUCTURE,
		NATFLOW_DPI_PROTO_RADIUS, "RADIUS"
	},
	{	NATFLOW_DPI_APP_TFTP, NATFLOW_DPI_CATEGORY_FILE_TRANSFER,
		NATFLOW_DPI_PROTO_TFTP, "TFTP"
	},
	{	NATFLOW_DPI_APP_LDAP, NATFLOW_DPI_CATEGORY_INFRASTRUCTURE,
		NATFLOW_DPI_PROTO_LDAP, "LDAP"
	},
	{	NATFLOW_DPI_APP_NFS, NATFLOW_DPI_CATEGORY_FILE_SHARING,
		NATFLOW_DPI_PROTO_NFS, "NFS"
	},
	{	NATFLOW_DPI_APP_SOCKS, NATFLOW_DPI_CATEGORY_VPN_TUNNEL,
		NATFLOW_DPI_PROTO_SOCKS, "SOCKS"
	},
	{	NATFLOW_DPI_APP_COAP, NATFLOW_DPI_CATEGORY_IOT,
		NATFLOW_DPI_PROTO_COAP, "COAP"
	},
	{	NATFLOW_DPI_APP_YOUTUBE, NATFLOW_DPI_CATEGORY_STREAMING,
		0, "YOUTUBE"
	},
	{	NATFLOW_DPI_APP_NETFLIX, NATFLOW_DPI_CATEGORY_STREAMING,
		0, "NETFLIX"
	},
	{	NATFLOW_DPI_APP_IQIYI, NATFLOW_DPI_CATEGORY_STREAMING,
		0, "IQIYI"
	},
	{	NATFLOW_DPI_APP_TENCENT_VIDEO, NATFLOW_DPI_CATEGORY_STREAMING,
		0, "TENCENT_VIDEO"
	},
	{	NATFLOW_DPI_APP_SPOTIFY, NATFLOW_DPI_CATEGORY_STREAMING,
		0, "SPOTIFY"
	},
	{	NATFLOW_DPI_APP_APPLE_TV, NATFLOW_DPI_CATEGORY_STREAMING,
		0, "APPLE_TV"
	},
	{	NATFLOW_DPI_APP_TELEGRAM, NATFLOW_DPI_CATEGORY_COMMUNICATION,
		0, "TELEGRAM"
	},
	{	NATFLOW_DPI_APP_WECHAT, NATFLOW_DPI_CATEGORY_COMMUNICATION,
		0, "WECHAT"
	},
	{	NATFLOW_DPI_APP_QQ, NATFLOW_DPI_CATEGORY_COMMUNICATION,
		0, "QQ"
	},
	{	NATFLOW_DPI_APP_DINGTALK, NATFLOW_DPI_CATEGORY_COMMUNICATION,
		0, "DINGTALK"
	},
	{	NATFLOW_DPI_APP_WHATSAPP, NATFLOW_DPI_CATEGORY_COMMUNICATION,
		0, "WHATSAPP"
	},
	{	NATFLOW_DPI_APP_MESSENGER, NATFLOW_DPI_CATEGORY_COMMUNICATION,
		0, "MESSENGER"
	},
	{	NATFLOW_DPI_APP_DISCORD, NATFLOW_DPI_CATEGORY_COMMUNICATION,
		0, "DISCORD"
	},
	{	NATFLOW_DPI_APP_ZOOM, NATFLOW_DPI_CATEGORY_REALTIME,
		0, "ZOOM"
	},
	{	NATFLOW_DPI_APP_GOOGLE_MEET, NATFLOW_DPI_CATEGORY_REALTIME,
		0, "GOOGLE_MEET"
	},
	{	NATFLOW_DPI_APP_GOOGLE_CHAT, NATFLOW_DPI_CATEGORY_COMMUNICATION,
		0, "GOOGLE_CHAT"
	},
	{	NATFLOW_DPI_APP_MS_TEAMS, NATFLOW_DPI_CATEGORY_COLLABORATION,
		0, "MS_TEAMS"
	},
	{	NATFLOW_DPI_APP_GMAIL, NATFLOW_DPI_CATEGORY_EMAIL,
		0, "GMAIL"
	},
	{	NATFLOW_DPI_APP_OUTLOOK, NATFLOW_DPI_CATEGORY_EMAIL,
		0, "OUTLOOK"
	},
	{	NATFLOW_DPI_APP_TAOBAO, NATFLOW_DPI_CATEGORY_SHOPPING,
		0, "TAOBAO"
	},
	{	NATFLOW_DPI_APP_ALIEXPRESS, NATFLOW_DPI_CATEGORY_SHOPPING,
		0, "ALIEXPRESS"
	},
	{	NATFLOW_DPI_APP_TEMU, NATFLOW_DPI_CATEGORY_SHOPPING,
		0, "TEMU"
	},
	{	NATFLOW_DPI_APP_SHEIN, NATFLOW_DPI_CATEGORY_SHOPPING,
		0, "SHEIN"
	},
	{	NATFLOW_DPI_APP_TIKTOK, NATFLOW_DPI_CATEGORY_SOCIAL_NETWORK,
		0, "TIKTOK"
	},
	{	NATFLOW_DPI_APP_FACEBOOK, NATFLOW_DPI_CATEGORY_SOCIAL_NETWORK,
		0, "FACEBOOK"
	},
	{	NATFLOW_DPI_APP_INSTAGRAM, NATFLOW_DPI_CATEGORY_SOCIAL_NETWORK,
		0, "INSTAGRAM"
	},
	{	NATFLOW_DPI_APP_TWITTER, NATFLOW_DPI_CATEGORY_SOCIAL_NETWORK,
		0, "TWITTER"
	},
	{	NATFLOW_DPI_APP_WEIBO, NATFLOW_DPI_CATEGORY_SOCIAL_NETWORK,
		0, "WEIBO"
	},
	{	NATFLOW_DPI_APP_CHATGPT, NATFLOW_DPI_CATEGORY_ARTIFICIAL_INTELLIGENCE,
		0, "CHATGPT"
	},
	{	NATFLOW_DPI_APP_DEEPSEEK, NATFLOW_DPI_CATEGORY_ARTIFICIAL_INTELLIGENCE,
		0, "DEEPSEEK"
	},
	{	NATFLOW_DPI_APP_GEMINI, NATFLOW_DPI_CATEGORY_ARTIFICIAL_INTELLIGENCE,
		0, "GEMINI"
	},
	{	NATFLOW_DPI_APP_CLAUDE, NATFLOW_DPI_CATEGORY_ARTIFICIAL_INTELLIGENCE,
		0, "CLAUDE"
	},
	{	NATFLOW_DPI_APP_PERPLEXITY, NATFLOW_DPI_CATEGORY_ARTIFICIAL_INTELLIGENCE,
		0, "PERPLEXITY"
	},
	{	NATFLOW_DPI_APP_NOTEBOOKLM, NATFLOW_DPI_CATEGORY_ARTIFICIAL_INTELLIGENCE,
		0, "NOTEBOOKLM"
	},
	{	NATFLOW_DPI_APP_APPLE_PUSH, NATFLOW_DPI_CATEGORY_INFRASTRUCTURE,
		0, "APPLE_PUSH"
	},
	{	NATFLOW_DPI_APP_APPLE_ICLOUD, NATFLOW_DPI_CATEGORY_CLOUD,
		0, "APPLE_ICLOUD"
	},
	{	NATFLOW_DPI_APP_ICLOUD_PRIVATE_RELAY, NATFLOW_DPI_CATEGORY_VPN_TUNNEL,
		0, "ICLOUD_PRIVATE_RELAY"
	},
	{	NATFLOW_DPI_APP_APPLE_APP_STORE, NATFLOW_DPI_CATEGORY_SOFTWARE_DISTRIBUTION,
		0, "APPLE_APP_STORE"
	},
	{	NATFLOW_DPI_APP_GOOGLE_PLAY, NATFLOW_DPI_CATEGORY_SOFTWARE_DISTRIBUTION,
		0, "GOOGLE_PLAY"
	},
	{	NATFLOW_DPI_APP_GOOGLE_SERVICES, NATFLOW_DPI_CATEGORY_INFRASTRUCTURE,
		0, "GOOGLE_SERVICES"
	},
	{	NATFLOW_DPI_APP_WINDOWS_UPDATE, NATFLOW_DPI_CATEGORY_SOFTWARE_DISTRIBUTION,
		0, "WINDOWS_UPDATE"
	},
	{	NATFLOW_DPI_APP_GOOGLE_DRIVE, NATFLOW_DPI_CATEGORY_CLOUD,
		0, "GOOGLE_DRIVE"
	},
	{	NATFLOW_DPI_APP_GOOGLE_DOCS, NATFLOW_DPI_CATEGORY_COLLABORATION,
		0, "GOOGLE_DOCS"
	},
	{	NATFLOW_DPI_APP_HUAWEI_CLOUD, NATFLOW_DPI_CATEGORY_CLOUD,
		0, "HUAWEI_CLOUD"
	},
	{	NATFLOW_DPI_APP_APPLE_SERVICES, NATFLOW_DPI_CATEGORY_INFRASTRUCTURE,
		0, "APPLE_SERVICES"
	},
	{	NATFLOW_DPI_APP_MICROSOFT_SERVICES, NATFLOW_DPI_CATEGORY_INFRASTRUCTURE,
		0, "MICROSOFT_SERVICES"
	},
	{	NATFLOW_DPI_APP_ALIPAY, NATFLOW_DPI_CATEGORY_PAYMENT,
		0, "ALIPAY"
	},
	{	NATFLOW_DPI_APP_BAIDU_SEARCH, NATFLOW_DPI_CATEGORY_SEARCH,
		0, "BAIDU_SEARCH"
	},
};

/* Exact entries precede suffix entries; suffix entries are longest first. */
static const struct natflow_dpi_static_domain natflow_dpi_static_domains[] = {
	NATFLOW_DPI_STATIC_DOMAIN("youtu.be", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_YOUTUBE),
	NATFLOW_DPI_STATIC_DOMAIN("p16-tiktokcdn-com.akamaized.net",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("p16-va-default.akamaized.net",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("tiktokcdn.liveplay.myqcloud.com",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("instagram.c10r.facebook.com",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_INSTAGRAM),
	NATFLOW_DPI_STATIC_DOMAIN("fbstatic-a.akamaihd.net",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_FACEBOOK),
	NATFLOW_DPI_STATIC_DOMAIN("audio4-ak-spotify-com.akamaized.net",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_SPOTIFY),
	NATFLOW_DPI_STATIC_DOMAIN("audio-ak-spotify-com.akamaized.net",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_SPOTIFY),
	NATFLOW_DPI_STATIC_DOMAIN("heads-ak-spotify-com.akamaized.net",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_SPOTIFY),
	NATFLOW_DPI_STATIC_DOMAIN("spotify-com.akamaized.net",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_SPOTIFY),
	NATFLOW_DPI_STATIC_DOMAIN("spotify.com.edgesuite.net",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_SPOTIFY),
	NATFLOW_DPI_STATIC_DOMAIN("spotify.map.fastly.net",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_SPOTIFY),
	NATFLOW_DPI_STATIC_DOMAIN("spotify.edgekey.net",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_SPOTIFY),
	NATFLOW_DPI_STATIC_DOMAIN("spotify.demdex.net",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_SPOTIFY),
	NATFLOW_DPI_STATIC_DOMAIN("tv.apple.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_APPLE_TV),
	NATFLOW_DPI_STATIC_DOMAIN("tv.g.apple.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_APPLE_TV),
	NATFLOW_DPI_STATIC_DOMAIN("tv.v.aaplimg.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_APPLE_TV),
	NATFLOW_DPI_STATIC_DOMAIN("meet.google.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GOOGLE_MEET),
	NATFLOW_DPI_STATIC_DOMAIN("chat.google.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GOOGLE_CHAT),
	NATFLOW_DPI_STATIC_DOMAIN("teams.live.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_MS_TEAMS),
	NATFLOW_DPI_STATIC_DOMAIN("teams-ring.msedge.net", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_MS_TEAMS),
	NATFLOW_DPI_STATIC_DOMAIN("mail.google.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GMAIL),
	NATFLOW_DPI_STATIC_DOMAIN("inbox.google.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GMAIL),
	NATFLOW_DPI_STATIC_DOMAIN("outlook.cloud.microsoft",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_OUTLOOK),
	NATFLOW_DPI_STATIC_DOMAIN("outlook.office365.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_OUTLOOK),
	NATFLOW_DPI_STATIC_DOMAIN("outlook.office.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_OUTLOOK),
	NATFLOW_DPI_STATIC_DOMAIN("gemini.google.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GEMINI),
	NATFLOW_DPI_STATIC_DOMAIN("notebooklm.google.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_NOTEBOOKLM),
	NATFLOW_DPI_STATIC_DOMAIN("mask.icloud.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_ICLOUD_PRIVATE_RELAY),
	NATFLOW_DPI_STATIC_DOMAIN("mask-h2.icloud.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_ICLOUD_PRIVATE_RELAY),
	NATFLOW_DPI_STATIC_DOMAIN("mask-api.icloud.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_ICLOUD_PRIVATE_RELAY),
	NATFLOW_DPI_STATIC_DOMAIN("su.itunes.apple.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_APPLE_APP_STORE),
	NATFLOW_DPI_STATIC_DOMAIN("se.itunes.apple.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_APPLE_APP_STORE),
	NATFLOW_DPI_STATIC_DOMAIN("myapp.itunes.apple.com",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_APPLE_APP_STORE),
	NATFLOW_DPI_STATIC_DOMAIN("play.google.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GOOGLE_PLAY),
	NATFLOW_DPI_STATIC_DOMAIN("play.googleapis.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GOOGLE_PLAY),
	NATFLOW_DPI_STATIC_DOMAIN("play-lh.googleusercontent.com",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GOOGLE_PLAY),
	NATFLOW_DPI_STATIC_DOMAIN("play-fe.googleusercontent.com",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GOOGLE_PLAY),
	NATFLOW_DPI_STATIC_DOMAIN("play-fe.googleapis.com",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GOOGLE_PLAY),
	NATFLOW_DPI_STATIC_DOMAIN("mtalk.google.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GOOGLE_SERVICES),
	NATFLOW_DPI_STATIC_DOMAIN("clients4.google.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GOOGLE_SERVICES),
	NATFLOW_DPI_STATIC_DOMAIN("connectivitycheck.android.com",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GOOGLE_SERVICES),
	NATFLOW_DPI_STATIC_DOMAIN("connectivitycheck.gstatic.com",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GOOGLE_SERVICES),
	NATFLOW_DPI_STATIC_DOMAIN("emdl.ws.microsoft.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_WINDOWS_UPDATE),
	NATFLOW_DPI_STATIC_DOMAIN("update.microsoft.com.akadns.net",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_WINDOWS_UPDATE),
	NATFLOW_DPI_STATIC_DOMAIN("ntservicepack.microsoft.com",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_WINDOWS_UPDATE),
	NATFLOW_DPI_STATIC_DOMAIN("wustat.windows.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_WINDOWS_UPDATE),
	NATFLOW_DPI_STATIC_DOMAIN("drive.google.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GOOGLE_DRIVE),
	NATFLOW_DPI_STATIC_DOMAIN("drive-thirdparty.googleusercontent.com",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GOOGLE_DRIVE),
	NATFLOW_DPI_STATIC_DOMAIN("drivefrontend-pa.googleapis.com",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GOOGLE_DRIVE),
	NATFLOW_DPI_STATIC_DOMAIN("docs.google.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GOOGLE_DOCS),
	NATFLOW_DPI_STATIC_DOMAIN("docs.googleusercontent.com",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_GOOGLE_DOCS),
	NATFLOW_DPI_STATIC_DOMAIN("captive.apple.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_APPLE_SERVICES),
	NATFLOW_DPI_STATIC_DOMAIN("gsp1.apple.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_APPLE_SERVICES),
	NATFLOW_DPI_STATIC_DOMAIN("publicassets.cdn-apple.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_APPLE_SERVICES),
	NATFLOW_DPI_STATIC_DOMAIN("baidu.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_BAIDU_SEARCH),
	NATFLOW_DPI_STATIC_DOMAIN("www.baidu.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_BAIDU_SEARCH),
	NATFLOW_DPI_STATIC_DOMAIN("youtubei.googleapis.com",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_YOUTUBE),
	NATFLOW_DPI_STATIC_DOMAIN("yt3.ggpht.com", NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_YOUTUBE),
	NATFLOW_DPI_STATIC_DOMAIN("youtube-ui.l.google.com",
	                          NATFLOW_DPI_DOMAIN_EXACT,
	                          NATFLOW_DPI_APP_YOUTUBE),
	NATFLOW_DPI_STATIC_DOMAIN("prod.do.dsp.mp.microsoft.com",
	                          NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_WINDOWS_UPDATE),
	NATFLOW_DPI_STATIC_DOMAIN("chat-e2ee-mini.facebook.com",
	                          NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_WHATSAPP),
	NATFLOW_DPI_STATIC_DOMAIN("delivery.mp.microsoft.com",
	                          NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_WINDOWS_UPDATE),
	NATFLOW_DPI_STATIC_DOMAIN("iosapps.itunes.apple.com",
	                          NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_APPLE_APP_STORE),
	NATFLOW_DPI_STATIC_DOMAIN("osxapps.itunes.apple.com",
	                          NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_APPLE_APP_STORE),
	NATFLOW_DPI_STATIC_DOMAIN("edge-mqtt.facebook.com",
	                          NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_MESSENGER),
	NATFLOW_DPI_STATIC_DOMAIN("mqtt-mini.facebook.com",
	                          NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_MESSENGER),
	NATFLOW_DPI_STATIC_DOMAIN("teams.cloud.microsoft",
	                          NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_MS_TEAMS),
	NATFLOW_DPI_STATIC_DOMAIN("youtube-nocookie.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_YOUTUBE),
	NATFLOW_DPI_STATIC_DOMAIN("aliexpress-media.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_ALIEXPRESS),
	NATFLOW_DPI_STATIC_DOMAIN("buy.itunes.apple.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_APPLE_APP_STORE),
	NATFLOW_DPI_STATIC_DOMAIN("update.microsoft.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_WINDOWS_UPDATE),
	NATFLOW_DPI_STATIC_DOMAIN("teams.microsoft.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_MS_TEAMS),
	NATFLOW_DPI_STATIC_DOMAIN("msftconnecttest.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_MICROSOFT_SERVICES),
	NATFLOW_DPI_STATIC_DOMAIN("icloud-content.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_APPLE_ICLOUD),
	NATFLOW_DPI_STATIC_DOMAIN("windowsupdate.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_WINDOWS_UPDATE),
	NATFLOW_DPI_STATIC_DOMAIN("cdninstagram.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_INSTAGRAM),
	NATFLOW_DPI_STATIC_DOMAIN("tiktokcdn-eu.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("tiktokcdn-us.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("cloud.huawei.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_HUAWEI_CLOUD),
	NATFLOW_DPI_STATIC_DOMAIN("byteoversea.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("googlevideo.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_YOUTUBE),
	NATFLOW_DPI_STATIC_DOMAIN("cloud.huawei.eu", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_HUAWEI_CLOUD),
	NATFLOW_DPI_STATIC_DOMAIN("discordapp.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_DISCORD),
	NATFLOW_DPI_STATIC_DOMAIN("discordapp.net", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_DISCORD),
	NATFLOW_DPI_STATIC_DOMAIN("spotifycdn.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_SPOTIFY),
	NATFLOW_DPI_STATIC_DOMAIN("spotifycdn.net", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_SPOTIFY),
	NATFLOW_DPI_STATIC_DOMAIN("spotilocal.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_SPOTIFY),
	NATFLOW_DPI_STATIC_DOMAIN("tik-tokcdn.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("aliexpress.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_ALIEXPRESS),
	NATFLOW_DPI_STATIC_DOMAIN("push.apple.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_APPLE_PUSH),
	NATFLOW_DPI_STATIC_DOMAIN("push-apple.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_APPLE_PUSH),
	NATFLOW_DPI_STATIC_DOMAIN("dbankcloud.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_HUAWEI_CLOUD),
	NATFLOW_DPI_STATIC_DOMAIN("discord.media", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_DISCORD),
	NATFLOW_DPI_STATIC_DOMAIN("instagram.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_INSTAGRAM),
	NATFLOW_DPI_STATIC_DOMAIN("messenger.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_MESSENGER),
	NATFLOW_DPI_STATIC_DOMAIN("mmsns.qpic.cn", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_WECHAT),
	NATFLOW_DPI_STATIC_DOMAIN("nflxvideo.net", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_NETFLIX),
	NATFLOW_DPI_STATIC_DOMAIN("tiktokcdn.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("wechatapp.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_WECHAT),
	NATFLOW_DPI_STATIC_DOMAIN("perplexity.ai", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_PERPLEXITY),
	NATFLOW_DPI_STATIC_DOMAIN("dbankcloud.cn", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_HUAWEI_CLOUD),
	NATFLOW_DPI_STATIC_DOMAIN("byteicdn.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("dingtalk.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_DINGTALK),
	NATFLOW_DPI_STATIC_DOMAIN("facebook.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_FACEBOOK),
	NATFLOW_DPI_STATIC_DOMAIN("facebook.net", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_FACEBOOK),
	NATFLOW_DPI_STATIC_DOMAIN("ibyteimg.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("iqiyipic.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_IQIYI),
	NATFLOW_DPI_STATIC_DOMAIN("telegram.org", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TELEGRAM),
	NATFLOW_DPI_STATIC_DOMAIN("whatsapp.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_WHATSAPP),
	NATFLOW_DPI_STATIC_DOMAIN("whatsapp.net", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_WHATSAPP),
	NATFLOW_DPI_STATIC_DOMAIN("deepseek.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_DEEPSEEK),
	NATFLOW_DPI_STATIC_DOMAIN("chatgpt.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_CHATGPT),
	NATFLOW_DPI_STATIC_DOMAIN("discord.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_DISCORD),
	NATFLOW_DPI_STATIC_DOMAIN("musemuse.cn", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("netflix.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_NETFLIX),
	NATFLOW_DPI_STATIC_DOMAIN("nflxext.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_NETFLIX),
	NATFLOW_DPI_STATIC_DOMAIN("nflximg.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_NETFLIX),
	NATFLOW_DPI_STATIC_DOMAIN("nflximg.net", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_NETFLIX),
	NATFLOW_DPI_STATIC_DOMAIN("spotify.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_SPOTIFY),
	NATFLOW_DPI_STATIC_DOMAIN("telegram.me", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TELEGRAM),
	NATFLOW_DPI_STATIC_DOMAIN("tiktokv.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("twitter.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TWITTER),
	NATFLOW_DPI_STATIC_DOMAIN("youtube.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_YOUTUBE),
	NATFLOW_DPI_STATIC_DOMAIN("outlook.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_OUTLOOK),
	NATFLOW_DPI_STATIC_DOMAIN("hotmail.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_OUTLOOK),
	NATFLOW_DPI_STATIC_DOMAIN("hicloud.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_HUAWEI_CLOUD),
	NATFLOW_DPI_STATIC_DOMAIN("bytecdn.cn", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("discord.gg", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_DISCORD),
	NATFLOW_DPI_STATIC_DOMAIN("muscdn.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("musical.ly", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("nflxso.net", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_NETFLIX),
	NATFLOW_DPI_STATIC_DOMAIN("taobao.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TAOBAO),
	NATFLOW_DPI_STATIC_DOMAIN("tiktok.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("tiktokv.eu", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("tiktokv.us", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("wechat.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_WECHAT),
	NATFLOW_DPI_STATIC_DOMAIN("wechat.org", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_WECHAT),
	NATFLOW_DPI_STATIC_DOMAIN("icloud.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_APPLE_ICLOUD),
	NATFLOW_DPI_STATIC_DOMAIN("alipay.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_ALIPAY),
	NATFLOW_DPI_STATIC_DOMAIN("byted.org", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TIKTOK),
	NATFLOW_DPI_STATIC_DOMAIN("fbcdn.net", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_FACEBOOK),
	NATFLOW_DPI_STATIC_DOMAIN("fbsbx.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_FACEBOOK),
	NATFLOW_DPI_STATIC_DOMAIN("gtimg.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_QQ),
	NATFLOW_DPI_STATIC_DOMAIN("iqiyi.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_IQIYI),
	NATFLOW_DPI_STATIC_DOMAIN("tmall.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TAOBAO),
	NATFLOW_DPI_STATIC_DOMAIN("twimg.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TWITTER),
	NATFLOW_DPI_STATIC_DOMAIN("twttr.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TWITTER),
	NATFLOW_DPI_STATIC_DOMAIN("weibo.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_WEIBO),
	NATFLOW_DPI_STATIC_DOMAIN("ytimg.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_YOUTUBE),
	NATFLOW_DPI_STATIC_DOMAIN("gmail.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_GMAIL),
	NATFLOW_DPI_STATIC_DOMAIN("shein.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_SHEIN),
	NATFLOW_DPI_STATIC_DOMAIN("claude.ai", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_CLAUDE),
	NATFLOW_DPI_STATIC_DOMAIN("fbwat.ch", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_FACEBOOK),
	NATFLOW_DPI_STATIC_DOMAIN("pscdn.co", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_SPOTIFY),
	NATFLOW_DPI_STATIC_DOMAIN("v.qq.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TENCENT_VIDEO),
	NATFLOW_DPI_STATIC_DOMAIN("weibo.cn", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_WEIBO),
	NATFLOW_DPI_STATIC_DOMAIN("temu.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TEMU),
	NATFLOW_DPI_STATIC_DOMAIN("scdn.co", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_SPOTIFY),
	NATFLOW_DPI_STATIC_DOMAIN("we.chat", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_WECHAT),
	NATFLOW_DPI_STATIC_DOMAIN("zoom.us", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_ZOOM),
	NATFLOW_DPI_STATIC_DOMAIN("fb.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_FACEBOOK),
	NATFLOW_DPI_STATIC_DOMAIN("iq.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_IQIYI),
	NATFLOW_DPI_STATIC_DOMAIN("pps.tv", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_IQIYI),
	NATFLOW_DPI_STATIC_DOMAIN("qq.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_QQ),
	NATFLOW_DPI_STATIC_DOMAIN("qy.net", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_IQIYI),
	NATFLOW_DPI_STATIC_DOMAIN("fb.gg", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_FACEBOOK),
	NATFLOW_DPI_STATIC_DOMAIN("x.com", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TWITTER),
	NATFLOW_DPI_STATIC_DOMAIN("m.me", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_MESSENGER),
	NATFLOW_DPI_STATIC_DOMAIN("t.co", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TWITTER),
	NATFLOW_DPI_STATIC_DOMAIN("t.me", NATFLOW_DPI_DOMAIN_SUFFIX,
	                          NATFLOW_DPI_APP_TELEGRAM),
};

static const struct natflow_dpi_app_meta *
natflow_dpi_app_by_id(unsigned int app_id)
{
	return natflow_dpi_find(natflow_dpi_app_catalog, ARRAY_SIZE(natflow_dpi_app_catalog), app_id);
}

static int natflow_dpi_app_catalog_validate(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(natflow_dpi_app_catalog); i++) {
		const struct natflow_dpi_app_meta *app =
			    &natflow_dpi_app_catalog[i];

		if (app->app_id == NATFLOW_DPI_APP_UNKNOWN ||
		        (i && app->app_id <= natflow_dpi_app_catalog[i - 1].app_id) ||
		        app->category_id == NATFLOW_DPI_CATEGORY_UNKNOWN ||
		        (i < NATFLOW_DPI_PROTO_COAP && app->proto != i + 1) ||
		        (i >= NATFLOW_DPI_PROTO_COAP && app->proto != 0) ||
		        app->name[0] == 0)
			return -EINVAL;
	}

	return 0;
}

static bool natflow_dpi_static_domain_matches(
    const struct natflow_dpi_static_domain *domain,
    const unsigned char *host, unsigned int host_len)
{
	unsigned int offset;

	if (host_len < domain->host_len)
		return false;
	offset = host_len - domain->host_len;
	if (offset && (domain->kind == NATFLOW_DPI_DOMAIN_EXACT ||
	               host[offset - 1] != '.'))
		return false;
	return memcmp(host + offset, domain->host, domain->host_len) == 0;
}

static int natflow_dpi_static_domain_catalog_validate(void)
{
	unsigned int i;
	unsigned int j;
	bool suffix_seen = false;
	unsigned int previous_suffix_len = ~0U;
	unsigned char normalized[NATFLOW_DPI_HOST_MAX_LEN + 1];

	for (i = 0; i < ARRAY_SIZE(natflow_dpi_static_domains); i++) {
		const struct natflow_dpi_static_domain *domain =
			    &natflow_dpi_static_domains[i];
		const struct natflow_dpi_app_meta *app = natflow_dpi_app_by_id(domain->app_id);

		if (!domain->host || domain->host_len == 0 ||
		        domain->host_len > NATFLOW_DPI_HOST_MAX_LEN ||
		        natflow_l7_copy_host_tolower(normalized, (const unsigned char *)domain->host,
		                                     domain->host_len, 0) != domain->host_len ||
		        memcmp(normalized, domain->host, domain->host_len) ||
		        !app || app->proto)
			return -EINVAL;
		if (domain->kind == NATFLOW_DPI_DOMAIN_SUFFIX) {
			suffix_seen = true;
			if (domain->host_len > previous_suffix_len)
				return -EINVAL;
			previous_suffix_len = domain->host_len;
		} else if (domain->kind != NATFLOW_DPI_DOMAIN_EXACT || suffix_seen) {
			return -EINVAL;
		}
		for (j = i + 1; j < ARRAY_SIZE(natflow_dpi_static_domains); j++) {
			if (domain->host_len == natflow_dpi_static_domains[j].host_len &&
			        memcmp(domain->host, natflow_dpi_static_domains[j].host,
			               domain->host_len) == 0)
				return -EINVAL;
		}
	}
	return 0;
}

static u32 natflow_dpi_match_host(const unsigned char *host,
                                  unsigned int host_len)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(natflow_dpi_static_domains); i++) {
		if (natflow_dpi_static_domain_matches(&natflow_dpi_static_domains[i],
		                                      host, host_len))
			return natflow_dpi_static_domains[i].app_id;
	}
	return 0;
}

static struct natflow_dpi_payload_app_result
natflow_dpi_payload_app_pending(void)
{
	struct natflow_dpi_payload_app_result result = { };

	return result;
}

static struct natflow_dpi_payload_app_result
natflow_dpi_payload_app_terminal(unsigned int app_id, unsigned int source)
{
	struct natflow_dpi_payload_app_result result = {
		.app_id = app_id,
		.source = source,
	};

	return result;
}

static struct natflow_dpi_payload_app_result
natflow_dpi_payload_app_excluded(void)
{
	struct natflow_dpi_payload_app_result result = {
		.excluded = true,
	};

	return result;
}

static bool natflow_dpi_ascii_equal_nocase(const unsigned char *data,
        unsigned int data_len, const char *literal, unsigned int literal_len)
{
	unsigned int i;

	if (!data || !literal || data_len != literal_len)
		return false;
	for (i = 0; i < data_len; i++) {
		unsigned char a = data[i];
		unsigned char b = literal[i];

		if (a >= 'A' && a <= 'Z')
			a = a - 'A' + 'a';
		if (b >= 'A' && b <= 'Z')
			b = b - 'A' + 'a';
		if (a != b)
			return false;
	}
	return true;
}

static bool natflow_dpi_http_request_line_valid(const unsigned char *data,
        unsigned int len)
{
	unsigned int method_end = 0;
	unsigned int target_end;
	unsigned int i;

	while (method_end < len && data[method_end] != ' ')
		method_end++;
	if (method_end < 3 || method_end > 8 || method_end >= len)
		return false;
	for (i = 0; i < method_end; i++) {
		if (data[i] < 'A' || data[i] > 'Z')
			return false;
	}
	target_end = method_end + 1;
	while (target_end < len && data[target_end] != ' ')
		target_end++;
	if (target_end == method_end + 1 || target_end + 9 != len)
		return false;
	return memcmp(data + target_end + 1, "HTTP/1.", 7) == 0 &&
	       data[target_end + 8] >= '0' && data[target_end + 8] <= '9';
}

static bool natflow_dpi_http_response_line_valid(const unsigned char *data,
        unsigned int len)
{
	return len >= 12 && memcmp(data, "HTTP/1.", 7) == 0 &&
	       data[7] >= '0' && data[7] <= '9' && data[8] == ' ' &&
	       data[9] >= '1' && data[9] <= '5' &&
	       data[10] >= '0' && data[10] <= '9' &&
	       data[11] >= '0' && data[11] <= '9';
}

static bool natflow_dpi_http_message_parse(const unsigned char *data,
        unsigned int len, unsigned char direction,
        struct natflow_dpi_http_message_view *message)
{
	unsigned int header_count = 0;
	unsigned int headers_offset;
	unsigned int line_feed;
	unsigned int line_end;
	unsigned int offset;

	if (!data || !message || len == 0)
		return false;
	memset(message, 0, sizeof(*message));

	for (line_feed = 0; line_feed < len && data[line_feed] != '\n';
	        line_feed++)
		;
	if (line_feed == len)
		return false;
	line_end = line_feed;
	if (line_end > 0 && data[line_end - 1] == '\r')
		line_end--;
	if (line_end == 0)
		return false;

	message->start_line.data = data;
	message->start_line.len = line_end;
	if (direction == NATFLOW_L7_DIR_ORIGINAL)
		message->request = natflow_dpi_http_request_line_valid(data, line_end);
	else if (direction == NATFLOW_L7_DIR_REPLY)
		message->response = natflow_dpi_http_response_line_valid(data, line_end);
	if (!message->request && !message->response)
		return false;

	headers_offset = line_feed + 1;
	offset = headers_offset;
	while (offset < len) {
		unsigned int colon;
		unsigned int name_len;
		unsigned int value_end;
		unsigned int value_offset;

		for (line_feed = offset;
		        line_feed < len && data[line_feed] != '\n'; line_feed++)
			;
		if (line_feed == len)
			return false;
		line_end = line_feed;
		if (line_end > offset && data[line_end - 1] == '\r')
			line_end--;
		if (line_end == offset) {
			message->headers.data = data + headers_offset;
			message->headers.len = offset - headers_offset;
			message->body.data = data + line_feed + 1;
			message->body.len = len - line_feed - 1;
			return true;
		}
		if (header_count++ >= 32)
			return false;
		if (data[offset] == ' ' || data[offset] == '\t')
			return false;

		for (colon = offset; colon < line_end && data[colon] != ':'; colon++)
			;
		if (colon == offset || colon == line_end)
			return false;
		name_len = colon - offset;
		value_offset = colon + 1;
		while (value_offset < line_end &&
		        (data[value_offset] == ' ' || data[value_offset] == '\t'))
			value_offset++;
		value_end = line_end;
		while (value_end > value_offset &&
		        (data[value_end - 1] == ' ' || data[value_end - 1] == '\t'))
			value_end--;

		if (natflow_dpi_ascii_equal_nocase(data + offset, name_len,
		                                   "host", sizeof("host") - 1)) {
			if (message->host.data)
				return false;
			message->host.data = data + value_offset;
			message->host.len = value_end - value_offset;
		} else if (natflow_dpi_ascii_equal_nocase(data + offset, name_len,
		           "user-agent", sizeof("user-agent") - 1)) {
			message->user_agent.data = data + value_offset;
			message->user_agent.len = value_end - value_offset;
		} else if (natflow_dpi_ascii_equal_nocase(data + offset, name_len,
		           "content-type", sizeof("content-type") - 1)) {
			message->content_type.data = data + value_offset;
			message->content_type.len = value_end - value_offset;
		}
		offset = line_feed + 1;
	}
	return false;
}

static noinline struct natflow_dpi_payload_app_result
natflow_dpi_http_app_machine_step(const unsigned char *data,
                                  unsigned int inspect_len, unsigned char direction)
{
	struct natflow_dpi_http_message_view message;
	u32 app_id;
	unsigned char normalized[NATFLOW_DPI_HOST_MAX_LEN + 1];
	ssize_t normalized_len;

	if (!natflow_dpi_http_message_parse(data, inspect_len, direction, &message) ||
	        !message.request || !message.host.data || message.host.len <= 0)
		return natflow_dpi_payload_app_pending();

	normalized_len = natflow_l7_copy_host_tolower(normalized,
	                 message.host.data, message.host.len,
	                 NATFLOW_L7_HOST_ALLOW_PORT);
	if (normalized_len <= 0)
		return natflow_dpi_payload_app_pending();
	app_id = natflow_dpi_match_host(normalized, normalized_len);
	if (!app_id)
		return natflow_dpi_payload_app_pending();
	return natflow_dpi_payload_app_terminal(app_id,
	                                        NATFLOW_DPI_EVENT_SOURCE_HTTP);
}

static unsigned int natflow_dpi_read_be16(const unsigned char *data)
{
	return ((unsigned int)data[0] << 8) | data[1];
}

static unsigned int natflow_dpi_read_be32(const unsigned char *data)
{
	return ((unsigned int)data[0] << 24) |
	       ((unsigned int)data[1] << 16) |
	       ((unsigned int)data[2] << 8) | data[3];
}

static bool natflow_dpi_whatsapp_byte_matches(unsigned int offset,
        unsigned char value)
{
	static const unsigned char prefix[] = { 0x45, 0x44, 0x00, 0x01, 0x00, 0x00 };

	if (offset < ARRAY_SIZE(prefix))
		return value == prefix[offset];
	if (offset == 6)
		return value == 0x02 || value == 0x04;
	return offset == 7 && value == 0x08;
}

static struct natflow_dpi_payload_app_result
natflow_dpi_whatsapp_app_machine_step(unsigned int *word,
                                      const unsigned char *data, unsigned int payload_len,
                                      unsigned int inspect_len, unsigned char direction)
{
	unsigned int automaton;
	unsigned int matched = 0;
	unsigned int state;
	unsigned int limit;
	unsigned int i;
	bool reply;

	if (!data || inspect_len == 0)
		return natflow_dpi_payload_app_pending();
	automaton = *word;
	if (natflow_dpi_automaton_claimed(automaton)) {
		if (natflow_dpi_automaton_machine(automaton) !=
		        NATFLOW_DPI_AUTOMATON_MACHINE_WHATSAPP)
			return natflow_dpi_payload_app_pending();
		state = automaton & NATFLOW_DPI_AUTOMATON_STATE_MASK;
		matched = state & NATFLOW_DPI_WHATSAPP_MATCHED_MASK;
		reply = (state & NATFLOW_DPI_WHATSAPP_REPLY_STATE) != 0;
		if (matched < 2 || matched >= 8)
			return natflow_dpi_payload_app_excluded();
		if (reply != (direction == NATFLOW_L7_DIR_REPLY))
			return natflow_dpi_payload_app_pending();
	} else {
		if (payload_len > 4 && inspect_len >= 4 &&
		        memcmp(data, "\x57\x41\x01\x05", 4) == 0)
			return natflow_dpi_payload_app_terminal(
			           NATFLOW_DPI_APP_WHATSAPP,
			           NATFLOW_DPI_EVENT_SOURCE_WHATSAPP);
	}

	limit = payload_len;
	if (limit > 8 - matched)
		limit = 8 - matched;
	if (inspect_len < limit)
		return natflow_dpi_payload_app_pending();
	for (i = 0; i < limit; i++) {
		if (!natflow_dpi_whatsapp_byte_matches(matched + i, data[i]))
			return matched ? natflow_dpi_payload_app_excluded() :
			       natflow_dpi_payload_app_pending();
	}
	matched += limit;
	if (matched == 8)
		return natflow_dpi_payload_app_terminal(
		           NATFLOW_DPI_APP_WHATSAPP,
		           NATFLOW_DPI_EVENT_SOURCE_WHATSAPP);
	if (matched < 2 || payload_len != limit)
		return natflow_dpi_payload_app_pending();

	state = matched;
	if (direction == NATFLOW_L7_DIR_REPLY)
		state |= NATFLOW_DPI_WHATSAPP_REPLY_STATE;
	*word = natflow_dpi_automaton_word(NATFLOW_DPI_AUTOMATON_MACHINE_WHATSAPP, state);
	return natflow_dpi_payload_app_pending();
}

static bool natflow_dpi_discord_payload(const unsigned char *data,
                                        unsigned int payload_len, unsigned int inspect_len)
{
	return payload_len == 8 && inspect_len >= 4 &&
	       natflow_dpi_read_be32(data) == 0x1337cafe;
}

static bool natflow_dpi_spotify_payload(const unsigned char *data,
                                        unsigned int payload_len, unsigned int inspect_len,
                                        unsigned char l4proto, __be16 client_port,
                                        __be16 server_port)
{
	if (l4proto == IPPROTO_UDP)
		return client_port == __constant_htons(57621) &&
		       server_port == __constant_htons(57621) && payload_len >= 7 &&
		       inspect_len >= 7 && memcmp(data, "SpotUdp", 7) == 0;
	return l4proto == IPPROTO_TCP && payload_len >= 9 && inspect_len >= 9 &&
	       data[0] == 0x00 && data[1] == 0x04 && data[2] == 0x00 &&
	       data[3] == 0x00 && data[6] == 0x52 &&
	       (data[7] == 0x0e || data[7] == 0x0f) && data[8] == 0x50;
}

static bool natflow_dpi_zoom_payload(const unsigned char *data,
                                     unsigned int payload_len, unsigned int inspect_len,
                                     unsigned char l4proto, __be16 client_port,
                                     __be16 server_port)
{
	unsigned int client_port_host = ntohs(client_port);
	unsigned int server_port_host = ntohs(server_port);

	if (l4proto != IPPROTO_UDP || payload_len <= 8 || inspect_len < 3 ||
	        ((client_port_host < 8801 || client_port_host > 8810) &&
	         (server_port_host < 8801 || server_port_host > 8810)))
		return false;
	return (data[0] == 0x01 || data[0] == 0x02) && data[1] == 0x00 &&
	       (data[2] == 0x02 || data[2] == 0x03);
}

static bool natflow_dpi_payload_contains(const unsigned char *data,
        unsigned int data_len, const char *literal, unsigned int literal_len)
{
	unsigned int i;

	if (!data || !literal || literal_len == 0 || data_len < literal_len)
		return false;
	for (i = 0; i <= data_len - literal_len; i++) {
		if (memcmp(data + i, literal, literal_len) == 0)
			return true;
	}
	return false;
}

static bool natflow_dpi_dingtalk_payload(const unsigned char *data,
        unsigned int payload_len, unsigned int inspect_len)
{
	return payload_len > 90 && inspect_len >= 16 && data[0] == 0x10 &&
	       natflow_dpi_read_be32(data + 2) == 0x87800100 &&
	       natflow_dpi_read_be32(data + 6) == 0x01000200 &&
	       natflow_dpi_read_be32(data + 10) == 0x02646b03 &&
	       natflow_dpi_read_be16(data + 14) == 0x0020;
}

static bool natflow_dpi_qq_payload(const unsigned char *data,
                                   unsigned int payload_len, unsigned int inspect_len)
{
	unsigned int prefix;

	if (inspect_len < 4)
		return false;
	prefix = natflow_dpi_read_be32(data);
	if ((payload_len == 72 && prefix == 0x02004800) ||
	        (payload_len == 64 && prefix == 0x02004000) ||
	        (payload_len == 60 && prefix == 0x02004200) ||
	        (payload_len == 84 && prefix == 0x02005a00) ||
	        (payload_len == 56 && prefix == 0x02003800) ||
	        (payload_len >= 39 && prefix == 0x28000000))
		return true;

	if (inspect_len >= 7 && data[0] == 0x02 &&
	        natflow_dpi_read_be16(data + 1) == 0x3b0b) {
		unsigned int command = natflow_dpi_read_be16(data + 3);

		return (command >= 0x0001 && command <= 0x00b5) ||
		       command == 0x03f7;
	}
	return false;
}

static bool natflow_dpi_iqiyi_payload(const unsigned char *data,
                                      unsigned int payload_len, unsigned int inspect_len)
{
	if (payload_len < NATFLOW_DPI_IQIYI_PAYLOAD_MIN ||
	        payload_len > NATFLOW_DPI_IQIYI_PAYLOAD_MAX ||
	        inspect_len < payload_len)
		return false;
	return natflow_dpi_payload_contains(data, payload_len, "PPStream",
	                                    sizeof("PPStream") - 1);
}

static struct natflow_dpi_payload_app_result
natflow_dpi_payload_app_machine_step(unsigned int *word,
                                     const unsigned char *data,
                                     unsigned int payload_len, unsigned int inspect_len,
                                     unsigned char l4proto, unsigned char direction,
                                     __be16 client_port, __be16 server_port)
{
	struct natflow_dpi_payload_app_result result;
	unsigned int automaton;

	if (!data || inspect_len == 0)
		return natflow_dpi_payload_app_pending();
	automaton = *word;
	if (natflow_dpi_automaton_claimed(automaton)) {
		if (natflow_dpi_automaton_machine(automaton) ==
		        NATFLOW_DPI_AUTOMATON_MACHINE_WHATSAPP)
			return natflow_dpi_whatsapp_app_machine_step(word, data,
			        payload_len, inspect_len, direction);
		return natflow_dpi_payload_app_pending();
	}
	if (l4proto == IPPROTO_TCP) {
		result = natflow_dpi_http_app_machine_step(data, inspect_len,
		         direction);
		if (result.app_id)
			return result;
		if (natflow_dpi_dingtalk_payload(data, payload_len, inspect_len))
			return natflow_dpi_payload_app_terminal(
			           NATFLOW_DPI_APP_DINGTALK,
			           NATFLOW_DPI_EVENT_SOURCE_DINGTALK);
		if (natflow_dpi_spotify_payload(data, payload_len, inspect_len,
		                                l4proto, client_port, server_port))
			return natflow_dpi_payload_app_terminal(
			           NATFLOW_DPI_APP_SPOTIFY,
			           NATFLOW_DPI_EVENT_SOURCE_SPOTIFY);
		result = natflow_dpi_whatsapp_app_machine_step(word, data,
		         payload_len, inspect_len, direction);
		if (result.app_id || result.excluded ||
		        natflow_dpi_automaton_claimed(*word))
			return result;
	} else if (l4proto == IPPROTO_UDP) {
		if (natflow_dpi_discord_payload(data, payload_len, inspect_len))
			return natflow_dpi_payload_app_terminal(
			           NATFLOW_DPI_APP_DISCORD,
			           NATFLOW_DPI_EVENT_SOURCE_DISCORD);
		if (natflow_dpi_spotify_payload(data, payload_len, inspect_len,
		                                l4proto, client_port, server_port))
			return natflow_dpi_payload_app_terminal(
			           NATFLOW_DPI_APP_SPOTIFY,
			           NATFLOW_DPI_EVENT_SOURCE_SPOTIFY);
		if (natflow_dpi_zoom_payload(data, payload_len, inspect_len,
		                             l4proto, client_port, server_port))
			return natflow_dpi_payload_app_terminal(
			           NATFLOW_DPI_APP_ZOOM,
			           NATFLOW_DPI_EVENT_SOURCE_ZOOM);
		if (natflow_dpi_qq_payload(data, payload_len, inspect_len))
			return natflow_dpi_payload_app_terminal(
			           NATFLOW_DPI_APP_QQ, NATFLOW_DPI_EVENT_SOURCE_QQ);
		if (natflow_dpi_iqiyi_payload(data, payload_len, inspect_len))
			return natflow_dpi_payload_app_terminal(
			           NATFLOW_DPI_APP_IQIYI,
			           NATFLOW_DPI_EVENT_SOURCE_IQIYI);
	}
	return natflow_dpi_payload_app_pending();
}

static const struct natflow_dpi_app_meta *
natflow_dpi_app_by_proto(unsigned int proto)
{
	const struct natflow_dpi_app_meta *app;

	if (proto == 0 || proto > NATFLOW_DPI_PROTO_COAP)
		return NULL;
	app = &natflow_dpi_app_catalog[proto - 1];
	return app->proto == proto ? app : NULL;
}

static unsigned int natflow_dpi_proto_event_source(unsigned int proto)
{
	switch (proto) {
	case NATFLOW_DPI_PROTO_DNS:
		return NATFLOW_DPI_EVENT_SOURCE_DNS;
	case NATFLOW_DPI_PROTO_SSH:
		return NATFLOW_DPI_EVENT_SOURCE_SSH;
	case NATFLOW_DPI_PROTO_WIREGUARD:
		return NATFLOW_DPI_EVENT_SOURCE_WIREGUARD;
	case NATFLOW_DPI_PROTO_STUN:
		return NATFLOW_DPI_EVENT_SOURCE_STUN;
	case NATFLOW_DPI_PROTO_TURN:
		return NATFLOW_DPI_EVENT_SOURCE_TURN;
	case NATFLOW_DPI_PROTO_BITTORRENT:
		return NATFLOW_DPI_EVENT_SOURCE_BITTORRENT;
	case NATFLOW_DPI_PROTO_FTP:
		return NATFLOW_DPI_EVENT_SOURCE_FTP;
	case NATFLOW_DPI_PROTO_SMTP:
		return NATFLOW_DPI_EVENT_SOURCE_SMTP;
	case NATFLOW_DPI_PROTO_POP3:
		return NATFLOW_DPI_EVENT_SOURCE_POP3;
	case NATFLOW_DPI_PROTO_IMAP:
		return NATFLOW_DPI_EVENT_SOURCE_IMAP;
	case NATFLOW_DPI_PROTO_SIP:
		return NATFLOW_DPI_EVENT_SOURCE_SIP;
	case NATFLOW_DPI_PROTO_RTSP:
		return NATFLOW_DPI_EVENT_SOURCE_RTSP;
	case NATFLOW_DPI_PROTO_MQTT:
		return NATFLOW_DPI_EVENT_SOURCE_MQTT;
	case NATFLOW_DPI_PROTO_RESP:
		return NATFLOW_DPI_EVENT_SOURCE_RESP;
	case NATFLOW_DPI_PROTO_MYSQL:
		return NATFLOW_DPI_EVENT_SOURCE_MYSQL;
	case NATFLOW_DPI_PROTO_POSTGRESQL:
		return NATFLOW_DPI_EVENT_SOURCE_POSTGRESQL;
	case NATFLOW_DPI_PROTO_RDP:
		return NATFLOW_DPI_EVENT_SOURCE_RDP;
	case NATFLOW_DPI_PROTO_SMB:
		return NATFLOW_DPI_EVENT_SOURCE_SMB;
	case NATFLOW_DPI_PROTO_NTP:
		return NATFLOW_DPI_EVENT_SOURCE_NTP;
	case NATFLOW_DPI_PROTO_SNMP:
		return NATFLOW_DPI_EVENT_SOURCE_SNMP;
	case NATFLOW_DPI_PROTO_RADIUS:
		return NATFLOW_DPI_EVENT_SOURCE_RADIUS;
	case NATFLOW_DPI_PROTO_TFTP:
		return NATFLOW_DPI_EVENT_SOURCE_TFTP;
	case NATFLOW_DPI_PROTO_LDAP:
		return NATFLOW_DPI_EVENT_SOURCE_LDAP;
	case NATFLOW_DPI_PROTO_NFS:
		return NATFLOW_DPI_EVENT_SOURCE_NFS;
	case NATFLOW_DPI_PROTO_SOCKS:
		return NATFLOW_DPI_EVENT_SOURCE_SOCKS;
	case NATFLOW_DPI_PROTO_COAP:
		return NATFLOW_DPI_EVENT_SOURCE_COAP;
	default:
		return 0;
	}
}

static bool natflow_dpi_payload_has_token(const unsigned char *data,
        unsigned int data_len, const char *token, unsigned int token_len)
{
	unsigned int i;

	if (data_len < token_len)
		return false;
	for (i = 0; i <= data_len - token_len; i++) {
		if (memcmp(data + i, token, token_len) == 0)
			return true;
	}
	return false;
}

static bool natflow_dpi_ber_length(const unsigned char *data,
                                   unsigned int data_len, unsigned int *value,
                                   unsigned int *field_len)
{
	unsigned int bytes;
	unsigned int length = 0;
	unsigned int i;

	if (!data || data_len == 0 || !value || !field_len)
		return false;
	if (data[0] < 0x80) {
		*value = data[0];
		*field_len = 1;
		return true;
	}
	bytes = data[0] & 0x7f;
	if (bytes == 0 || bytes > 4 || data_len < bytes + 1 || data[1] == 0)
		return false;
	for (i = 0; i < bytes; i++)
		length = (length << 8) | data[i + 1];
	if (length < 0x80)
		return false;
	*value = length;
	*field_len = bytes + 1;
	return true;
}

static bool natflow_dpi_parse_ntp(const unsigned char *data,
                                  unsigned int payload_len, unsigned int inspect_len,
                                  __be16 client_port, __be16 server_port)
{
	unsigned int mode;
	unsigned int version;

	if ((client_port != __constant_htons(123) &&
	        server_port != __constant_htons(123)) || payload_len < 48 ||
	        inspect_len < 2)
		return false;
	version = (data[0] >> 3) & 0x07;
	mode = data[0] & 0x07;
	return version >= 1 && version <= 4 && mode >= 1 && mode <= 7 &&
	       data[1] <= 16;
}

static bool natflow_dpi_parse_snmp(const unsigned char *data,
                                   unsigned int payload_len, unsigned int inspect_len,
                                   __be16 client_port, __be16 server_port)
{
	unsigned int sequence_len;
	unsigned int sequence_len_len;
	unsigned int version_len;
	unsigned int version_len_len;
	unsigned int offset;

	if ((client_port != __constant_htons(161) &&
	        client_port != __constant_htons(162) &&
	        server_port != __constant_htons(161) &&
	        server_port != __constant_htons(162)) || payload_len <= 16 ||
	        inspect_len < 6 || data[0] != 0x30 ||
	        !natflow_dpi_ber_length(data + 1, inspect_len - 1,
	                                &sequence_len, &sequence_len_len) ||
	        sequence_len != payload_len - 1 - sequence_len_len)
		return false;
	offset = 1 + sequence_len_len;
	if (offset + 2 > inspect_len || data[offset] != 0x02 ||
	        !natflow_dpi_ber_length(data + offset + 1,
	                                inspect_len - offset - 1,
	                                &version_len, &version_len_len))
		return false;
	offset += 1 + version_len_len;
	return version_len == 1 && offset < inspect_len &&
	       (data[offset] == 0 || data[offset] == 1 || data[offset] == 3);
}

static bool natflow_dpi_parse_radius(const unsigned char *data,
                                     unsigned int payload_len, unsigned int inspect_len,
                                     __be16 client_port, __be16 server_port)
{
	if (client_port != __constant_htons(1812) &&
	        client_port != __constant_htons(1813) &&
	        client_port != __constant_htons(18013) &&
	        server_port != __constant_htons(1812) &&
	        server_port != __constant_htons(1813) &&
	        server_port != __constant_htons(18013))
		return false;
	return payload_len >= 20 && payload_len <= 4096 && inspect_len >= 4 &&
	       data[0] >= 1 && data[0] <= 13 &&
	       natflow_dpi_read_be16(data + 2) == payload_len;
}

static bool natflow_dpi_tftp_string(const unsigned char *data,
                                    unsigned int payload_len, unsigned int *offset,
                                    const unsigned char **string, unsigned int *string_len)
{
	unsigned int start;
	unsigned int i;

	if (!data || !offset || *offset >= payload_len)
		return false;
	start = *offset;
	for (i = start; i < payload_len && data[i] != 0; i++) {
		if (data[i] < 0x20 || data[i] > 0x7e)
			return false;
	}
	if (i == start || i == payload_len)
		return false;
	if (string)
		*string = data + start;
	if (string_len)
		*string_len = i - start;
	*offset = i + 1;
	return true;
}

static bool natflow_dpi_tftp_options(const unsigned char *data,
                                     unsigned int payload_len, unsigned int offset)
{
	const unsigned char *name;
	unsigned int name_len;
	unsigned int used = 0;
	unsigned int option;
	bool found = false;

	while (offset < payload_len) {
		if (!natflow_dpi_tftp_string(data, payload_len, &offset,
		                             &name, &name_len))
			return false;
		if (natflow_dpi_ascii_equal_nocase(name, name_len,
		                                   "blksize", 7))
			option = 1;
		else if (natflow_dpi_ascii_equal_nocase(name, name_len,
		                                        "tsize", 5))
			option = 2;
		else
			return false;
		if (used & option)
			return false;
		used |= option;
		if (!natflow_dpi_tftp_string(data, payload_len, &offset, NULL, NULL))
			return false;
		found = true;
	}
	return found;
}

static bool natflow_dpi_parse_tftp(const unsigned char *data,
                                   unsigned int payload_len, unsigned int inspect_len,
                                   unsigned char direction, __be16 client_port,
                                   __be16 server_port)
{
	const unsigned char *mode;
	unsigned int mode_len;
	unsigned int offset = 2;
	unsigned int opcode;

	if (payload_len < 4 || inspect_len < payload_len || data[0] != 0)
		return false;
	opcode = data[1];
	if ((opcode == 1 || opcode == 2) &&
	        direction == NATFLOW_L7_DIR_ORIGINAL &&
	        (client_port == __constant_htons(69) ||
	         server_port == __constant_htons(69))) {
		if (!natflow_dpi_tftp_string(data, payload_len, &offset, NULL, NULL) ||
		        !natflow_dpi_tftp_string(data, payload_len, &offset,
		                                 &mode, &mode_len))
			return false;
		if (!natflow_dpi_ascii_equal_nocase(mode, mode_len, "netascii", 8) &&
		        !natflow_dpi_ascii_equal_nocase(mode, mode_len, "octet", 5) &&
		        !natflow_dpi_ascii_equal_nocase(mode, mode_len, "mail", 4))
			return false;
		return offset == payload_len ||
		       natflow_dpi_tftp_options(data, payload_len, offset);
	}
	/* OACK commonly starts a related flow from the server's dynamic TID. */
	return opcode == 6 &&
	       natflow_dpi_tftp_options(data, payload_len, offset);
}

static bool natflow_dpi_parse_ldap(const unsigned char *data,
                                   unsigned int payload_len, unsigned int inspect_len,
                                   __be16 client_port, __be16 server_port)
{
	unsigned int sequence_len;
	unsigned int sequence_len_len;
	unsigned int message_len;
	unsigned int message_len_len;
	unsigned int offset;
	unsigned int op;

	if ((client_port != __constant_htons(389) &&
	        server_port != __constant_htons(389)) || payload_len < 7 ||
	        inspect_len < 7 || data[0] != 0x30 ||
	        !natflow_dpi_ber_length(data + 1, inspect_len - 1,
	                                &sequence_len, &sequence_len_len) ||
	        sequence_len != payload_len - 1 - sequence_len_len)
		return false;
	offset = 1 + sequence_len_len;
	if (offset + 2 > inspect_len || data[offset] != 0x02 ||
	        !natflow_dpi_ber_length(data + offset + 1,
	                                inspect_len - offset - 1,
	                                &message_len, &message_len_len))
		return false;
	if (message_len == 0 || message_len > 4)
		return false;
	offset += 1 + message_len_len + message_len;
	if (offset >= inspect_len)
		return false;
	op = data[offset];
	return (op & 0xe0) == 0x60 && (op & 0x1f) <= 25;
}

static bool natflow_dpi_parse_coap(const unsigned char *data,
                                   unsigned int payload_len, unsigned int inspect_len,
                                   __be16 client_port, __be16 server_port)
{
	unsigned int client_port_host = ntohs(client_port);
	unsigned int server_port_host = ntohs(server_port);
	unsigned int token_len;
	unsigned int code;

	if ((client_port_host != 5683 &&
	        (client_port_host < 61616 || client_port_host > 61631) &&
	        server_port_host != 5683 &&
	        (server_port_host < 61616 || server_port_host > 61631)) ||
	        payload_len < 4 || inspect_len < 4 || (data[0] >> 6) != 1)
		return false;
	token_len = data[0] & 0x0f;
	if (token_len > 8 || payload_len < 4 + token_len)
		return false;
	code = data[1];
	if (code == 0)
		return token_len == 0 && payload_len == 4;
	return code <= 5 || (code >= 65 && code <= 69) ||
	       (code >= 128 && code <= 134) ||
	       (code >= 140 && code <= 143) ||
	       (code >= 160 && code <= 165);
}

static unsigned int natflow_dpi_parse_network_protocol(
    const unsigned char *data, unsigned int payload_len,
    unsigned int inspect_len, unsigned char l4proto,
    unsigned char direction, __be16 client_port, __be16 server_port)
{
	if (l4proto == IPPROTO_UDP &&
	        natflow_dpi_parse_ntp(data, payload_len, inspect_len,
	                              client_port, server_port))
		return NATFLOW_DPI_PROTO_NTP;
	if (l4proto == IPPROTO_UDP &&
	        natflow_dpi_parse_snmp(data, payload_len, inspect_len,
	                               client_port, server_port))
		return NATFLOW_DPI_PROTO_SNMP;
	if (l4proto == IPPROTO_UDP &&
	        natflow_dpi_parse_radius(data, payload_len, inspect_len,
	                                 client_port, server_port))
		return NATFLOW_DPI_PROTO_RADIUS;
	if (l4proto == IPPROTO_UDP &&
	        natflow_dpi_parse_tftp(data, payload_len, inspect_len, direction,
	                               client_port, server_port))
		return NATFLOW_DPI_PROTO_TFTP;
	if (natflow_dpi_parse_ldap(data, payload_len, inspect_len,
	                           client_port, server_port))
		return NATFLOW_DPI_PROTO_LDAP;
	if (l4proto == IPPROTO_UDP &&
	        natflow_dpi_parse_coap(data, payload_len, inspect_len,
	                               client_port, server_port))
		return NATFLOW_DPI_PROTO_COAP;
	return 0;
}

static bool natflow_dpi_parse_nfs(const unsigned char *data,
                                  unsigned int payload_len, unsigned int inspect_len,
                                  unsigned char l4proto)
{
	unsigned int offset = l4proto == IPPROTO_TCP ? 4 : 0;
	unsigned int program;

	if (payload_len < 40 + offset || inspect_len < 20 + offset)
		return false;
	if (offset && (natflow_dpi_read_be32(data) & 0x80000000u) == 0)
		return false;
	if (offset && (natflow_dpi_read_be32(data) & 0x7fffffffu) !=
	        payload_len - offset)
		return false;
	if (natflow_dpi_read_be32(data + 4 + offset) != 0 ||
	        natflow_dpi_read_be32(data + 8 + offset) != 2)
		return false;
	program = natflow_dpi_read_be32(data + 12 + offset);
	if (program != 0x000186a5 && program != 0x000186a3 &&
	        program != 0x000186a0)
		return false;
	return natflow_dpi_read_be32(data + 16 + offset) <= 4;
}

static unsigned int natflow_dpi_parse_stun_turn(const unsigned char *data,
        unsigned int payload_len, unsigned int inspect_len)
{
	unsigned int msg_type;
	unsigned int msg_len;
	unsigned int method;

	if (payload_len < 20 || inspect_len < 8)
		return 0;
	if (data[0] & 0xc0)
		return 0;
	msg_type = ((unsigned int)data[0] << 8) | data[1];
	msg_len = ((unsigned int)data[2] << 8) | data[3];
	if ((msg_len & 0x3) != 0 || msg_len > payload_len - 20)
		return 0;
	if (data[4] != 0x21 || data[5] != 0x12 || data[6] != 0xa4 || data[7] != 0x42)
		return 0;

	method = (msg_type & 0x000f) |
	         ((msg_type & 0x00e0) >> 1) |
	         ((msg_type & 0x3e00) >> 2);
	switch (method) {
	case 0x003: /* Allocate */
	case 0x004: /* Refresh */
	case 0x006: /* Send */
	case 0x007: /* Data */
	case 0x008: /* CreatePermission */
	case 0x009: /* ChannelBind */
		return NATFLOW_DPI_PROTO_TURN;
	default:
		return NATFLOW_DPI_PROTO_STUN;
	}
}

static unsigned int natflow_dpi_parse_wireguard_udp(const unsigned char *data,
        unsigned int payload_len, unsigned int inspect_len)
{
	unsigned int message_type;

	if (inspect_len < 4)
		return 0;
	if (data[1] != 0 || data[2] != 0 || data[3] != 0)
		return 0;

	message_type = data[0];
	switch (message_type) {
	case 1: /* Handshake Initiation */
		if (payload_len == 148)
			return NATFLOW_DPI_PROTO_WIREGUARD;
		break;
	case 2: /* Handshake Response */
		if (payload_len == 92)
			return NATFLOW_DPI_PROTO_WIREGUARD;
		break;
	case 3: /* Cookie Reply */
		if (payload_len == 64)
			return NATFLOW_DPI_PROTO_WIREGUARD;
		break;
	case 4: /* Transport Data */
		if (payload_len >= 32 && (payload_len & 0x0f) == 0)
			return NATFLOW_DPI_PROTO_WIREGUARD;
		break;
	default:
		break;
	}

	return 0;
}

static unsigned int natflow_dpi_parse_bittorrent_tcp(const unsigned char *data,
        unsigned int inspect_len)
{
	if (inspect_len >= 20 &&
	        data[0] == 19 &&
	        memcmp(data + 1, "BitTorrent protocol", 19) == 0)
		return NATFLOW_DPI_PROTO_BITTORRENT;

	return 0;
}

static unsigned int natflow_dpi_parse_ssh_tcp(const unsigned char *data,
        unsigned int inspect_len)
{
	unsigned int i;
	unsigned int limit;

	if (inspect_len < 8)
		return 0;
	if (memcmp(data, "SSH-", 4) != 0)
		return 0;
	if (data[4] != '1' && data[4] != '2')
		return 0;
	if (data[5] != '.')
		return 0;
	if (data[6] < '0' || data[6] > '9')
		return 0;

	limit = inspect_len < 16 ? inspect_len : 16;
	for (i = 7; i < limit; i++) {
		if (data[i] == '-')
			return NATFLOW_DPI_PROTO_SSH;
		if ((data[i] < '0' || data[i] > '9') && data[i] != '.')
			return 0;
	}
	return 0;
}

static bool natflow_dpi_payload_is_utp(const unsigned char *data,
                                       unsigned int inspect_len)
{
	unsigned char utp_type;
	unsigned char utp_version;
	unsigned char utp_extension;
	unsigned int extension_count = 0;
	unsigned int offset = 20;

	if (inspect_len < 20)
		return false;

	utp_type = data[0] >> 4;
	utp_version = data[0] & 0x0f;
	utp_extension = data[1];

	if (utp_version != 1 || utp_type > 4)
		return false;
	if (utp_extension > 2)
		return false;
	/* A DATA packet with connection ID 0 overlaps WireGuard type 1. */
	if (data[0] == 1 && data[2] == 0 && data[3] == 0)
		return false;

	while (utp_extension != 0) {
		unsigned int extension_len;

		if (++extension_count > 4 || offset > inspect_len ||
		        inspect_len - offset < 2)
			return false;
		utp_extension = data[offset++];
		extension_len = data[offset++];
		if (extension_len == 0 || extension_len > inspect_len - offset)
			return false;
		offset += extension_len;
		if (utp_extension > 2)
			return false;
	}

	return true;
}

static unsigned int natflow_dpi_parse_bittorrent_udp(const unsigned char *data,
        unsigned int inspect_len)
{
	if (natflow_dpi_payload_is_utp(data, inspect_len))
		return NATFLOW_DPI_PROTO_BITTORRENT;
	if (inspect_len >= 8 && data[0] == 'd') {
		if (natflow_dpi_payload_has_token(data, inspect_len, "1:y1:q", 6) ||
		        natflow_dpi_payload_has_token(data, inspect_len, "1:y1:r", 6) ||
		        natflow_dpi_payload_has_token(data, inspect_len, "1:y1:e", 6))
			return NATFLOW_DPI_PROTO_BITTORRENT;
	}

	return 0;
}

static bool natflow_dpi_payload_starts(const unsigned char *data,
                                       unsigned int inspect_len, const char *prefix, unsigned int prefix_len)
{
	return inspect_len >= prefix_len && memcmp(data, prefix, prefix_len) == 0;
}

static unsigned int natflow_dpi_text_line_len(const unsigned char *data,
        unsigned int inspect_len)
{
	unsigned int i;

	for (i = 0; i + 1 < inspect_len; i++) {
		if (data[i] == '\r' && data[i + 1] == '\n')
			return i + 2;
	}
	return 0;
}

static unsigned int natflow_dpi_parse_text_protocol(const unsigned char *data,
        unsigned int inspect_len, unsigned int proto_mask)
{
	unsigned int line_len;
	unsigned int i;

	line_len = natflow_dpi_text_line_len(data, inspect_len);
	if (line_len == 0)
		return 0;
	inspect_len = line_len;

	if (proto_mask & NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_SIP)) {
		static const char * const methods[] = {
			"INVITE ", "REGISTER ", "ACK ", "BYE ", "CANCEL ",
			"OPTIONS ", "SUBSCRIBE ", "NOTIFY ", "MESSAGE ",
		};

		if (inspect_len >= 13 &&
		        natflow_dpi_payload_starts(data, inspect_len, "SIP/2.0 ", 8) &&
		        data[8] >= '1' && data[8] <= '6' &&
		        data[9] >= '0' && data[9] <= '9' &&
		        data[10] >= '0' && data[10] <= '9')
			return NATFLOW_DPI_PROTO_SIP;
		for (i = 0; i < ARRAY_SIZE(methods); i++) {
			unsigned int len = strlen(methods[i]);

			if (natflow_dpi_payload_starts(data, inspect_len, methods[i], len) &&
			        natflow_dpi_payload_has_token(data + len,
			                                      inspect_len - len, " SIP/2.0\r\n", 10) &&
			        (natflow_dpi_payload_starts(data + len,
			                                    inspect_len - len, "sip:", 4) ||
			         natflow_dpi_payload_starts(data + len,
			                                    inspect_len - len, "sips:", 5)))
				return NATFLOW_DPI_PROTO_SIP;
		}
	}

	if (proto_mask & NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_RTSP)) {
		static const char * const methods[] = {
			"OPTIONS ", "DESCRIBE ", "ANNOUNCE ", "SETUP ", "PLAY ",
			"PAUSE ", "TEARDOWN ", "GET_PARAMETER ", "SET_PARAMETER ",
		};

		if (inspect_len >= 14 &&
		        (natflow_dpi_payload_starts(data, inspect_len, "RTSP/1.0 ", 9) ||
		         natflow_dpi_payload_starts(data, inspect_len, "RTSP/2.0 ", 9)) &&
		        data[9] >= '1' && data[9] <= '6' &&
		        data[10] >= '0' && data[10] <= '9' &&
		        data[11] >= '0' && data[11] <= '9')
			return NATFLOW_DPI_PROTO_RTSP;
		for (i = 0; i < ARRAY_SIZE(methods); i++) {
			unsigned int len = strlen(methods[i]);

			if (natflow_dpi_payload_starts(data, inspect_len, methods[i], len) &&
			        natflow_dpi_payload_starts(data + len,
			                                   inspect_len - len, "rtsp://", 7) &&
			        (natflow_dpi_payload_has_token(data + len,
			                                       inspect_len - len, " RTSP/1.0\r\n", 11) ||
			         natflow_dpi_payload_has_token(data + len,
			                                       inspect_len - len, " RTSP/2.0\r\n", 11)))
				return NATFLOW_DPI_PROTO_RTSP;
		}
	}

	if ((proto_mask & NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_SMTP)) &&
	        (natflow_dpi_payload_starts(data, inspect_len, "EHLO ", 5) ||
	         natflow_dpi_payload_starts(data, inspect_len, "HELO ", 5) ||
	         natflow_dpi_payload_starts(data, inspect_len, "MAIL FROM:<", 11) ||
	         natflow_dpi_payload_starts(data, inspect_len, "RCPT TO:<", 9)))
		return NATFLOW_DPI_PROTO_SMTP;

	if ((proto_mask & NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_FTP)) &&
	        (natflow_dpi_payload_starts(data, inspect_len, "PASV\r\n", 6) ||
	         natflow_dpi_payload_starts(data, inspect_len, "EPSV\r\n", 6) ||
	         (natflow_dpi_payload_starts(data, inspect_len, "EPRT |", 6) &&
	          natflow_dpi_payload_has_token(data + 6, inspect_len - 6, "|", 1)) ||
	         (natflow_dpi_payload_starts(data, inspect_len, "PORT ", 5) &&
	          natflow_dpi_payload_has_token(data + 5, inspect_len - 5, ",", 1))))
		return NATFLOW_DPI_PROTO_FTP;

	if ((proto_mask & NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_POP3)) &&
	        (natflow_dpi_payload_starts(data, inspect_len, "CAPA\r\n", 6) ||
	         natflow_dpi_payload_starts(data, inspect_len, "STLS\r\n", 6) ||
	         natflow_dpi_payload_starts(data, inspect_len, "APOP ", 5)))
		return NATFLOW_DPI_PROTO_POP3;

	if (proto_mask & NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_IMAP)) {
		for (i = 1; i < inspect_len && i <= 16; i++) {
			if (!((data[i - 1] >= 'a' && data[i - 1] <= 'z') ||
			        (data[i - 1] >= 'A' && data[i - 1] <= 'Z') ||
			        (data[i - 1] >= '0' && data[i - 1] <= '9')))
				break;
			if (data[i] != ' ')
				continue;
			if (natflow_dpi_payload_starts(data + i + 1,
			                               inspect_len - i - 1, "CAPABILITY\r\n", 12) ||
			        natflow_dpi_payload_starts(data + i + 1,
			                                   inspect_len - i - 1, "STARTTLS\r\n", 10) ||
			        natflow_dpi_payload_starts(data + i + 1,
			                                   inspect_len - i - 1, "LOGIN ", 6) ||
			        natflow_dpi_payload_starts(data + i + 1,
			                                   inspect_len - i - 1, "SELECT ", 7))
				return NATFLOW_DPI_PROTO_IMAP;
			break;
		}
	}
	return 0;
}

static int natflow_dpi_parse_decimal(const unsigned char *data,
                                     unsigned int len, unsigned int *value, unsigned int *consumed)
{
	unsigned int number = 0;
	unsigned int i;

	if (len == 0 || data[0] < '0' || data[0] > '9')
		return -EINVAL;
	for (i = 0; i < len && i < 6; i++) {
		if (data[i] < '0' || data[i] > '9')
			break;
		number = number * 10 + data[i] - '0';
	}
	if (i == len || i == 6 || data[i] != '\r' || i + 1 >= len ||
	        data[i + 1] != '\n')
		return -EINVAL;
	*value = number;
	*consumed = i + 2;
	return 0;
}

static unsigned int natflow_dpi_parse_resp(const unsigned char *data,
        unsigned int inspect_len)
{
	static const char * const commands[] = {
		"GET", "SET", "DEL", "MGET", "MSET", "AUTH", "HELLO", "PING",
		"INFO", "SELECT", "SUBSCRIBE", "PUBLISH", "HGET", "HSET", "EVAL",
	};
	unsigned int array_count;
	unsigned int command_len;
	unsigned int consumed;
	unsigned int offset;
	unsigned int i;

	if (inspect_len < 10 || data[0] != '*' ||
	        natflow_dpi_parse_decimal(data + 1, inspect_len - 1,
	                                  &array_count, &consumed) ||
	        array_count == 0 || array_count > 1024)
		return 0;
	offset = 1 + consumed;
	if (offset >= inspect_len || data[offset++] != '$' ||
	        natflow_dpi_parse_decimal(data + offset, inspect_len - offset,
	                                  &command_len, &consumed) ||
	        command_len == 0 || command_len > 16)
		return 0;
	offset += consumed;
	if (command_len + 2 > inspect_len - offset ||
	        data[offset + command_len] != '\r' ||
	        data[offset + command_len + 1] != '\n')
		return 0;
	for (i = 0; i < ARRAY_SIZE(commands); i++) {
		unsigned int len = strlen(commands[i]);
		unsigned int j;

		if (len != command_len)
			continue;
		for (j = 0; j < len; j++) {
			unsigned char c = data[offset + j];
			if (c >= 'a' && c <= 'z')
				c -= 'a' - 'A';
			if (c != commands[i][j])
				break;
		}
		if (j == len)
			return NATFLOW_DPI_PROTO_RESP;
	}
	return 0;
}

static unsigned int natflow_dpi_parse_postgresql(const unsigned char *data,
        unsigned int payload_len, unsigned int inspect_len)
{
	unsigned int length;
	unsigned int code;

	if (inspect_len < 8)
		return 0;
	length = ((unsigned int)data[0] << 24) | ((unsigned int)data[1] << 16) |
	         ((unsigned int)data[2] << 8) | data[3];
	code = ((unsigned int)data[4] << 24) | ((unsigned int)data[5] << 16) |
	       ((unsigned int)data[6] << 8) | data[7];
	if (length > payload_len || length < 8)
		return 0;
	if ((length == 8 && code == 80877103U) ||
	        (length == 16 && code == 80877102U))
		return NATFLOW_DPI_PROTO_POSTGRESQL;
	if (code == 0x00030000 && length >= 15 && inspect_len >= 13 &&
	        memcmp(data + 8, "user\0", 5) == 0)
		return NATFLOW_DPI_PROTO_POSTGRESQL;
	return 0;
}

static unsigned int natflow_dpi_parse_mysql(const unsigned char *data,
        unsigned int payload_len, unsigned int inspect_len)
{
	unsigned int packet_len;
	unsigned int nul;

	if (inspect_len < 22 || data[3] != 0 || data[4] != 10)
		return 0;
	packet_len = data[0] | ((unsigned int)data[1] << 8) |
	             ((unsigned int)data[2] << 16);
	if (packet_len < 30 || packet_len + 4 > payload_len)
		return 0;
	for (nul = 5; nul < inspect_len && nul < 64; nul++) {
		if (data[nul] == 0)
			break;
		if (data[nul] < 0x20 || data[nul] > 0x7e)
			return 0;
	}
	if (nul < 8 || nul + 16 > inspect_len || data[nul + 13] != 0)
		return 0;
	if (data[nul + 14] == 0 && data[nul + 15] == 0)
		return 0;
	return NATFLOW_DPI_PROTO_MYSQL;
}

static unsigned int natflow_dpi_parse_database_protocol(
    const unsigned char *data,
    unsigned int payload_len, unsigned int inspect_len,
    unsigned char direction, unsigned int proto_mask)
{
	if (direction == NATFLOW_L7_DIR_ORIGINAL) {
		if ((proto_mask & NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_RESP)) &&
		        natflow_dpi_parse_resp(data, inspect_len))
			return NATFLOW_DPI_PROTO_RESP;
		if ((proto_mask & NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_POSTGRESQL)) &&
		        natflow_dpi_parse_postgresql(data, payload_len, inspect_len))
			return NATFLOW_DPI_PROTO_POSTGRESQL;
	} else if ((proto_mask & NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_MYSQL)) &&
	           natflow_dpi_parse_mysql(data, payload_len, inspect_len)) {
		return NATFLOW_DPI_PROTO_MYSQL;
	}
	return 0;
}

static unsigned int natflow_dpi_parse_mqtt(const unsigned char *data,
        unsigned int payload_len, unsigned int inspect_len)
{
	unsigned int multiplier = 1;
	unsigned int remaining = 0;
	unsigned int offset = 1;
	unsigned int encoded;

	if (inspect_len < 12 || data[0] != 0x10)
		return 0;
	do {
		if (offset >= inspect_len || offset > 4)
			return 0;
		encoded = data[offset++];
		remaining += (encoded & 0x7f) * multiplier;
		multiplier *= 128;
	} while (encoded & 0x80);
	if (remaining < 10 || remaining > payload_len - offset ||
	        offset + 9 > inspect_len)
		return 0;
	if (data[offset] != 0 || data[offset + 1] != 4 ||
	        memcmp(data + offset + 2, "MQTT", 4) != 0 ||
	        (data[offset + 6] != 4 && data[offset + 6] != 5) ||
	        (data[offset + 7] & 0x01))
		return 0;
	return NATFLOW_DPI_PROTO_MQTT;
}

static unsigned int natflow_dpi_parse_smb(const unsigned char *data,
        unsigned int payload_len, unsigned int inspect_len)
{
	unsigned int offset = 0;
	unsigned int nbss_len = 0;
	bool has_nbss = false;

	if (inspect_len >= 8 && data[0] == 0) {
		nbss_len = ((unsigned int)data[1] << 16) |
		           ((unsigned int)data[2] << 8) | data[3];
		if (nbss_len > payload_len - 4)
			return 0;
		offset = 4;
		has_nbss = true;
	}
	if (inspect_len - offset >= 64 && data[offset] == 0xfe &&
	        memcmp(data + offset + 1, "SMB", 3) == 0 &&
	        data[offset + 4] == 64 && data[offset + 5] == 0 &&
	        (!has_nbss || nbss_len >= 64))
		return NATFLOW_DPI_PROTO_SMB;
	if (inspect_len - offset >= 32 && data[offset] == 0xff &&
	        memcmp(data + offset + 1, "SMB", 3) == 0 &&
	        (!has_nbss || nbss_len >= 32))
		return NATFLOW_DPI_PROTO_SMB;
	return 0;
}

static unsigned int natflow_dpi_rdp_evidence(const unsigned char *data,
        unsigned int payload_len, unsigned int inspect_len,
        unsigned char direction)
{
	unsigned int length;

	if (inspect_len < 11 || data[0] != 3 || data[1] != 0)
		return 0;
	length = ((unsigned int)data[2] << 8) | data[3];
	if (length < 11 || length > payload_len || data[4] != length - 5 ||
	        data[10] != 0)
		return 0;
	if (direction == NATFLOW_L7_DIR_ORIGINAL && data[5] == 0xe0)
		return NATFLOW_DPI_RDP_HAVE_REQUEST;
	if (direction == NATFLOW_L7_DIR_REPLY && data[5] == 0xd0)
		return NATFLOW_DPI_RDP_HAVE_CONFIRM;
	return 0;
}

static struct natflow_dpi_native_machine_result
natflow_dpi_native_machine_pending(void)
{
	struct natflow_dpi_native_machine_result result = {
		.proto = 0,
		.status = NATFLOW_DPI_NATIVE_MACHINE_PENDING,
	};

	return result;
}

static struct natflow_dpi_native_machine_result
natflow_dpi_native_machine_terminal(unsigned int proto)
{
	struct natflow_dpi_native_machine_result result = {
		.proto = proto,
		.status = NATFLOW_DPI_NATIVE_MACHINE_TERMINAL,
	};

	return result;
}

static struct natflow_dpi_native_machine_result
natflow_dpi_native_machine_excluded(void)
{
	struct natflow_dpi_native_machine_result result = {
		.proto = 0,
		.status = NATFLOW_DPI_NATIVE_MACHINE_EXCLUDED,
	};

	return result;
}

static struct natflow_dpi_native_machine_result
natflow_dpi_rdp_machine_step(unsigned int *word, unsigned int evidence)
{
	unsigned int automaton;
	unsigned int state;

	if (evidence != 0 && evidence != NATFLOW_DPI_RDP_HAVE_REQUEST &&
	        evidence != NATFLOW_DPI_RDP_HAVE_CONFIRM)
		return natflow_dpi_native_machine_excluded();

	automaton = *word;
	state = 0;
	if (natflow_dpi_automaton_claimed(automaton)) {
		if (natflow_dpi_automaton_machine(automaton) != NATFLOW_DPI_AUTOMATON_MACHINE_RDP)
			return natflow_dpi_native_machine_excluded();
		state = automaton & NATFLOW_DPI_AUTOMATON_STATE_MASK;
		if (state & ~NATFLOW_DPI_RDP_COMPLETE)
			return natflow_dpi_native_machine_excluded();
	}
	state |= evidence;
	if (state == NATFLOW_DPI_RDP_COMPLETE)
		return natflow_dpi_native_machine_terminal(NATFLOW_DPI_PROTO_RDP);
	if (state)
		*word = natflow_dpi_automaton_word(NATFLOW_DPI_AUTOMATON_MACHINE_RDP, state);
	return natflow_dpi_native_machine_pending();
}

static unsigned int natflow_dpi_parse_socks_request(
    const unsigned char *data, unsigned int payload_len,
    unsigned int inspect_len)
{
	if (payload_len >= 9 && inspect_len >= payload_len && data[0] == 0x04 &&
	        (data[1] == 0x01 || data[1] == 0x02) &&
	        data[payload_len - 1] == 0x00)
		return NATFLOW_DPI_SOCKS_VERSION_4;
	if (payload_len == 3 && inspect_len >= 3 && data[0] == 0x05 &&
	        data[1] == 0x01 && data[2] == 0x00)
		return NATFLOW_DPI_SOCKS_VERSION_5;
	if (payload_len == 4 && inspect_len >= 4 && data[0] == 0x05 &&
	        data[1] == 0x02 && data[2] == 0x00 && data[3] == 0x01)
		return NATFLOW_DPI_SOCKS_VERSION_5;
	return 0;
}

static struct natflow_dpi_native_machine_result
natflow_dpi_socks_machine_step(unsigned int *word, const unsigned char *data,
                               unsigned int payload_len, unsigned int inspect_len,
                               unsigned char direction)
{
	unsigned int automaton;
	unsigned int state;

	if (!data || inspect_len == 0)
		return natflow_dpi_native_machine_pending();
	automaton = *word;
	if (!natflow_dpi_automaton_claimed(automaton)) {
		if (direction != NATFLOW_L7_DIR_ORIGINAL)
			return natflow_dpi_native_machine_pending();
		state = natflow_dpi_parse_socks_request(data, payload_len,
		                                        inspect_len);
		if (state == 0)
			return natflow_dpi_native_machine_pending();
		*word = natflow_dpi_automaton_word(NATFLOW_DPI_AUTOMATON_MACHINE_SOCKS, state);
		return natflow_dpi_native_machine_pending();
	}
	if (natflow_dpi_automaton_machine(automaton) !=
	        NATFLOW_DPI_AUTOMATON_MACHINE_SOCKS)
		return natflow_dpi_native_machine_excluded();
	state = automaton & NATFLOW_DPI_AUTOMATON_STATE_MASK;
	if (state != NATFLOW_DPI_SOCKS_VERSION_4 &&
	        state != NATFLOW_DPI_SOCKS_VERSION_5)
		return natflow_dpi_native_machine_excluded();
	if (direction == NATFLOW_L7_DIR_ORIGINAL)
		return natflow_dpi_native_machine_pending();
	if (state == NATFLOW_DPI_SOCKS_VERSION_4 && payload_len == 8 &&
	        inspect_len >= 8 && data[0] == 0x00 &&
	        data[1] >= 0x5a && data[1] <= 0x5d)
		return natflow_dpi_native_machine_terminal(NATFLOW_DPI_PROTO_SOCKS);
	if (state == NATFLOW_DPI_SOCKS_VERSION_5 && payload_len == 2 &&
	        inspect_len >= 2 && data[0] == 0x05 && data[1] == 0x00)
		return natflow_dpi_native_machine_terminal(NATFLOW_DPI_PROTO_SOCKS);
	return natflow_dpi_native_machine_excluded();
}

static unsigned int natflow_dpi_parse_binary_protocol(
    const unsigned char *data,
    unsigned int payload_len, unsigned int inspect_len,
    unsigned char direction, unsigned int proto_mask)
{
	if ((proto_mask & NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_SMB)) &&
	        natflow_dpi_parse_smb(data, payload_len, inspect_len))
		return NATFLOW_DPI_PROTO_SMB;
	if (direction == NATFLOW_L7_DIR_ORIGINAL &&
	        (proto_mask & NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_MQTT)) &&
	        natflow_dpi_parse_mqtt(data, payload_len, inspect_len))
		return NATFLOW_DPI_PROTO_MQTT;
	return 0;
}

static unsigned int natflow_dpi_automaton_machine_class_mask(
    unsigned int automaton)
{
	if (!natflow_dpi_automaton_claimed(automaton))
		return automaton & NATFLOW_DPI_AUTOMATON_DISCOVERY_MASK;

	switch (natflow_dpi_automaton_machine(automaton)) {
	case NATFLOW_DPI_AUTOMATON_MACHINE_RDP:
		return NATFLOW_DPI_MACHINE_CLASS_BIT(
		           NATFLOW_DPI_MACHINE_CLASS_BINARY);
	case NATFLOW_DPI_AUTOMATON_MACHINE_SOCKS:
		return NATFLOW_DPI_MACHINE_CLASS_BIT(
		           NATFLOW_DPI_MACHINE_CLASS_BINARY);
	case NATFLOW_DPI_AUTOMATON_MACHINE_WHATSAPP:
		return NATFLOW_DPI_MACHINE_CLASS_BIT(
		           NATFLOW_DPI_MACHINE_CLASS_TEXT);
	default:
		return 0;
	}
}

static bool natflow_dpi_packet_direction_valid(unsigned char direction)
{
	return direction == NATFLOW_L7_DIR_ORIGINAL ||
	       direction == NATFLOW_L7_DIR_REPLY;
}

static bool natflow_dpi_l4_supported(unsigned char l4proto)
{
	return l4proto == IPPROTO_TCP || l4proto == IPPROTO_UDP;
}

static unsigned int natflow_dpi_payload_machine_class_mask(
    unsigned char l4proto)
{
	unsigned int mask;

	if (!natflow_dpi_l4_supported(l4proto))
		return 0;

	mask = NATFLOW_DPI_MACHINE_CLASS_BIT(
	           NATFLOW_DPI_MACHINE_CLASS_STUN_TURN) |
	       NATFLOW_DPI_MACHINE_CLASS_BIT(
	           NATFLOW_DPI_MACHINE_CLASS_BITTORRENT) |
	       NATFLOW_DPI_MACHINE_CLASS_BIT(NATFLOW_DPI_MACHINE_CLASS_TEXT);
	if (l4proto == IPPROTO_TCP)
		mask |= NATFLOW_DPI_MACHINE_CLASS_BIT(
		            NATFLOW_DPI_MACHINE_CLASS_SSH) |
		        NATFLOW_DPI_MACHINE_CLASS_BIT(
		            NATFLOW_DPI_MACHINE_CLASS_DATABASE) |
		        NATFLOW_DPI_MACHINE_CLASS_BIT(
		            NATFLOW_DPI_MACHINE_CLASS_BINARY);
	else
		mask |= NATFLOW_DPI_MACHINE_CLASS_BIT(
		            NATFLOW_DPI_MACHINE_CLASS_WIREGUARD) |
		        NATFLOW_DPI_MACHINE_CLASS_BIT(
		            NATFLOW_DPI_MACHINE_CLASS_BINARY);
	return mask;
}

static unsigned int natflow_dpi_candidate_machine_class_mask(
    unsigned char l4proto, __be16 server_port)
{
	unsigned int mask = natflow_dpi_payload_machine_class_mask(l4proto);

	if (mask != 0 && server_port == __constant_htons(53))
		mask |= NATFLOW_DPI_MACHINE_CLASS_BIT(
		            NATFLOW_DPI_MACHINE_CLASS_DNS);
	return mask;
}

static struct natflow_dpi_native_machine_result
natflow_dpi_native_machine_step(unsigned int *word,
                                unsigned int machine_class_mask,
                                const unsigned char *data,
                                unsigned int payload_len,
                                unsigned int inspect_len,
                                unsigned char l4proto,
                                unsigned char direction,
                                __be16 client_port, __be16 server_port)
{
	struct natflow_dpi_native_machine_result result;
	unsigned int automaton;
	unsigned int proto = 0;
	unsigned int proto_mask;
	unsigned int evidence;

	if (!data || inspect_len == 0 ||
	        !natflow_dpi_l4_supported(l4proto) ||
	        !natflow_dpi_packet_direction_valid(direction))
		return natflow_dpi_native_machine_pending();

	automaton = *word;
	if (natflow_dpi_automaton_claimed(automaton)) {
		switch (natflow_dpi_automaton_machine(automaton)) {
		case NATFLOW_DPI_AUTOMATON_MACHINE_RDP:
			evidence = natflow_dpi_rdp_evidence(data, payload_len,
			                                    inspect_len, direction);
			return natflow_dpi_rdp_machine_step(word, evidence);
		case NATFLOW_DPI_AUTOMATON_MACHINE_SOCKS:
			return natflow_dpi_socks_machine_step(word, data, payload_len,
			                                      inspect_len, direction);
		case NATFLOW_DPI_AUTOMATON_MACHINE_WHATSAPP:
			return natflow_dpi_native_machine_pending();
		default:
			return natflow_dpi_native_machine_excluded();
		}
	}

	/* Recognition precedence is part of the fixed native-machine contract. */
	if (l4proto == IPPROTO_TCP &&
	        (machine_class_mask & NATFLOW_DPI_MACHINE_CLASS_BIT(
	             NATFLOW_DPI_MACHINE_CLASS_BINARY))) {
		evidence = natflow_dpi_rdp_evidence(data, payload_len, inspect_len,
		                                    direction);
		result = natflow_dpi_rdp_machine_step(word, evidence);
		if (result.status != NATFLOW_DPI_NATIVE_MACHINE_PENDING ||
		        natflow_dpi_automaton_claimed(*word))
			return result;
	}
	if (l4proto == IPPROTO_TCP &&
	        (machine_class_mask & NATFLOW_DPI_MACHINE_CLASS_BIT(
	             NATFLOW_DPI_MACHINE_CLASS_BINARY))) {
		result = natflow_dpi_socks_machine_step(word, data, payload_len,
		                                        inspect_len, direction);
		if (result.status != NATFLOW_DPI_NATIVE_MACHINE_PENDING ||
		        natflow_dpi_automaton_claimed(*word))
			return result;
	}

	if (machine_class_mask & NATFLOW_DPI_MACHINE_CLASS_BIT(
	            NATFLOW_DPI_MACHINE_CLASS_TEXT)) {
		proto = natflow_dpi_parse_network_protocol(data, payload_len,
		        inspect_len, l4proto, direction, client_port, server_port);
	}
	if (!proto && (machine_class_mask & NATFLOW_DPI_MACHINE_CLASS_BIT(
	                   NATFLOW_DPI_MACHINE_CLASS_STUN_TURN))) {
		proto = natflow_dpi_parse_stun_turn(data, payload_len, inspect_len);
	}
	if (!proto && (machine_class_mask & NATFLOW_DPI_MACHINE_CLASS_BIT(
	                   NATFLOW_DPI_MACHINE_CLASS_BINARY)) &&
	        natflow_dpi_parse_nfs(data, payload_len, inspect_len, l4proto)) {
		proto = NATFLOW_DPI_PROTO_NFS;
	}
	if (!proto && l4proto == IPPROTO_TCP &&
	        (machine_class_mask & NATFLOW_DPI_MACHINE_CLASS_BIT(
	             NATFLOW_DPI_MACHINE_CLASS_SSH))) {
		proto = natflow_dpi_parse_ssh_tcp(data, inspect_len);
	}
	if (!proto && l4proto == IPPROTO_UDP &&
	        (machine_class_mask & NATFLOW_DPI_MACHINE_CLASS_BIT(
	             NATFLOW_DPI_MACHINE_CLASS_WIREGUARD))) {
		proto = natflow_dpi_parse_wireguard_udp(data, payload_len,
		                                        inspect_len);
	}
	if (!proto && (machine_class_mask & NATFLOW_DPI_MACHINE_CLASS_BIT(
	                   NATFLOW_DPI_MACHINE_CLASS_BITTORRENT))) {
		if (l4proto == IPPROTO_TCP)
			proto = natflow_dpi_parse_bittorrent_tcp(data, inspect_len);
		else
			proto = natflow_dpi_parse_bittorrent_udp(data, inspect_len);
	}
	if (!proto && (machine_class_mask & NATFLOW_DPI_MACHINE_CLASS_BIT(
	                   NATFLOW_DPI_MACHINE_CLASS_TEXT))) {
		if (l4proto == IPPROTO_UDP) {
			proto_mask = NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_SIP);
		} else if (direction == NATFLOW_L7_DIR_ORIGINAL) {
			proto_mask = NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_FTP) |
			             NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_SMTP) |
			             NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_POP3) |
			             NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_IMAP) |
			             NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_SIP) |
			             NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_RTSP);
		} else {
			proto_mask = NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_SIP) |
			             NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_RTSP);
		}
		proto = natflow_dpi_parse_text_protocol(data, inspect_len,
		                                        proto_mask);
	}
	if (!proto && l4proto == IPPROTO_TCP &&
	        (machine_class_mask & NATFLOW_DPI_MACHINE_CLASS_BIT(
	             NATFLOW_DPI_MACHINE_CLASS_DATABASE))) {
		proto_mask = direction == NATFLOW_L7_DIR_ORIGINAL ?
		             NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_RESP) |
		             NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_POSTGRESQL) :
		             NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_MYSQL);
		proto = natflow_dpi_parse_database_protocol(data, payload_len,
		        inspect_len, direction, proto_mask);
	}
	if (!proto && l4proto == IPPROTO_TCP &&
	        (machine_class_mask & NATFLOW_DPI_MACHINE_CLASS_BIT(
	             NATFLOW_DPI_MACHINE_CLASS_BINARY))) {
		proto_mask = NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_SMB);
		if (direction == NATFLOW_L7_DIR_ORIGINAL)
			proto_mask |= NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_MQTT);
		proto = natflow_dpi_parse_binary_protocol(data, payload_len,
		        inspect_len, direction, proto_mask);
	}
	return proto ? natflow_dpi_native_machine_terminal(proto) :
	       natflow_dpi_native_machine_pending();
}

static unsigned int natflow_dpi_pull_len(u8 l4proto, unsigned int len)
{
	if (l4proto == IPPROTO_TCP)
		return NATFLOW_DPI_INSPECT_LIMIT;
	if (len >= NATFLOW_DPI_IQIYI_PAYLOAD_MIN && len <= NATFLOW_DPI_IQIYI_PAYLOAD_MAX)
		return NATFLOW_DPI_IQIYI_PAYLOAD_MAX;
	return NATFLOW_DPI_PAYLOAD_INSPECT_MAX;
}

static void natflow_dpi_match_packet(const struct natflow_dpi_packet *p,
                                     struct natflow_dpi_result *out)
{
	unsigned int word = p->state;
	unsigned int mask;
	struct natflow_dpi_native_machine_result native;
	const struct natflow_dpi_app_meta *app;

	if (natflow_dpi_automaton_claimed(word))
		mask = natflow_dpi_automaton_machine_class_mask(word);
	else {
		mask = natflow_dpi_candidate_machine_class_mask(p->l4proto, p->server_port);
		if (word)
			mask &= word;
		word = mask;
	}
	if (!mask)
		return;
	if (!p->inspect_len) {
		out->state = word;
		return;
	}
	if (mask & NATFLOW_DPI_MACHINE_CLASS_BIT(NATFLOW_DPI_MACHINE_CLASS_TEXT)) {
		struct natflow_dpi_payload_app_result result;

		result = natflow_dpi_payload_app_machine_step(&word, p->payload, p->payload_len,
		         p->inspect_len, p->l4proto, p->direction, p->client_port, p->server_port);
		if (result.excluded)
			return;
		if (result.app_id) {
			out->app_id = result.app_id;
			out->source = result.source;
			return;
		}
	}
	native = natflow_dpi_native_machine_step(&word, mask, p->payload, p->payload_len,
	         min_t(unsigned int, p->inspect_len, NATFLOW_DPI_PAYLOAD_INSPECT_MAX),
	         p->l4proto, p->direction, p->client_port, p->server_port);
	if (native.status == NATFLOW_DPI_NATIVE_MACHINE_PENDING) {
		out->state = word;
	} else if (native.status == NATFLOW_DPI_NATIVE_MACHINE_TERMINAL) {
		app = natflow_dpi_app_by_proto(native.proto);
		if (app) {
			out->app_id = app->app_id;
			out->source = natflow_dpi_proto_event_source(native.proto);
		}
	}
}

#ifndef NATFLOW_DPI_LIBRARY_VERSION
#define NATFLOW_DPI_LIBRARY_VERSION 2
#endif

static const struct natflow_dpi_ops dpi_ops = {
	.abi_version = NATFLOW_DPI_LIB_ABI,
	.state_version = NATFLOW_DPI_STATE_VERSION,
	.library_version = NATFLOW_DPI_LIBRARY_VERSION,
	.catalog_revision = NATFLOW_DPI_CATALOG_REVISION,
	.app_count = ARRAY_SIZE(natflow_dpi_app_catalog),
	.apps = natflow_dpi_app_catalog,
	.match_host = natflow_dpi_match_host,
	.match_packet = natflow_dpi_match_packet,
	.pull_len = natflow_dpi_pull_len,
};

static int __init natflow_dpi_lib_init(void)
{
	int ret;

	BUILD_BUG_ON(NATFLOW_DPI_MACHINE_CLASS_MAX > 8);
	BUILD_BUG_ON(NATFLOW_DPI_PROTO_COAP > 32);
	BUILD_BUG_ON(ARRAY_SIZE(natflow_dpi_app_catalog) < NATFLOW_DPI_PROTO_COAP);
	BUILD_BUG_ON(NATFLOW_DPI_AUTOMATON_MACHINE_WHATSAPP > 0x7f);
	BUILD_BUG_ON(NATFLOW_DPI_RDP_COMPLETE >
	             NATFLOW_DPI_AUTOMATON_STATE_MASK);
	BUILD_BUG_ON(NATFLOW_DPI_PROTO_ALL_MASK !=
	             (NATFLOW_DPI_PROTO_BIT(NATFLOW_DPI_PROTO_COAP + 1) - 1));

	ret = natflow_dpi_app_catalog_validate();
	if (ret != 0)
		return ret;
	ret = natflow_dpi_static_domain_catalog_validate();
	if (ret != 0)
		return ret;
	return natflow_dpi_register(&dpi_ops);
}

static void __exit natflow_dpi_lib_exit(void)
{
	natflow_dpi_unregister(&dpi_ops);
}

module_init(natflow_dpi_lib_init);
module_exit(natflow_dpi_lib_exit);
MODULE_DESCRIPTION("Natflow DPI classifier library");
MODULE_LICENSE("GPL");
MODULE_VERSION(__stringify(NATFLOW_DPI_LIBRARY_VERSION));
