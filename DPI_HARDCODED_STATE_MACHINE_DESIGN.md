# Natflow 固定 DPI 目录与状态机设计

M0–M9 已完成。当前静态目录修订号为 17，包含 26 个协议、343 个应用和服务。源码维护 1331 条域名规则、16 个应用或服务的载荷特征和 IMAPS、POP3S 双向握手判定。用户态加载独立的 `natflow_dpi_lib.ko` 并通过开关启用分类器，旧版动态规则已移除。

- [部署、事件和计数](README.md#dpi) · [实现规格](SYSTEM_DESIGN_SPEC.md#dpi) · [审查清单](docs/agent/DPI_IMPLEMENTATION_CHECKLIST.md)
- [协议与应用 ID](natflow_dpi.h) · [识别库](natflow_dpi_lib.c) · [库接口](natflow_dpi_lib.h) · [注册与目录](natflow_dpi_provider.c) · [提交及控制](natflow_dpi.c) · [共享解析入口](natflow_l7.c)
- [当前测试方法和用例](tests/dpi/README.md)。第 10、11 节保留迁移时的测试数量和构建记录。

## 1. 决策摘要

固定应用目录和手写 C 状态机随 `natflow_dpi_lib.ko` 发布。`natflow.ko` 持有 L7 入口、DNS 解析、等待预算、应用结果、计数、历史和队列。规则更新通过[独立换库](README.md#dpi-library)完成，控制口不接收用户规则。回调、RCU 和目录所有权见[系统规格](SYSTEM_DESIGN_SPEC.md#dpi)。

数据面先完成 L3/L4 和基础协议解析，把原始 payload 转换为有类型的协议事实；
第五层应用分类再选择一个有限、明确、可审计的硬编码状态机。状态机返回终态后，由主模块校验并写入固定 `app_id`。

```text
packet
  -> L3 eligibility
  -> L4 protocol/direction/role
  -> base protocol parser
  -> structured feature extraction
  -> hardcoded application state machine
  -> terminal app_id
```

`app_id` 是唯一常驻分类结果。中间协议事实、candidate 和 state 都不能提前写入
`app_id`，否则 TLS、QUIC 等基础协议会阻止后续细分为 YouTube、Netflix 等应用。

## 2. 目标和非目标

### 2.1 目标

- 只识别维护者明确选择的有限协议和应用。
- 每个识别路径都是手写 C 代码或编译期只读常量表，可逐行审计。
- 不逐包遍历全部应用；先按 L3/L4、方向和基础协议选择候选机器。
- 复用 `natflow_l7` 的 HTTP Host、TLS SNI、QUIC SNI 和 DNS QNAME parser。
- 保持解析循环、包数、字节数、状态数和分支数都有编译期硬上限。
- 不在 conntrack 中保存域名、payload、指针、动态数组或规则对象。
- 终态直接发布固定 `app_id`，然后释放 DPI/L7 owner，让 fast path 继续。
- 保留 DPI enable、统计和事件观测能力，方便验证误判和覆盖率。

### 2.2 非目标

- 不支持用户新增、删除或重映射识别规则。
- 不支持 YAML/JSON DSL、通用 bytecode、PCRE 或运行时插件。
- 不移植完整 nDPI，也不承诺识别任意应用。
- 不做完整 TCP stream reassembly、无限等待或全流 payload 扫描。
- 不通过 DNS 查询流直接给后续独立连接定类；如需 DNS correlation，必须另行设计
  client/address/TTL 有界关联缓存。
- 本阶段不让应用识别结果直接覆盖认证、Host ACL、conntrack 或其他既有拒绝结果。

## 3. 五层分类模型

### 3.1 第一层：网络层准入

负责确认当前包是否进入 DPI：

- IPv4 或基础 IPv6；
- forwarded TCP/UDP；
- conntrack 和 `natflow_t` 可用；
- 非 helper/fakeuser/NATCAP 等已有排除对象；
- payload 可在限定长度内读取。

IPv6 extension header 仍不在当前范围内，无法解析时 fail-open。

### 3.2 第二层：传输层分类

只产生事实和候选，不产生应用结果：

- TCP/UDP；
- original/reply direction；
- client/server port；
- SYN/FIN/RST 等终止条件；
- 每方向 packet/byte budget。

端口只用于候选裁剪，不允许单独写入高置信 `app_id`。

### 3.3 第三层：基础协议识别

通过高确定性结构证据识别基础协议，例如：

- HTTP、TLS、QUIC、DNS；
- SSH、WireGuard、STUN/TURN、BitTorrent；
- FTP、SMTP、POP3、IMAP、SIP、RTSP；
- MQTT、RESP、MySQL、PostgreSQL、RDP、SMB。

基础协议可以直接成为终态，也可以只是第五层应用状态机的入口。SSH、WireGuard
等当前没有进一步品牌细分的协议可直接终态；HTTP、TLS、QUIC 通常继续等待
Host/SNI/ALPN 等结构化事实。

### 3.4 第四层：结构化特征提取

parser 将 payload 转换为调用期只读事实：

```c
enum natflow_dpi_feature_type {
	NATFLOW_DPI_FEAT_HTTP_HOST,
	NATFLOW_DPI_FEAT_HTTP_METHOD,
	NATFLOW_DPI_FEAT_TLS_SNI,
	NATFLOW_DPI_FEAT_TLS_ALPN,
	NATFLOW_DPI_FEAT_QUIC_SNI,
	NATFLOW_DPI_FEAT_DNS_QNAME,
	NATFLOW_DPI_FEAT_NATIVE_PROTOCOL,
};
```

feature 中的字符串指针只在当前调用链有效，不得保存到 conntrack 或异步队列。

### 3.5 第五层：硬编码应用状态机

第四层事实决定选择哪台机器：

```text
HTTP feature -> HTTP_APP_MACHINE
TLS feature  -> TLS_APP_MACHINE
QUIC feature -> QUIC_APP_MACHINE
DNS feature  -> DNS_APP_MACHINE
native high-confidence protocol -> direct terminal app_id
```

机器内部使用显式 `switch (state)` 和静态只读 matcher。没有候选的机器不会执行，
已经由某台机器接管后也不再执行其他原生机器。

## 4. 结果、状态和 ID

### 4.1 `app_id` 是稳定 UAPI

固定 ID 编译进 `natflow_dpi.h`，发布后不得改号、复用或因表项排序变化而变化。
建议分段预留，但运行时不得依赖数值范围推断属性：

```text
0x00000000              UNKNOWN/PENDING
0x00000001-0x000000ff   基础协议终态
0x00000100-0x000001ff   Web/加密协议兜底终态
0x00001000-0x00001fff   视频/流媒体应用
0x00002000-0x00002fff   通信应用
0x00003000-0x00003fff   游戏应用
0x00004000-0x00004fff   购物应用
0x00005000-0x00005fff   社交应用
0x00006000-0x00006fff   人工智能应用
0x00007000-0x00007fff   平台服务与工具
0x00008000-0x00008fff   支付应用
0x00009000-0x00009fff   搜索应用
```

应用名称、类别和基础协议由静态元数据表表达：

```c
struct natflow_dpi_app_meta {
	u32 app_id;
	u32 category_id;
	u32 proto;
	char name[NATFLOW_DPI_NAME_LEN];
};
```

元数据表按公开应用 ID 严格递增。协议部分同时保持按内部协议号直接索引的顺序，
识别库加载时检查这两项约束。新增应用不需要维护数组下标。

固定目录按组连续编号。主模块注册识别库时记录各组首项的位置。例如查询
`0x1003` 时，从 `0x1001` 的位置向后数两项，核对完整 ID 后读取该项的类别。
组号不能推断类别。下标越界、ID 不符或组号超过 15 时，仍在原表中二分查找。

回滚后，旧连接可能带有当前库已经没有的 ID。主模块为当前库和累计目录各保存
16 个 `u16` 起点，前者校验新识别结果，后者解释连接快照。每份目录共增加 64 字节。
[目录回归](tests/test-dpi-index.py)逐项对照原二分查找，覆盖回滚、跳号和 32 位 ID。

### 4.2 状态机返回值

识别库通过 [`natflow_dpi_result`](natflow_dpi_lib.h) 返回数值，主模块负责处理预算耗尽、传输结束和首次结果提交。

```c
struct natflow_dpi_result {
	u32 app_id;
	u16 source;
	u16 state;
};
```

- `app_id` 非零且来源有效时，主模块在当前库目录校验 ID，并用匹配时的类别和目录修订号提交。第一个成功终态获胜。
- `app_id=0` 且 `state` 非零表示等待。库在局部变量中完成状态转换，主模块在 `ct->lock` 下以一次 32 位写入发布低 16 位状态。相同 `state_version` 的新旧库必须能读懂对方的状态。
- 两者均为零表示没有剩余候选。只有主模块能结束等待、写 `nf->app_id` 和发出事件。域名回调只返回应用 ID。DNS 查询命中的品牌只记录访问意图。
- 库 v3 在 TCP 原始方向解析并规范化请求 Host、查表未命中时，可用 `app_id=0, source=HTTP` 报告这次查找。主模块只记录首次未命中的来源，仍按 `state` 和预算决定是否继续识别。有效命中会清掉这条诊断，旧主模块会忽略提示。

### 4.3 基础协议和应用分离

内部 `base_proto`、`machine_id`、`state_id` 不属于 UAPI，也不等于 `app_id`：

```text
TCP -> TLS -> SNI -> YouTube
       ^             ^
       base_proto    terminal app_id
```

不能在刚确认 TLS 时立刻写 generic TLS，除非扫描预算已经耗尽且设计明确选择
generic TLS 作为兜底终态。

## 5. 静态目录和域名分类

<a id="app-catalog"></a>

### 5.1 固定目录

当前固定目录覆盖 26 个具有高确定性结构证据的协议，并为品牌应用使用分组稳定
ID。域名应用以维护者审核过的静态表为准，不从用户规则加载。

当前原生协议机器的直接终态包括：DNS、SSH、WireGuard、STUN、TURN、
BitTorrent、FTP、SMTP、POP3、IMAP、SIP、RTSP、MQTT、RESP、MySQL、
PostgreSQL、RDP、SMB、NTP、SNMP、RADIUS、TFTP、LDAP、NFS、SOCKS 和 CoAP。

每行应用按 ID 递增列出。`app_id` 和 `category_id` 以 [natflow_dpi.h](natflow_dpi.h) 为准。

| 应用 ID | 应用或服务 |
| --- | --- |
| `0x1001`–`0x1006` | YouTube、Netflix、爱奇艺、腾讯视频、Spotify、Apple TV |
| `0x1007`–`0x100b` | 哔哩哔哩、优酷、网易云音乐、QQ 音乐、Apple Music |
| `0x100c`–`0x1011` | Twitch、Prime Video、Disney+、Hulu、Vimeo、SoundCloud |
| `0x1012`–`0x1016` | 芒果 TV、咪咕视频、西瓜视频、虎牙、斗鱼 |
| `0x1017`–`0x101b` | HBO Max、DAZN、Dailymotion、TIDAL、Deezer |
| `0x101c`–`0x1020` | TuneIn、Pandora、Paramount+、Peacock、Kick |
| `0x1021`–`0x1022` | Last.fm、ESPN |
| `0x1023`–`0x1027` | 酷狗音乐、酷我音乐、喜马拉雅、小宇宙、汽水音乐 |
| `0x1028`–`0x102b` | iHeartRadio、SiriusXM、DIRECTV、RUTUBE |
| `0x102c`–`0x102e` | Rumble、Plex、Yandex Music |
| `0x102f` | 红果短剧 |
| `0x2001`–`0x2008` | Telegram、微信、QQ、钉钉、WhatsApp、Messenger、Discord、Zoom |
| `0x2009`–`0x200d` | Google Meet、Google Chat、Microsoft Teams、Gmail、Outlook |
| `0x200e`–`0x2015` | Signal、LINE、Slack、Webex、飞书、腾讯会议、QQ 邮箱、iCloud 邮件 |
| `0x2016`–`0x2018` | Viber、Proton Mail、Proton Meet |
| `0x2019`–`0x201b` | Adobe Connect、GoToMeeting、GoToWebinar |
| `0x201c`–`0x201d` | Kik、Yandex Mail |
| `0x201e`–`0x2020` | Foxmail、POP3S、腾讯企业邮箱 |
| `0x2021`–`0x2022` | IMAPS、企业微信 |
| `0x3001`–`0x3007` | Steam、Epic Games、Xbox、PlayStation、战网、Roblox、Nintendo |
| `0x3008`–`0x300b` | WeGame、米哈游（含 HoYoverse）、网易游戏、Riot Games |
| `0x300c`–`0x3012` | EA、Supercell、Activision、Rockstar Games、Free Fire、GeForce NOW、Nexon |
| `0x3013`–`0x3017` | Dota 2、流放之路、上古卷轴 Online、使命召唤手游、Gaijin |
| `0x3018`–`0x301b` | LagoFast、GearUP Booster、Blacknut、Boosteroid |
| `0x301c`–`0x301f` | 哔哩哔哩游戏、魔兽世界、Xbox Game Pass、DOFUS Touch |
| `0x3020`–`0x3025` | 王者荣耀、和平精英、三角洲行动、原神、英雄联盟手游、穿越火线 |
| `0x3026`–`0x302b` | 崩坏：星穹铁道、绝区零、第五人格、光·遇、蛋仔派对、我的世界 |
| `0x302c`–`0x302f` | PUBG Mobile、QQ 飞车、欢乐斗地主、梦幻西游 |
| `0x4001`–`0x4004` | 淘宝、AliExpress、Temu、SHEIN |
| `0x4005`–`0x4007` | 京东、拼多多、eBay |
| `0x4008`–`0x400c` | 美团、饿了么、闲鱼、唯品会、携程 |
| `0x400d` | Amazon 购物 |
| `0x400e` | 滴滴服务 |
| `0x400f`–`0x4013` | 大众点评、得物、什么值得买、去哪儿、铁路 12306 |
| `0x4014`–`0x4018` | 猫眼、1688、京东物流、马蜂窝、Yandex Market |
| `0x5001`–`0x5005` | TikTok、Facebook、Instagram、X/Twitter、微博 |
| `0x5006`–`0x500c` | 抖音、快手、小红书、知乎、LinkedIn、Reddit、Pinterest |
| `0x500d`–`0x500f` | Snapchat、Bluesky、Threads |
| `0x5010`–`0x5015` | 豆瓣、虎扑、Likee、Tumblr、Badoo、VK |
| `0x6001`–`0x6006` | ChatGPT、DeepSeek、Gemini、Claude、Perplexity、NotebookLM |
| `0x6007`–`0x6009` | 豆包、GitHub Copilot、Google AI 编程服务 |
| `0x600a`–`0x6010` | 千问、Kimi、文心、腾讯元宝、Grok、Cursor、OpenAI API |
| `0x6011`–`0x6012` | Character.AI、Proton Lumo |
| `0x6013`–`0x6014` | Apple 私有云计算（PCC）、Siri 与听写 |
| `0x6015`–`0x6018` | WorkBuddy、OpenCode、CodeBuddy、Grammarly |
| `0x6019`–`0x601b` | OpenRouter、小爱同学、Janitor AI |
| `0x7001`–`0x7004` | Apple 推送、iCloud、iCloud 专用代理、Apple App Store |
| `0x7005`–`0x7009` | Google Play、Google 服务、Windows 更新、Google Drive、Google Docs |
| `0x700a`–`0x700c` | 华为云、Apple 服务、Microsoft 服务 |
| `0x700d`–`0x7011` | GitHub、GitLab、Dropbox、百度网盘、Google Classroom |
| `0x7012`–`0x7015` | Apple 软件更新、Google 公共 DNS、Cloudflare DNS、搜狗服务 |
| `0x7016`–`0x701c` | 阿里云盘、夸克网盘、OneDrive、天翼云盘、115 网盘、MEGA、123 云盘 |
| `0x701d`–`0x7022` | WPS、Microsoft 365、腾讯文档、Notion、Adobe 服务、Canva |
| `0x7023`–`0x7029` | 迅雷、Internet Download Manager、Docker Hub、npm、PyPI、Gitee、Hugging Face |
| `0x702a`–`0x702c` | Ookla Speedtest、Cloudflare 测速、X-WRT 服务 |
| `0x702d`–`0x702e` | Google 相册、Cloudflare Tunnel |
| `0x702f`–`0x7033` | TeamViewer、AnyDesk、Syncthing、Tailscale、Cloudflare WARP |
| `0x7034`–`0x7038` | Proton VPN、Proton Drive、Proton Pass、Proton Calendar、Proton Docs |
| `0x7039`–`0x703d` | GitHub Actions、GitHub Packages、Windows 推送、小米服务、Mozilla 服务 |
| `0x703e`–`0x7042` | Ubiquiti、OpenDNS、NordVPN、Surfshark、Mullvad |
| `0x7043`–`0x7046` | 腾讯通用服务、联想服务、Intel 驱动与支持助手、Ubuntu 联网检测 |
| `0x7047`–`0x7048` | Cloudflare 网络错误报告（NEL）、Amazon Alexa |
| `0x7049`–`0x704b` | vivo 服务、vivo 应用商店、三星服务 |
| `0x704c`–`0x7050` | 新浪服务、Naver 服务、Kakao 服务、AccuWeather、多邻国 |
| `0x7051`–`0x7055` | 特斯拉服务、Sonos、Google Nest、群晖服务、Yandex Disk |
| `0x7056`–`0x7059` | Google 日历、Google 翻译、Microsoft Edge、MSN |
| `0x705a`–`0x705f` | Firebase、Crashlytics、Google Analytics、Yandex Metrika、AppsFlyer、Adjust |
| `0x7060`–`0x7063` | Vungle、InMobi、Pangle、PubMatic |
| `0x7064`–`0x7067` | Amazon Ads、BidMachine、Microsoft Clarity、IP 查询服务 |
| `0x7068`–`0x706b` | OCSP 端点、CRL 端点、NVIDIA 服务、字节跳动通用服务 |
| `0x706c`–`0x706f` | Cursor VM、TGalileo、iroh 中继、威联通服务 |
| `0x7070`–`0x7073` | Razer 服务、阿里巴巴通用服务、Amazon 通用服务、Google Ads |
| `0x7074` | 格力智能家居 |
| `0x7075` | Google Cloud Storage |
| `0x7076` | 腾达服务 |
| `0x7077`–`0x7079` | Intel 通用服务、vivo 浏览器服务、OpenAI 软件下载 |
| `0x707a`–`0x707b` | Google 下载、支付宝静态资源 |
| `0x707c`–`0x707d` | 剪映、微信输入法 |
| `0x8001` | 支付宝 |
| `0x8002`–`0x8006` | 微信支付、京东支付、京东金融、银联、Proton Wallet |
| `0x8007` | 招商银行 |
| `0x8008` | 华泰证券（含涨乐财富通） |
| `0x9001` | 百度搜索 |
| `0x9002`–`0x9003` | DuckDuckGo、Google 地图搜索 |
| `0x9004` | Waze |
| `0x9005`–`0x9008` | 高德地图、百度地图、Bing、维基百科 |
| `0xa001`–`0xa002` | 今日头条、番茄小说 |

修订号 4 增加 ChatGPT。修订号 5 增加 28 个应用和服务，并为 YouTube 补充
3 个主机名。规则参考 [nDPI 的域名和类别表](https://github.com/ntop/nDPI/blob/54c31922798f75ef3460ddb5a338de0e73d61c26/src/lib/ndpi_content_match.c.inc)
以及同版本 [Teams](https://github.com/ntop/nDPI/blob/54c31922798f75ef3460ddb5a338de0e73d61c26/src/lib/inc_generated/ndpi_domains_ms_teams_match.c.inc)
和 [Outlook](https://github.com/ntop/nDPI/blob/54c31922798f75ef3460ddb5a338de0e73d61c26/src/lib/inc_generated/ndpi_domains_ms_outlook_match.c.inc)
端点清单。Natflow 独立分配应用和类别编号，编译及运行均不依赖 nDPI。

识别库 v3 对应修订号 6，新增 48 个应用、54 条精确规则和 87 条后缀规则。新增的游戏类别
（`GAMING=21`）区分游戏平台，不能据此判定具体游戏。规则筛选参考上述 nDPI 版本的
[GitHub](https://github.com/ntop/nDPI/blob/54c31922798f75ef3460ddb5a338de0e73d61c26/src/lib/inc_generated/ndpi_domains_github_match.c.inc)
和 [Copilot](https://github.com/ntop/nDPI/blob/54c31922798f75ef3460ddb5a338de0e73d61c26/src/lib/inc_generated/ndpi_domains_github_copilot_match.c.inc) 清单，
以及 [V2Fly 域名分类](https://github.com/v2fly/domain-list-community/tree/2c22408bf551d648cad456c14499ca7a508e8952/data)。
完整选择见[静态域名表](natflow_dpi_lib.c)和[新增正反例](tests/dpi/cases/extended-domains.cases)。

识别库 v4 对应修订号 7，新增 44 个应用和服务、52 条精确规则和 85 条后缀规则。
其中 17 条规则补充微信、QQ、抖音、支付宝和 Microsoft 服务。复用原有 21 个类别。
选取服务端点时参考 [V2Fly 域名分类](https://github.com/v2fly/domain-list-community/tree/2c22408bf551d648cad456c14499ca7a508e8952/data)、
[nDPI 的 Microsoft 365 清单](https://github.com/ntop/nDPI/blob/54c31922798f75ef3460ddb5a338de0e73d61c26/src/lib/inc_generated/ndpi_domains_ms_office365_match.c.inc)
和 [OneDrive 端点清单](https://learn.microsoft.com/en-us/sharepoint/required-urls-and-ports)。
[回归用例](tests/dpi/cases/catalog-v4.cases)覆盖新增规则、共享域名边界和父域回退。

- [腾讯文档](https://docs.qq.com/)用 `docs.qq.com`，微信用 `weixin.qq.com`、`wx.qq.com` 和 `mp.weixin.qq.com`，Grok 用 `grok.x.com`。这五个精确主机优先于已有的 QQ 或 X 后缀，`child.docs.qq.com` 等子域沿用原父域规则。
- [夸克网盘](https://pan.quark.cn/)、[网易游戏](https://www.neteasegames.com/)和[Cloudflare 测速](https://developers.cloudflare.com/fundamentals/performance/test-speed/)在共享域上只匹配列出的具体主机，其他 `quark.cn`、`163.com` 或 `cloudflare.com` 主机不会因此命中。
- [Docker Hub](https://docs.docker.com/desktop/enterprise/allow-list/)按门户、认证、镜像仓库和分发主机归类。迅雷和 IDM 只识别自身服务，无法把用户通过下载工具访问的任意第三方站点归给下载工具。[X-WRT 下载](https://downloads.x-wrt.com/rom/)和 `x-wrt.dev` 相关服务共用 `XWRT_SERVICES`，不能据此断定设备运行的固件。
- [Google AI 编程服务](https://docs.cloud.google.com/gemini/enterprise/docs/ai-developer-tools/restrict-account-and-project-access)用 `GOOGLE_AI_CODE` 汇总 Antigravity 和 Gemini Code Assist 等共享的编程端点。只匹配表中四个具体主机，不能据此区分客户端或推断使用了哪个模型。
- [Apple 更新目录和分发服务](https://support.apple.com/en-us/101555)按具体主机归入 `APPLE_UPDATE`，共享商店资源仍计入 Apple 通用服务。[iCloud 邮件](https://support.apple.com/zh-cn/102525)覆盖收发邮件端点。[Microsoft 共享登录](https://learn.microsoft.com/en-us/entra/identity-platform/reference-msa-server-side-api)计入 Microsoft 通用服务。
- [Google 公共 DNS](https://developers.google.com/speed/public-dns/docs/doh)和 [Cloudflare DNS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/)标记的是访问解析服务的主机名。访问这些站点的网页也会命中，不能据此确认连接内发生过加密 DNS 查询。
- `y.qq.com`、`mail.qq.com` 精确匹配 QQ 音乐和 QQ 邮箱，其他未细分的 QQ 子域沿用 QQ 后缀。GitHub 与 Copilot 分开统计，`github.io` 等用户托管站点不归到平台。
- AI 类别按服务拆分。`chatgpt.com` 及其子域归入 ChatGPT，[OpenAI API](https://developers.openai.com/api/docs/quickstart) 仅精确匹配 `api.openai.com`，`platform.openai.com` 和 `child.api.openai.com` 保持未命中。
- Gmail 的 `gmail.` 和 `mail.google.` 收窄到 `gmail.com` 后缀和 `mail.google.com` 精确项。百度搜索仅匹配 `baidu.com` 和 `www.baidu.com`，`pan.baidu.com` 单独归入百度网盘，`map.baidu.com` 保持未命中。
- 识别库版本 2 精确匹配 `clients4.google.com` 和 `publicassets.cdn-apple.com`，分别计入 Google、Apple 通用服务。[Google 的网络要求](https://support.google.com/work/android/answer/10513641?hl=en)将前者列为共享后台端点。[Apple 的网络要求](https://support.apple.com/en-us/101555)列出同一 CDN 下的多种用途。保留精确主机名边界，不将整个 CDN 归到某一产品。
- Apple、Google 和 Microsoft 通用服务只覆盖表内的系统端点，例如连通性检测和 `mtalk.google.com`。细分服务独立计数，未登记的共享平台主机不兜底归给厂商。
- `mask.icloud.com`、`mask-h2.icloud.com`、`mask-api.icloud.com` 精确归入专用代理，其他 `icloud.com` 子域沿用 iCloud 后缀。服务命中只说明访问了对应端点，无法推断代理内部的应用。

<a id="service-v5"></a>

识别库 v5 沿用目录修订号 7。[新增回归用例](tests/dpi/cases/service-v5.cases)覆盖 14 个完整主机名和误匹配边界。

- [Microsoft 的诊断字段说明](https://learn.microsoft.com/en-us/microsoft-365-apps/privacy/required-diagnostic-data)将 `Data_Doc_IsMyMpc` 与个人 OneDrive 文件关联。[Graph SDK 上传示例](https://github.com/microsoftgraph/msgraph-sdk-java/issues/2026)给出了 `my.microsoftpersonalcontent.com`。仅该主机计入 OneDrive（`0x7018`），父域和其他子域不沿用此判定。
- [V2Fly 的 HTTPDNS 清单](https://github.com/v2fly/domain-list-community/blob/2c22408bf551d648cad456c14499ca7a508e8952/data/category-httpdns-cn#L47)列出 `dns.weixin.qq.com.cn`。访问该端点计入微信。对这个名字的普通 DNS 查询只增加应用意向计数，连接仍归入 DNS。
- [Windows 诊断](https://learn.microsoft.com/en-us/windows/configuration/configure-windows-diagnostic-data-in-your-organization)和[微软服务端点清单](https://learn.microsoft.com/en-gb/defender-endpoint/standard-device-connectivity-urls-commercial)涉及多款产品。`settings-win.data.microsoft.com` 和 `events.data.microsoft.com` 下的 `v10`、`v20`、`mobile`、`eu-mobile`、`self` 五个主机计入 Microsoft 通用服务，不扩大到整个后缀。
- [Google 账号与浏览器服务](https://support.google.com/chrome/a/answer/6334001?hl=en)的五个端点计入 Google 通用服务，保留 `www.googleapis.com` 和 `ssl.gstatic.com` 未命中。[Apple 证书状态服务](https://support.apple.com/en-us/101555)的 `ocsp2.apple.com` 计入 Apple 通用服务。这些命中无法区分调用服务的客户端。

<a id="service-v6"></a>

识别库 v6 沿用目录修订号 7。针对 TLS 日志中的 GitHub 服务主机名，新增
`avatars.githubusercontent.com`、`viewscreen.githubusercontent.com` 和
`collector.github.com` 三条精确规则，复用 GitHub（`0x700d`，协作类别 18）。
`copilot-proxy.githubusercontent.com` 保留 GitHub Copilot（`0x6008`）分类。
[回归用例](tests/dpi/cases/service-v6.cases)覆盖 TLS SNI、HTTP Host 规范化和未登记的相邻域名。

<a id="im-v7"></a>

识别库 v7 继续使用目录修订号 7。微信增加九个 `weixin.qq.com` 下的精确主机名，
分别为 `long`、`short`、`extshort` 以及它们带 `sh`、`sz` 前缀的形式。
实机可见 `szextshort.weixin.qq.com`，DNS 别名指向 `szshort.weixin.qq.com`。
第十个主机名为 [`cube.weixinbridge.com`](https://www.netify.ai/resources/hostnames/cube.weixinbridge.com)。
不扩大父域。DNS QNAME 命中仍只记查询意图。

在 Windows 上按本地端口关联进程，在路由器上核对相同连接的方向、长度和固定字段。
QQ 的三条 TCP 长连接有相同的心跳和业务帧结构，微信长连接可见 MMTLS 数据记录。
另有一条微信短连接使用 IP 字面量作为 Host，761 字节的 TCP 载荷中，HTTP 头占
256 字节，正文以 `19 f1 04` 开头。首条记录声明 161 字节，内层长度为 157 字节。
这些样本长度只用于复核。规则比较报文自身的长度字段，不绑定样本 IP、端口或总长。
以下规则只判断服务，不能据此确认进程、账号或消息类型。所有判断均在当前 TCP 段内完成。

- **QQ（`0x2003`，来源 23）**。保留原 UDP 规则。TCP 首部的总长度须等于当前载荷长度。
  [SSO 外层格式](https://github.com/LagrangeDev/Lagrange.Core/blob/5cb9e8ebeed44fbf456453b5de6692b70bebb19a/Lagrange.Core/Internal/Packets/Struct/ServicePacker.cs)区分请求和响应。
  仅接受 SSO 12 标志 1 的业务帧，请求跳过带长度的票据，响应无此字段。检查分隔字节、
  带长度的 5 至 10 位十进制字段和按 8 字节对齐的正文。跳过票据时必须留出分隔字节和长度字段。
  SSO 13 只匹配标志 0 的心跳，校验[内层头](https://github.com/LagrangeDev/Lagrange.Core/blob/5cb9e8ebeed44fbf456453b5de6692b70bebb19a/Lagrange.Core/Internal/Packets/Struct/SsoPacker.cs)、
  方向对应的标识占位、命令长度、`Heartbeat.Alive` 及固定尾部。分段或粘连不按完整帧识别。
- **微信（`0x2002`，来源 37）**。根据 [MMTLS 记录类型](https://citizenlab.ca/research/should-we-chat-too-security-analysis-of-wechats-mmtls-encryption-protocol/)
  和[短连接报文格式，附录 A](https://crysp.petsymposium.org/popets/2025/popets-2025-0163.pdf#page=15)，检查记录版本 `f1 04` 和大端长度。
  长连接握手 `16` 校验内外长度及方向对应的 Hello 类型，首条握手记录可跟随其他记录。
  数据记录 `17` 要求至少 32 字节且恰好占满当前 TCP 载荷。HTTP 请求必须有有效 Host，
  且仅在域名未命中时检查 `POST /mmtls/…` 和正文开头的 `19` 恢复握手。
  仅有普通 TLS 记录、路径或 User-Agent 均不匹配。

[合成用例](tests/dpi/cases/im-v7.cases)覆盖方向、长度、标识格式、普通 TLS、
HTTP Host 优先和共享域边界。只检查可见的协议字段，不解密、不保留账号或票据，
不增加 TCP 重组、连接状态或检测预算。已经结束检测的连接不会因换库重新判定。

<a id="service-v8"></a>

识别库 v8 对应目录修订号 8。[新增用例](tests/dpi/cases/service-v8.cases)
覆盖以下 13 条精确规则及其匹配边界。

- **Google 相册**（`0x702d`，云服务）覆盖 [Google Photos Library](https://developers.google.com/photos/library/reference/rest)
  和 [Picker](https://developers.google.com/photos/picker/reference/rest) 的
  `photoslibrary.googleapis.com`、`photospicker.googleapis.com`，以及
  [Netify 的相册端点清单](https://www.netify.ai/resources/applications/google-photos)
  中的 `photos.google.com`、`photos.googleapis.com`、`photosdata-pa.googleapis.com`、
  `photosfirstparty-pa.googleapis.com` 和 `photos.fife.usercontent.google.com`。
- **Google 通用服务**（`0x7006`）增加 `ap2.googleusercontent.com`、
  `www.gstatic.com` 和 `optimizationguide-pa.googleapis.com`。
  访问共享端点无法证明用户在使用相册。其父域和其他未列出的主机保持原分类。
- **Cloudflare Tunnel**（`0x702e`，VPN 与隧道）采用
  [Cloudflare 的 SNI 清单](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/tunnel-with-firewall/)
  和 [cloudflared 的协议配置](https://github.com/cloudflare/cloudflared/blob/master/connection/protocol.go)
  中的 `quic.cftunnel.com`、`h2.cftunnel.com` 与 `cftunnel.com`。
  不依赖固定 IP、端口或 ALPN 单独判断应用，不覆盖整个 `argotunnel.com`。

新主模块在原方向 UDP/7844 上复用 QUIC v1 Initial 解析，仅交给 DPI，
不扩大 URL 记录或 Host ACL 的范围。UDP/443 保持共享，TCP 继续沿用原有
TLS 入口。应用由主机名确定，DNS 查询仍只记录访问意图。单独换库无法使旧主模块
检查 UDP/7844，也无法追溯握手已结束的连接。参见[升级说明](README.md#dpi-library)。

<a id="service-v9"></a>

识别库 v9 对应目录修订号 9，新增 48 个应用和服务。新增的 115 条域名规则中，
99 条用于新 ID，16 条补充原有的 Apple 更新、GitHub、Google 通用服务、
Telegram、Signal、Steam 和网易游戏。[双栈用例](tests/dpi/cases/service-v9.cases)
覆盖每条新规则。所有匹配仍使用原有的域名入口，不要求安装 nDPI。

选取服务端点时参考 nDPI 的[主机名表](https://github.com/ntop/nDPI/blob/01c3c3919a693149ca44897f76083f9bbc6c761a/src/lib/ndpi_content_match.c.inc)、
[GitHub Actions](https://github.com/ntop/nDPI/blob/01c3c3919a693149ca44897f76083f9bbc6c761a/src/lib/inc_generated/ndpi_domains_github_actions_match.c.inc)
和 [GitHub Packages](https://github.com/ntop/nDPI/blob/01c3c3919a693149ca44897f76083f9bbc6c761a/src/lib/inc_generated/ndpi_domains_github_packages_match.c.inc)
清单。Natflow 独立分配 ID 和类别，按服务用途确定下列边界。

- **共享平台**。Amazon 购物只匹配 `amazon.com` 和 `www.amazon.com`，
  避免将 AWS 等子域归为购物。Google 地图只匹配 `maps.google.com` 和 `maps.gstatic.com`。
  Proton 在 `proton.me` 下分别匹配邮件、网盘、VPN 等专用主机，其他子域保持未知。
  [Threads](https://about.fb.com/news/2025/04/new-features-threads-web-experience/) 覆盖迁移前后的两个服务域。
- **GitHub**。[GitHub 官方端点表](https://docs.github.com/en/actions/reference/runners/self-hosted-runners)
  中的 `actions.githubusercontent.com` 及其子域用于 Actions。
  `pkg.github.com` 及其子域和精确的 `ghcr.io` 归入 Packages。
  发布附件也可以由普通客户端下载，`release-assets.githubusercontent.com`、
  `github-releases.githubusercontent.com` 和 `objects-origin.githubusercontent.com` 归入 GitHub。
  保留 Copilot 的规则，其他未登记的 `githubusercontent.com` 主机保持未知。
- **系统服务**。根据 [Apple 的用途说明](https://support.apple.com/en-us/101555)，
  `updates.cdn-apple.com` 计入 Apple 软件更新。根据 [Windows 端点清单](https://learn.microsoft.com/en-us/windows/privacy/manage-windows-11-endpoints)，
  `wns.windows.com` 及其子域计入 Windows 推送，无法从中确定接收通知的应用。
  `android.googleapis.com`、`chromesyncpasswords-pa.googleapis.com` 和
  `passwordsleakcheck-pa.googleapis.com` 仅计入 Google 通用服务。
- **远程访问和同步**。[AnyDesk](https://support.anydesk.com/firewall) 覆盖
  `net.anydesk.com` 专用域以及三个引导主机。[Syncthing 默认配置](https://github.com/syncthing/syncthing/blob/main/lib/config/config.go)
  中的发现查询和 IPv4、IPv6 注册主机与 `discovery.syncthing.net` 分别精确匹配。
  [Cloudflare 客户端](https://developers.cloudflare.com/cloudflare-one/traffic-controls/global-policies/)
  使用的 `cloudflareclient.com` 专用域归入 WARP。Tunnel 继续沿用 v8 规则。
  `cloudflare-ech.com` 是[共享外层名称](https://developers.cloudflare.com/ssl/edge-certificates/ech/)，
  不能据此确定内层站点。访问服务域名也不能证明用户启动了远程会话或隧道。

<a id="service-v10"></a>

识别库 v10 对应目录修订号 10。新增 24 个应用和服务，使用 49 条域名规则。
另外 16 条规则补充 Google、Microsoft、搜狗、iCloud、Twitch、LINE 和 Claude。
[双栈用例](tests/dpi/cases/service-v10.cases)逐条检查 65 个名称及其子域。

- 32 条规则取自 [nDPI 主机名表](https://github.com/ntop/nDPI/blob/01c3c3919a693149ca44897f76083f9bbc6c761a/src/lib/ndpi_content_match.c.inc)
  中的游戏、会议、媒体、Alexa、Waze、LINE 和 Claude 等服务。Natflow 将游戏加速服务
  LagoFast 和 GearUP Booster 归入游戏类别。访问这两个服务无法证明加速通道已经建立。
  ESPN 和 GearUP 在共享 CDN 上的端点只按完整名称匹配。
- 另 33 条规则结合观测到的主机名、厂商说明和公开域名清单选取。
  [滴滴](https://github.com/v2fly/domain-list-community/blob/master/data/didi)的四个专用域及
  `api.didi.cn` 包含静态资源与接口，命中不能证明用户下单。
  [腾讯](https://github.com/v2fly/domain-list-community/blob/master/data/tencent)和
  [联想](https://github.com/v2fly/domain-list-community/blob/master/data/lenovo)在 v10 仅收录具体主机。联想域名的后续调整见 [v15](#service-v15)。
  腾讯的共享资源和遥测不归入 QQ 或微信。
- 按 [Apple 网络清单](https://support.apple.com/en-us/101555)，
  `apple-relay.cloudflare.com`、`apple-relay.fastly-edge.com` 和 `cp4.cloudflare.com`
  精确归入 PCC。`guzzoni.apple.com` 用于 Siri 与听写。`icloud.com.cn` 和子域归入 iCloud。
  [Cloudflare NEL](https://developers.cloudflare.com/network-error-logging/)
  只收录 `a.nel.cloudflare.com`，不扩大到其他 Cloudflare 服务。
- [Intel 驱动助手](https://www.intel.com/content/www/us/en/support/topics/idsa-faq.html)
  和 [Ubuntu 联网检测](https://discourse.ubuntu.com/t/temporary-performance-degradation-on-connectivity-check-service/78990)
  各收录一个主机。[Chrome 使用的](https://support.google.com/chrome/a/answer/6334001?hl=en)
  `clients2.googleusercontent.com` 计入 Google 通用服务。其他未登记的
  `googleusercontent.com` 主机保持未知。

<a id="service-v11"></a>

识别库 v11 对应目录修订号 11。新增 93 个应用和服务，为 27 个原有应用补充端点。
485 条新规则中有 332 条精确匹配和 153 条后缀匹配。[双栈用例](tests/dpi/cases/service-v11.cases)
逐条覆盖新规则，另检查子域回落、相似名称和带端口的 HTTP Host。
保留原有 240 项的 ID、名称和类别。库接口版本和连接状态版本仍为 1。

选取规则时，先在 Natcap 服务器上按主机名汇总 URL Logger 记录，找出旧目录漏掉的常见服务。
只按有效主机名记录数回放。重复请求也计数，不能据此换算连接数、字节占比或独立用户数。
485 条新规则里有 99 个域名在 [nDPI 主机名表](https://github.com/ntop/nDPI/blob/01c3c3919a693149ca44897f76083f9bbc6c761a/src/lib/ndpi_content_match.c.inc)
或[同版本生成表](https://github.com/ntop/nDPI/tree/01c3c3919a693149ca44897f76083f9bbc6c761a/src/lib/inc_generated)
中有同名记录，仅列出父域的情况不计入。其余候选结合厂商资料、
[公开域名清单](https://github.com/v2fly/domain-list-community/tree/2c22408bf551d648cad456c14499ca7a508e8952/data)
和观测到的端点筛选。域名相同不要求两套分类器的类别或匹配范围相同。

- 京东从 5 个精确名称增至 65 个，覆盖移动接口、账号及[静态资源](https://opendoc.jd.com/jd-jssdk/v4/jm-jdshare.html)。
  `jd.com` 和 `360buyimg.com` 均不作整域后缀匹配，`cloud.jd.com` 和未确认的 `jra.jd.com` 保持未知。
  [京东物流](https://www.jdl.com/)、京东支付和[京东金融](https://jr.jd.com/)各有独立 ID。
- [微信支付商户接口](https://pay.wechatpay.cn/doc/v3/merchant/4013070347)的
  `api.mch.weixin.qq.com` 和 `api2.mch.weixin.qq.com` 精确匹配优先于 QQ。
  两者的子域和未单列的同级名称继续回落到 QQ。访问接口不能证明支付成功。
- 百度地图与百度搜索分开，地图 SDK 可能被其他应用调用。Cursor VM 与 Cursor 分开。
  TGalileo 仅匹配 `tgalileo.com` 和 `sg.tgalileo.com`，不据此推断调用方。
  Firebase、AppsFlyer 等 SDK 服务以及广告端点均单独归类。
- [Edge 服务](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-security-endpoints)
  与 Bing 分列。Bing 的静态资源访问不能证明用户发起搜索。
  OCSP 和 [CRL](https://letsencrypt.org/docs/lencr.org/) 只按具体主机名记录端点，无法判断证书状态。
  `www.google.com`、`www.googleapis.com`、`ssl.gstatic.com` 和共享 ECH 外层名称继续保留为未知。

<a id="service-v12"></a>

### 格力智能家居与邮件服务

识别库 v12 对应目录修订号 12。保留原有 333 项，新增 4 项和 17 条精确域名规则。
库 ABI 和连接状态版本均保持 1。

**格力智能家居**（`GREE_SMART_HOME`，`0x7074`，物联网）登记四个精确主机名，
包括 `grih.gree.com`、`dis.gree.com`、`mqtt300.gree.com`、`mqtt303.gree.com`。
DNS 命中只记意图，实际设备连接按当前 TCP 原方向报文独立识别。

- 发现阶段在 TCP/1812 检查不超过 96 字节的紧凑请求，首项为 `"t":"dis"`，
  第三项为 `"mac"`，前后两项均需具备键和值。只检查紧凑报文结构，不进行通用 JSON 解析。
- [MQTT 3.1](https://public.dhe.ibm.com/software/dw/webservices/ws-mqtt/mqtt-v3r1.html)
  使用 `MQIsdp` 与级别 3。通用 MQTT 解析成功后，在 TCP/1882 上进一步检查
  单字节 Remaining Length、标志 `0xc2`、40 秒 Keep Alive 和 12 字节 Client ID。
  其他有效 CONNECT 仍按 MQTT 统计。无需读取用户名或密码。
- 两条路径的标识都必须恰好是 12 个十六进制字符，前 6 位匹配
  [IEEE MA-L 登记表](https://standards-oui.ieee.org/oui/oui.csv)中格力电器的
  6 个前缀之一。只比较报文中的字段，不保留设备地址。命中表示符合已验证的
  格力智能家居通信特征，不能推断设备型号、运行状态或身份真实性。
- [双栈用例](tests/dpi/cases/gree.cases)使用合成标识，覆盖其他厂商、端口、
  方向、协议名与级别错配、截断和域名边界。

**邮件服务**按下表登记 13 个精确主机名。只凭连接访问的服务无法判断是哪款客户端发起。

| 应用 | 主机名 |
| --- | --- |
| `FOXMAIL`（`0x201e`） | `www.foxmail.com`、`service.foxmail.com`、`datacollect.foxmail.com.cn` |
| `QQ_MAIL`（沿用 `0x2014`） | `pop.qq.com`、`wx.mail.qq.com`、`i.mail.qq.com`、`iwx.mail.qq.com`、`oss.mail.qq.com` |
| `TENCENT_EXMAIL`（`0x2020`） | `exmail.qq.com`、`pop.exmail.qq.com`、`ex.exmail.qq.com`、`i.exmail.qq.com`、`ftn.exmail.qq.com` |

[POP3S](https://www.rfc-editor.org/rfc/rfc8314.html#section-3.1)（`0x201f`）表示推断的加密收信服务。
在 TCP/995 的原方向 ClientHello 没有命中已知邮箱时，以新增机器 4 等待回复方向的 ServerHello。
两条记录分别在单包的前 512 字节内通过结构检查后才提交 POP3S，证据方向为回复。
扩展区总长度和各扩展的声明长度都必须符合记录边界。
该规则不核实加密后的应用内容，使用相同端口的其他 TLS 服务也可能符合。
[邮件用例](tests/dpi/cases/mail-v12.cases)覆盖具体服务优先、方向、单边握手和长度异常。

**Telegram 地址段提示**由[用户态工具](README.md#dpi-hint)对未知连接生成。
不占用内核目录编号，也不修改既有 Telegram 域名规则和统计。

<a id="service-v13"></a>

### vivo 服务补充规则

识别库 v13 沿用目录修订号 12。根据网关主机名日志补充 25 条精确匹配，
其中 `smartsms.vivo.com.cn`、`vnote.vivo.com.cn` 等 24 个主机名归入
`VIVO_SERVICES`（`0x7049`），覆盖系统和 SDK 服务。
`appstoreort-stsdk.vivo.com.cn` 按主机名归入 `VIVO_APP_STORE`（`0x704a`）。
该分类只能指示访问的服务。后台请求和 SDK 调用无法证明用户打开或下载了应用。

`vivo.com` 和 `vivo.com.cn` 保持未登记，不对整个域名后缀归类。
[合成 TLS 用例](tests/dpi/cases/service-v13.cases)覆盖全部新增主机名、大小写规范化、
未登记的同级名称、多一级子域和相似名称。目录和包处理状态均无变化。

<a id="service-v14"></a>

### 云存储与设备服务

识别库 v14 将目录修订号升至 13，保留原有 337 项，新增两个服务 ID。
四条规则都要求完整主机名匹配。

| 主机名 | 应用 ID | 目录名称 | 类别 |
| --- | --- | --- | --- |
| `storage.googleapis.com` | `0x7075` | `GOOGLE_CLOUD_STORAGE` | 云服务（16） |
| `ai-remote.tenda.com.cn` | `0x7076` | `TENDA_SERVICES` | 基础设施（1） |
| `cl2-cn.apple.com` | `0x700b` | `APPLE_SERVICES` | 基础设施（1） |
| `str-vcode-tracker-fenghuang-prd-bj.vivo.com.cn` | `0x7049` | `VIVO_SERVICES` | 基础设施（1） |

[Google Cloud Storage 请求端点](https://docs.cloud.google.com/storage/docs/request-endpoints)可由多个客户端使用。
访问该端点只能确认所访问的服务，无法据此判定发起请求的应用、存储桶或文件。
存储桶子域、`www.googleapis.com` 和其他未登记主机保留原有分类。
Apple、腾达和 vivo 也只归属到厂商服务。域名本身不能证明执行了定位、远程控制或设备更新。
[合成用例](tests/dpi/cases/service-v14.cases)覆盖 TLS 精确主机名和相似名称、HTTP Host 规范化以及 DNS 查询意图。

<a id="service-v15"></a>

### 联想、招商银行与软件服务

识别库 v15 对应目录修订号 14。保留原有 339 项，新增四个服务 ID。
后缀规则覆盖主域和以点分隔的子域。精确规则只匹配表中列出的主机名。

| 匹配范围 | 主机名或域名 | 应用 ID | 目录名称 | 类别 |
| --- | --- | --- | --- | --- |
| 后缀 | `lenovomm.cn`、`lenovomm.com` | `0x7044` | `LENOVO_SERVICES` | 基础设施（1） |
| 精确 | `download.lenovo.com`、`sentry-lb.lenovo.com.cn` | `0x7044` | `LENOVO_SERVICES` | 基础设施（1） |
| 后缀 | `cmbchina.com`、`cmbimg.com` | `0x8007` | `CHINA_MERCHANTS_BANK` | 支付（19） |
| 精确 | `sur.telemetry.intel.com`、`cache.api.intel.com` | `0x7077` | `INTEL_SERVICES` | 基础设施（1） |
| 精确 | `browserplat.vivo.com.cn` | `0x7078` | `VIVO_BROWSER` | 基础设施（1） |
| 精确 | `releases.openai.com` | `0x7079` | `OPENAI_RELEASES` | 软件分发（17） |

- [联想的两个专用域](https://www.netify.ai/resources/applications/lenovo)覆盖下载、图片和接口服务。
  两条后缀规则替代原来的四条精确项，保留原 ID。`store-wx-apk7.lenovomm.cn` 只表示访问联想服务，无法推断下载的应用。
- [招商银行域名清单](https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/cmb)中只选取网关样本出现的两个域。
  `r.cc.cmbimg.com` 和 `bill.cdcc.cmbchina.com` 都归入银行服务。该分类不表示发生了支付或转账。
- [Intel 遥测](https://www.netify.ai/resources/hostnames/sur.telemetry.intel.com)与驱动助手 `dsadata.intel.com` 分开统计。
  [vivo 浏览器服务端点](https://www.netify.ai/resources/hostnames/browserplat.vivo.com.cn)无法证明浏览器正在前台运行。
  [OpenAI 软件下载](https://github.com/openai/codex#readme)与 `api.openai.com`、`chatgpt.com` 分开统计。
- [双栈用例](tests/dpi/cases/service-v15.cases)覆盖主域、子域、相似名称、HTTP Host 规范化及 DNS 查询。
  DNS 查询只增加意图计数，连接仍归入 DNS。域名规则不根据目标 IP 扩展到其他连接。

<a id="service-v16"></a>

### 下载与资源服务、证券服务和加密邮件

识别库 v16 对应目录修订号 15。保留原有 343 项及类别，新增五个应用 ID。
下表列出 13 条精确规则和一条后缀规则。只有最后一行使用双向报文特征。

| 匹配范围 | 证据 | 应用 ID | 目录名称 | 类别 |
| --- | --- | --- | --- | --- |
| 后缀 | `gvt1.com` | `0x707a` | `GOOGLE_DOWNLOADS` | 软件分发（17） |
| 精确 | `cl4-cn.apple.com` | `0x700b` | `APPLE_SERVICES` | 基础设施（1） |
| 精确 | `c.zhangle.com`、`m.zhangle.com`、`geetest.htsc.com` | `0x8008` | `HUATAI_SECURITIES` | 支付（19） |
| 精确 | `work.weixin.qq.com`、`i.work.weixin.qq.com`、`open.work.weixin.qq.com`、`oss.work.weixin.qq.com`、`wework.qpic.cn` | `0x2022` | `WECOM` | 通信（12） |
| 精确 | `gw.alipayobjects.com`、`appstoreisvpic.alipayobjects.com` | `0x707b` | `ALIPAY_RESOURCES` | 基础设施（1） |
| 精确 | `imap.qq.com` | `0x2014` | `QQ_MAIL` | 邮件（7） |
| 精确 | `imap.exmail.qq.com` | `0x2020` | `TENCENT_EXMAIL` | 邮件（7） |
| 握手 | TCP/993，原方向 ClientHello 后收到回复方向 ServerHello | `0x2021` | `IMAPS` | 邮件（7） |

- [Android 的网络要求](https://support.google.com/work/android/answer/10513641?hl=en)与 [Chrome 更新说明](https://support.google.com/chrome/a/answer/6334001?hl=en)都列出 `gvt1.com` 下的下载端点。命中后只归为 Google 下载，保留 Google Play 等具体服务的既有规则。
- [华泰证券](https://www.htsc.com/what-we-do/wealth-management)和[涨乐财富通](https://m.zhangle.com/views/info-live/zlxx.htm)沿用金融类服务所在的类别 19。命中表示访问服务端点，无法判定交易行为。
- [支付宝静态资源](https://www.netify.ai/resources/hostnames/gw.alipayobjects.com)独立于 `ALIPAY`。企业微信主机精确命中优先于 `qq.com`。`mmbiz.qpic.cn` 仍归微信，未登记的 `qpic.cn` 子域保持未命中。不得按目的 IP 推断同地址上的其他连接。
- [IMAPS](https://www.rfc-editor.org/rfc/rfc8314.html#section-3.2) 与 POP3S 复用机器 4 的等待状态 1。用连接原始目的端口区分两者。两个 Hello 各自必须在单包前 512 字节内通过完整记录和扩展边界检查。仅凭端口、单向握手或加密数据不能提交。握手只能推断服务，无法证明具体客户端或加密后的命令内容。
- [域名用例](tests/dpi/cases/service-v16.cases)检查标签边界、共享主机、HTTP Host 和 DNS 查询。[邮件用例](tests/dpi/cases/mail-v16.cases)检查双向顺序和长度，确保 QQ 邮箱、腾讯企业邮箱、iCloud 邮件的 SNI 命中优先于 IMAPS。

<a id="apps-v17"></a>

### 热门 App 与腾讯系媒体流量

v17 的目录修订号为 16。增加 5 个 App，补充 3 个已有 App 的端点，共 18 个精确主机名、6 个后缀。后缀匹配主域及以点分隔的子域。匹配域名只说明访问了相应服务，无法区分原生 App、网页或内嵌组件。

| 应用 | 目录名称与 ID | 类别 | 后缀 | 精确主机名 |
| --- | --- | --- | --- | --- |
| [今日头条](https://www.toutiao.com/about/) | `TOUTIAO` · `0xa001` | 资讯阅读（22） | `toutiao.com`、[`toutiaoapi.com`](https://www.netify.ai/resources/domains/toutiaoapi.com) | 无 |
| [番茄小说](https://fanqienovel.com/) | `FANQIE_NOVEL` · `0xa002` | 资讯阅读（22） | `fanqienovel.com` | 无 |
| [红果短剧](https://hongguoduanju.com/) | `HONGGUO_DRAMA` · `0x102f` | 流媒体（11） | `hongguoduanju.com` | [`novelquickapp.com`](https://hongguoduanju.com/community/post/7712076266052272665) |
| [剪映](https://www.capcut.cn/mobile_portal) | `JIANYING` · `0x707c` | 工具（23） | `capcut.cn` | 无 |
| [微信输入法](https://apps.apple.com/cn/app/id1618175312) | `WETYPE` · `0x707d` | 工具（23） | 无 | `wetype.weixin.qq.com` |

- 短剧和阅读应用可能共享接口。当前保留 `fqnovel.com`、`fqnovelvod.com`、`snssdk.com`、`byteimg.com` 等域名的原有判定。剪映的国内域名不扩展到 `capcut.com` 或 `jianying.com`，避免把其他产品一并归入剪映。
- 腾讯视频沿用 `0x1004`。按[长视频端点资料](https://patents.google.com/patent/CN112203136B/zh)精确匹配 `ltsbsy.qq.com`、`ltscsy.qq.com`、`ltssjy.qq.com`、`ltsws.qq.com`。在[视频服务域名](https://github.com/blackmatrix7/ios_rule_script/blob/master/rule/Clash/TencentVideo/TencentVideo.list)中只补 `vv.video.qq.com`、`vv6.video.qq.com`、`v.streaming.qq.com`。`finder.video.qq.com` 计入微信（`0x2002`），其余未登记的 `video.qq.com` 子域沿用旧规则。
- 腾讯视频的封面与资源只补 `vcover-vt-pic.puui.qpic.cn`、`vcover-hz-pic.puui.qpic.cn`、`vpic-cover.puui.qpic.cn`、`tv.puui.qpic.cn`。仅有封面流量不能推断实际播放时长。微信、企业微信与未登记的 `qpic.cn` 主机维持原分类。
- [QQ 音乐](https://docs.rs/crate/uta/latest/source/docs/qq-protocol.md)沿用 `0x100a`。`stream.qqmusic.qq.com` 按标签边界匹配。`c.y.qq.com`、`c6.y.qq.com`、`i.y.qq.com`、`m.y.qq.com` 只做精确匹配。

[双栈回归](tests/dpi/cases/apps-v17.cases)覆盖每个新增主机与后缀、相似名称、共享服务、HTTP Host 规范化和 DNS 查询。评估实际收益时分开记录原先未知的连接和原先已归入其他应用的连接，后者只改变应用间的流量分布。

<a id="games-v18"></a>

### 热门游戏的服务和报文特征

v18 在游戏类别（21）增加 16 款游戏，目录修订号升至 17。已有的使命召唤手游（`COD_MOBILE`，`0x3016`）补充 [`codm.qq.com`](https://codm.qq.com/)。共新增 38 个精确主机名、6 个后缀。游戏域名可以来自客户端、更新器、网页或内嵌组件。单凭域名命中无法证明正在对局，登录连接的结果也不会传播到同一设备的其他连接。

| 游戏 | 目录名称与 ID | 标签边界后缀 | 精确主机名 |
| --- | --- | --- | --- |
| [王者荣耀](https://pvp.qq.com/) | `HONOR_OF_KINGS` · `0x3020` | `honorofkings.com` | `pvp.qq.com` |
| [和平精英](https://gp.qq.com/) | `GAME_FOR_PEACE` · `0x3021` | 无 | `gp.qq.com` |
| [三角洲行动](https://df.qq.com/) | `DELTA_FORCE` · `0x3022` | `playdeltaforce.com` | `df.qq.com` |
| [原神](https://ys.mihoyo.com/) | `GENSHIN_IMPACT` · `0x3023` | `yuanshen.com` | `ys.mihoyo.com`、`genshin.hoyoverse.com`、`hk4e-api.mihoyo.com`、`hk4e-sdk.mihoyo.com`、`hk4e-sdk-os.hoyoverse.com` |
| [英雄联盟手游](https://lolm.qq.com/) | `LOL_WILD_RIFT` · `0x3024` | 无 | `lolm.qq.com`、`wildrift.leagueoflegends.com` |
| [穿越火线](https://cfm.qq.com/) | `CROSSFIRE` · `0x3025` | 无 | `cf.qq.com`、`cfm.qq.com` |
| [崩坏：星穹铁道](https://sr.mihoyo.com/) | `HONKAI_STAR_RAIL` · `0x3026` | 无 | `sr.mihoyo.com`、`hsr.hoyoverse.com`、`hkrpg-api.mihoyo.com`、`hkrpg-sdk.mihoyo.com`、`hkrpg-sdk-os.hoyoverse.com` |
| [绝区零](https://zzz.mihoyo.com/) | `ZENLESS_ZONE_ZERO` · `0x3027` | 无 | `zzz.mihoyo.com`、`zenless.hoyoverse.com`、`nap-sdk.mihoyo.com`、`nap-sdk-os.hoyoverse.com` |
| [第五人格](https://id5.163.com/) | `IDENTITY_V` · `0x3028` | 无 | `id5.163.com`、`h55.update.netease.com`、`h55.proxima.nie.netease.com` |
| [光·遇](https://sky.163.com/) | `SKY_CHILDREN_OF_LIGHT` · `0x3029` | 无 | `sky.163.com`、`ma75.update.netease.com`、`ma75.proxima.nie.netease.com` |
| [蛋仔派对](https://party.163.com/) | `EGGY_PARTY` · `0x302a` | 无 | `party.163.com` |
| [我的世界](https://mc.163.com/) | `MINECRAFT` · `0x302b` | `minecraft.net`、`minecraftservices.com` | `mc.163.com`、`g79mclobt.nie.netease.com` |
| [PUBG Mobile](https://www.pubgmobile.com/) | `PUBG_MOBILE` · `0x302c` | `pubgmobile.com` | 无 |
| [QQ 飞车](https://speedm.qq.com/) | `QQ_SPEED` · `0x302d` | 无 | `speed.qq.com`、`speedm.qq.com` |
| [欢乐斗地主](https://hlddz.qq.com/) | `HUANLE_DOUDIZHU` · `0x302e` | 无 | `huanle.qq.com`、`hlddz.qq.com` |
| [梦幻西游](https://my.163.com/) | `FANTASY_WESTWARD_JOURNEY` · `0x302f` | 无 | `my.163.com`、`xyq.163.com`、`g18.proxima.nie.netease.com` |

共享域下仅登记游戏专用主机。米哈游的 `hk4e`、`hkrpg`、`nap` 对应关系参考 [UIGF 游戏标识](https://uigf.org/zh/mihoyo-api-collection/other/id.html)及[游戏服务域名资料](https://github.com/Jayconius/Pi-Hole-Gaming-Lists/blob/main/Gaming-Gacha-Whitelist.txt)。网易的项目代号参考 [OpenAppFilter 公开规则](https://github.com/destan19/OpenAppFilter/blob/4f4ddfaf40c59be1ee4bf7227ee4942aa5364c09/open-app-filter/files/feature.cfg)，只取特定主机。未登记的共享主机沿用原有分类。穿越火线、QQ 飞车、梦幻西游按游戏合并端游和手游。和平精英与 [PUBG Mobile](https://www.pubgmobile.com/) 分开统计。

#### 没有可见域名时的补充识别

复用载荷来源 37，不增加每连接存储或拉取长度。以下请求均指 conntrack 原方向且整段载荷可见，端口均取原始目的端口。长度单位为字节。报文分段或合并、产品改版及非典型端口均可能导致漏识别。

| 目标 | 判定依据 | 验证范围 |
| --- | --- | --- |
| 王者荣耀、英雄联盟手游、QQ 飞车、欢乐斗地主 | TCP 至少 8 字节，前四字节与端口成对匹配。依次为 `3366000a` 配 6000 至 9000、`3366000b` 配 10001 或 11001、`33660008` 配 10000、`4366aa00` 配 12000 | 参考 [OpenAppFilter](https://github.com/destan19/OpenAppFilter/blob/4f4ddfaf40c59be1ee4bf7227ee4942aa5364c09/open-app-filter/files/feature.cfg) 的启发式规则。已做合成正反例。`3366000b` 也出现在其他游戏中，8888 和 65010 不按该前缀归入英雄联盟手游 |
| [原神](https://github.com/ntop/nDPI/blob/54c31922798f75ef3460ddb5a338de0e73d61c26/src/lib/protocols/genshin_impact.c) | TCP 长 42，核对首字节、内嵌长度、指令、保留字段与 `4da6` 标记。UDP 仅在 22101、22102 检查 20 字节握手的头部、保留字段和尾部，跳过变化的会话字段 | 公开样本覆盖 TCP 与 UDP，未把相似端口归入原神 |
| [英雄联盟手游](https://github.com/ntop/nDPI/blob/54c31922798f75ef3460ddb5a338de0e73d61c26/src/lib/protocols/lol_wild_rift.c) | UDP 长 22，检查头、尾及尾标前的长度字段。另一种握手要求 15004 或 15007 上长 69 的 `04000000` 请求和长 359 的 `10000000` 回复 | 两种 UDP 形态都有公开样本。第二种在回复方向命中，仅检查回复前四字节 |
| [穿越火线](https://github.com/ntop/nDPI/blob/54c31922798f75ef3460ddb5a338de0e73d61c26/src/lib/protocols/crossfire.c) | TCP 长度大于 100，核对起止字节及登录帧类型。UDP 同时检查 `c7d91999`、9 或 35 字节长度以及对应操作码 | TCP 登录帧、两种 UDP 报文均有公开样本。TCP 尾字节不可见时跳过 |
| [网易游戏](https://github.com/ntop/nDPI/blob/54c31922798f75ef3460ddb5a338de0e73d61c26/src/lib/protocols/netease_games.c) | UDP 长 12，同时核对首字节、`d001` 和尾部 `00010101` | 仅识别该类请求，沿用 `NETEASE_GAMES`（`0x300a`），无法区分具体产品 |

英雄联盟手游 69 字节请求只在未认领状态设置 bit 8，保留其他协议候选。STUN 等候选仍可先提交。回滚 v17 时旧库按低八位继续检测，会忽略这条请求线索。[双栈测试](tests/dpi/cases/games-v18.cases)覆盖端口边界、相似帧、反向、截断、双包顺序与 STUN 回退。

离线复核使用 [nDPI 样本集](https://github.com/ntop/nDPI/tree/54c31922798f75ef3460ddb5a338de0e73d61c26/tests/cfgs/default/pcap)，对比 v17 与 v18 的 `match_packet`。以首包为原方向，每方向至多取四个有载荷的 TCP 或 UDP 包。在 582 个可解析文件、6816 条连接中，新增命中来自 `genshin-impact` 的 6 条、`lol_wild_rift_udp` 的 5 条、`crossfire` 的 3 条及 `netease_games` 的 1 条。这个对照只验证样本内的载荷分类，无法估算现网识别率。

<a id="wechat-v19"></a>

### 微信媒体、网页服务和通话中继

v19 解决两类漏判。微信服务使用腾讯共享域名时，已有的 `qq.com` 后缀会将部分连接归到 QQ，其他域名可能完全未命中。通话中继直接使用 UDP 地址，路由器无法依靠主机名判断。前者补充精确主机名，后者识别连接早期的中继登记包。继续使用微信 `0x2002`、企业微信 `0x2022` 和类别 12，目录修订仍为 17。

#### 从客户端源码到路由器可见信息

分析基于 [agent-wechat 固定版本](https://github.com/thisnick/agent-wechat/tree/06ecc2f2def6cee634e3f5df248ac4eb4d7bfb31) 的 Rust 客户端。这是第三方实现，不能推定所有官方客户端使用同一传输方式。仅采用路由器可见的外层特征。

| 服务 | 证据与传输方式 | v19 处理 |
| --- | --- | --- |
| 朋友圈媒体 | [TLS 传输](https://github.com/thisnick/agent-wechat/blob/06ecc2f2def6cee634e3f5df248ac4eb4d7bfb31/packages/native-client-rust/crates/wechat-protocol/src/sns_link.rs#L1-L29)中，上传 SNI 为 `sni.wxapp.tc.qq.com`，下载为 `wxapp.tc.qq.com`。媒体请求中的地址可能与连接目标不同 | 两个名字均由 QQ 改归微信。TLS 内的帧标记和请求路径不参与匹配 |
| 视频与缩略图 | [下载器](https://github.com/thisnick/agent-wechat/blob/06ecc2f2def6cee634e3f5df248ac4eb4d7bfb31/packages/native-client-rust/crates/wechat-protocol/src/sns_download.rs#L1-L73)列出 36 个允许的视频主机名。优先连接 CDN 路由，部分情况下直接访问原地址。[视频号播放器](https://github.com/thisnick/agent-wechat/blob/06ecc2f2def6cee634e3f5df248ac4eb4d7bfb31/packages/native-client-rust/crates/wechat-protocol/src/channels_video.rs#L19-L24)还会改写旧地址 | 其中 3 个已有覆盖，补充 33 个精确主机名，含上一行的下载 SNI。只在实际看到相应主机名时生效 |
| 视频号、网页与通知 | [视频号页面](https://github.com/thisnick/agent-wechat/blob/06ecc2f2def6cee634e3f5df248ac4eb4d7bfb31/packages/native-client-rust/crates/wechat-protocol/src/channels.rs#L29)、[网页授权](https://github.com/thisnick/agent-wechat/blob/06ecc2f2def6cee634e3f5df248ac4eb4d7bfb31/packages/native-client-rust/crates/wechat-protocol/src/webview_a8key.rs#L37-L48)、[升级提示](https://github.com/thisnick/agent-wechat/blob/06ecc2f2def6cee634e3f5df248ac4eb4d7bfb31/packages/native-client-rust/crates/wechat-protocol/src/moments_post_cards.rs#L23-L25)和[拦截通知](https://github.com/thisnick/agent-wechat/blob/06ecc2f2def6cee634e3f5df248ac4eb4d7bfb31/packages/native-client-rust/crates/wechat-core/src/article.rs#L26-L27)给出特定页面主机 | 新增 `channels.weixin.qq.com`、`open.weixin.qq.com`、`mp.weixinbridge.com`、`support.weixin.qq.com`、`weixin110.qq.com` |
| 区域接入 | [重定向测试](https://github.com/thisnick/agent-wechat/blob/06ecc2f2def6cee634e3f5df248ac4eb4d7bfb31/packages/native-client-rust/crates/wechat-protocol/src/prelogin_tests.rs#L320-L354)和[公开域名记录](https://www.fdeer.com/4817.html)包含一对接入主机 | 仅补充 `mllong.weixin.qq.com`、`mlshort.weixin.qq.com`。未看到主机名时仍依赖已有 MMTLS 特征 |
| 网页资源 | [微信 JS-SDK 文档示例](https://developer.cloud.tencent.com/article/1050952)使用 `res.wx.qq.com`，[nDPI 微信样本](https://github.com/ntop/nDPI/blob/54c31922798f75ef3460ddb5a338de0e73d61c26/tests/cfgs/default/pcap/wechat.pcap)中也有该 SNI | 单独归入微信。其他网站也能加载微信网页资源 |
| 企业微信文件 | [跨应用媒体下载器](https://github.com/thisnick/agent-wechat/blob/06ecc2f2def6cee634e3f5df248ac4eb4d7bfb31/packages/native-client-rust/crates/wechat-protocol/src/tp_media.rs#L20-L21)将 `wwfile.work.weixin.qq.com` 列为企业微信端点 | 归入企业微信，即使下载操作由个人微信发起 |

用 v18、v19 对 43 个新增主机名逐条查表，24 个从 QQ 改归微信，18 个从未命中改归微信，1 个从 QQ 改归企业微信。v18 原有 1288 个规则主机名的查表结果全部保留。精确项优先于后缀，不扩大 `weixin.qq.com`、`tc.qq.com`、`video.qq.com` 或 `qq.com.cn` 的匹配范围。DNS 查询仅表示查询意图。域名命中只能归属到服务，无法证明进程身份、具体操作或用户是否正在通话。

[长连接](https://github.com/thisnick/agent-wechat/blob/06ecc2f2def6cee634e3f5df248ac4eb4d7bfb31/packages/native-client-rust/crates/wechat-protocol/src/mmtls.rs#L385-L400)和[短连接](https://github.com/thisnick/agent-wechat/blob/06ecc2f2def6cee634e3f5df248ac4eb4d7bfb31/packages/native-client-rust/crates/wechat-protocol/src/mmtls_short.rs#L53-L76)的可见结构与 [v7](#im-v7) 已有规则吻合。沿用已有 TCP 判据，不凭 `/mmtls/` 路径、端口、共享 IP 或 User-Agent 单独判定。连接间不传播识别结果。

#### UDP 中继登记

[客户端登记封装](https://github.com/thisnick/agent-wechat/blob/06ecc2f2def6cee634e3f5df248ac4eb4d7bfb31/packages/native-client-rust/crates/wechat-protocol/src/calls/relay.rs#L365-L394)在外层携带固定头和两处正文长度。[外帧](https://github.com/thisnick/agent-wechat/blob/06ecc2f2def6cee634e3f5df248ac4eb4d7bfb31/packages/native-client-rust/crates/wechat-protocol/src/calls/relay.rs#L812-L833)含标记 `0xd5` 和网络字节序的 CRC32。[业务类型](https://github.com/thisnick/agent-wechat/blob/06ecc2f2def6cee634e3f5df248ac4eb4d7bfb31/packages/native-client-rust/crates/wechat-protocol/src/calls/relay.rs#L214-L230)取 0 或 10。检测仅在 DPI 原有包数预算内进行。

1. 只对原方向、载荷完整可见、首字节为 `0xd5` 的 UDP 包检查登记结构。普通 UDP 当前可匹配的载荷区间为 91 至 299 字节。
2. 检查头部长度 24 至 43 字节、公共头中的命令 2 和版本 3。有界跳过一个 32 位变长整数，核对业务类型和后续字段标记。
3. 两个长度字段必须一致，正文至少 56 字节、按 8 字节对齐且刚好填满剩余数据。只在这些检查通过后校验外层 CRC32。命中提交来源 37，不解析正文，不保留通话标识，不新增连接状态。

`CONFIG_CRC32=y` 时，普通 UDP 在原有 121 至 299 字节完整读取范围之外，还需完整读取 97 至 120 字节的载荷。此前 105 字节的有效样本只准备了前 96 字节，无法校验整包。超过 299 字节时仍最多取 96 字节，DNS 候选另有上限。非内建 CRC32 时跳过登记识别并使用原有读取范围，主机名和 MMTLS 规则照常工作。错过登记包、只观察到后续媒体包或连接已结束检测时，不能依靠本特征补判。

#### 对照与限制

[106 个双栈用例](tests/dpi/cases/wechat-v19.cases)含 70 个主机名用例和 36 个 UDP 用例。登记包使用合成外层和占位正文，覆盖两类业务、单字节及双字节长度、读取边界、反向包、截断、尾随数据和校验错误。10 个正例命中，26 个反例均未命中。

在上述 nDPI 样本集上，以每条连接首包为原方向，每方向最多取 4 个有载荷的包。单独回放 `match_packet` 时，582 个文件的 6816 条连接分类均与 v18 一致。再用 natflow 的 ClientHello 解析器提取原方向可见 SNI，740 条连接中只有 `wechat.pcap` 的 `res.wx.qq.com` 从 QQ 改归微信，原有 26 条 `web.wechat.com` 仍归微信。这批公开样本无法验证真实通话中继的命中率，仍需用新建通话复核。

### 域名匹配边界

域名匹配不采用宽泛的子串规则，共享 CDN 只允许完整 hostname
exact，不把父域名整体归类。YouTube 的 `youtu.be` 也只做 exact。Netflix Open
Connect 与 Telegram 官方 FAQ 是原首批域名选择的官方依据：

- <https://openconnect.netflix.com/Open-Connect-Overview.pdf>
- <https://telegram.org/faq>

### 5.2 域名 matcher

HTTP Host、TLS SNI、QUIC SNI 和 DNS QNAME 共用同一规范化和静态域名分类器，
但事件必须保留 feature source。优先级固定为：

```text
exact
  > longest label-boundary suffix
  > shorter label-boundary suffix
  > protocol fallback
```

suffix 必须检查 DNS label 边界。例如 `badgooglevideo.com` 不得命中
`googlevideo.com`。

表中 785 条精确项排在 546 条后缀项之前，后缀项按长度降序排列。识别库加载时
校验名称、顺序、重复项和应用引用，要求后缀至少包含两个标签。这样可命中的规则
与查询主机名必定共享末两个标签，单标签主机名仅参与精确匹配。

同一父域下的精确主机可能很多。例如 47 个 `jd.com` 相关规则按末两段选桶时始终在同一条链上。
识别库在注册前为精确和后缀规则各建一个 1024 桶的索引。

1. 用完整主机名选精确桶，比较长度和全部字节，命中立即返回。
2. 未命中时才从右向左定位末两个标签，选取一个后缀桶。逆序头插保证桶内长后缀在前。
   逐条校验长度、点分隔边界和完整后缀。例如 `a.v.qq.com` 优先匹配 `v.qq.com`。
3. 两个桶都没有命中时返回 0，后续仍由原有协议识别流程判断。

两类键都用 `memcpy` 分别读取首尾各 4 字节，按本机字节序取 u32。
用 `hash_32(first + 31 * last + len, 10)` 选桶，不足 4 字节只用长度。
首尾取样可以重叠，未对齐输入无需结尾 NUL。相同长度、相同首尾的不同主机必然碰撞，
仍需逐字节确认规则。加载时用相同查找函数拒绝已经存在的同名规则，允许较短的父域后缀。

桶头和链中的下标从 1 开始，0 表示结束。主机名上限 253 字节，长度和类型各用 1 字节，
链中下一项用 2 字节，规则结构在 32 位和 64 位上仍分别占 12 和 16 字节。
两个桶头表共 4096 字节，取消单独的下一项数组。初始化后索引随库只读，不增加连接状态。
[域名回归](tests/test-dpi-domain.py)对照线性查找，并强制哈希碰撞验证优先级与重复项检查。

DNS QNAME 只给 DNS flow 或“查询意图”分类，不能把该结果当作另一个连接的证据。

## 6. Dispatcher 和手写状态机

### 6.1 两阶段调度

Discovery 阶段先确定连接允许的机器类别，再用当前包的特征筛选解析分支。

```text
L4 + logical server port + saved mask -> candidate machine classes
direction + inspect length + prefix -> parsers for this packet
```

一次预筛只决定本包要运行的解析器。例如一段二进制数据后仍可能收到 HTTP 请求，
反方向也可能先发回 SIP 响应。只有原方向 TCP 以 3 到 8 个大写字母和空格开头，
且能容纳最短带 Host 请求时，才进入 HTTP 解析。仍须校验完整请求头。
原生文本协议识别保留数字和小写字母开头的 IMAP 标签。SIP 和 RTSP 的请求版本
必须紧贴第一行的 CRLF，因此可以在遍历方法前先检查行尾。
见[分发回归](tests/dpi/cases/dispatch.cases)。

Claimed 阶段由一个机器接管。

```text
machine_id + state_id + new feature
  -> next state / terminal / excluded / limit
```

禁止 `for each app`。允许遍历一个很小且编译期有上限的候选机器数组；候选选定后
必须只调用对应机器。

### 6.2 C 代码形态

```c
static struct natflow_dpi_result
natflow_dpi_tls_app_step(struct natflow_dpi_flow *flow,
			 const struct natflow_dpi_feature *feature)
{
	switch (flow->state) {
	case NATFLOW_DPI_TLS_APP_INITIAL:
		if (feature->type != NATFLOW_DPI_FEAT_TLS_SNI)
			return natflow_dpi_pending();
		flow->state = NATFLOW_DPI_TLS_APP_HAVE_SNI;
		return natflow_dpi_match_domain(feature);
	case NATFLOW_DPI_TLS_APP_HAVE_SNI:
		/* 可用后续 ALPN 或其他确定性事实继续细分。 */
		return natflow_dpi_pending();
	default:
		return natflow_dpi_excluded();
	}
}
```

每台机器必须声明：输入 feature、方向、最大包数、最大字节数、最大状态数、终态、
排除条件和误判模型。

## 7. 每流状态与并发

### 7.1 逻辑状态和实际布局

`app_id` 是常驻结果。其后的 [natflow_t](natflow.h) 尾部占 12 字节，其中 8 字节用于 DPI 有效瞬态状态。[布局检查](natflow_common.c)约束字段次序、大小和对齐。

| 相对 `app_id` 末尾的偏移 | 存储 | 用途 |
| --- | --- | --- |
| 0..3 | `dpi_byte_count[2]` | 双向字节预算 |
| 4..5 | `dpi_packet_count[2]` | 双向包数预算 |
| 6..7 | `ff_fail_second` | 快表失败时间，独立于 DPI。清理上下文时必须保留 |
| 8..11 | `dpi_automaton` | 低 16 位为识别库状态，位 16..22 为首次域名未命中来源，位 23 为完整 ClientHello 无 SNI 标志，位 24..31 为结束原因 |

[UDP/443 和 UDP/7844 解析进度](README.md#dpi-quic)单独使用 `natflow_t.status` 位 25..27，不参与等待和转发判断。

概念编码：

```text
bit 15 = 0: bits 7..0 discovery candidate-class mask
            bit 8 Wild Rift request seen (v18+)
bit 15 = 1: claimed machine/state
             bits 14..8 machine_id
             bits 7..0  state_id
```

这允许最多 127 台机器、每台 256 个状态。实际首期远低于该上限。若某协议需要
保存 nonce、challenge、长 prefix 或多 candidate 数组，必须申请独立、可证明上限
的 context；不能挤入该字段或扩大所有 conntrack。

### 7.2 并发更新合同

同一连接的两个方向可以在不同 CPU 上处理。`ct->lock` 串行化 packet 状态机、预算、结果提交和终态更新。`natflow_dpi_commit_app_locked()` 通过 `cmpxchg` 从未知值提交结果，首个非零 `app_id` 保留。已有结果也会清理活跃的 packet context 并写入 packet done。终态处理在释放连接锁前完成，事件分配和入队在锁外执行。

RDP、SOCKS、WhatsApp 和加密邮件（IMAPS、POP3S） 使用认领状态。主模块在连接锁内合并识别库返回的 16 位状态和[诊断字段](SYSTEM_DESIGN_SPEC.md#dpi-unknown)，不能分两次写 machine 和 state。未命中终态保留域名证据和结束原因，命中后清整个字。共享解析与 DPI 等待状态分别由 `NF_FF_L7_USE`、`NF_FF_DPI_USE` 阻止提前加速。软件快表的同方向单 CPU 假设不能代替这里的双向同步。

## 8. 控制面和事件 ABI

### 8.1 `/dev/natflow_dpi_ctl`

保留：

- `enable=0|1`；
- 配置状态、识别库版本和代次、目录修订号、当前条目数、保留条目数和 counters；
- `events_clear`、[历史统计](README.md#dpi-history)和[未知连接采样阈值](README.md#dpi-unknown)。

删除：

- `rules_begin`、`domain`、`proto`、`rules_commit`、`rules_abort`、`rules_clear`；
- pending/active ruleset、RCU 规则发布和动态 proto mask。

配置开启且成功注册识别库后才运行分类器。`/dev/natflow_dpi_catalog` 只读，跨重载保留已发布的 ID、名称和类别。换库不枚举连接，也不重新武装已完成的连接。

### 8.2 `/dev/natflow_dpi_queue`

当前使用 v3 固定 78 字节记录。original tuple 表示连接身份，`evidence_dir` 记录提供证据的方向。

- `app_id` 为固定 catalog ID；
- `category_id` 来自静态元数据；
- `generation` 是命中时的目录修订号。新增直接报文识别可用 `flags=37`；
- `rule_id` 固定为 0，标记结果不来自用户规则。

如果后续要删除 `rule_id` 或新增 machine/state evidence，应升级事件版本，不复用 v3
字段的其他含义。

## 9. Fast path 和生命周期

- DPI 开启且识别库已加载时，新连接进入分类器。缺库时已有等待连接在下一包释放 DPI 等待，URL 和 Host ACL 独立处理。
- 等待更多包时保持 `NF_FF_L7_USE`/`NF_FF_DPI_USE`，阻止提前 offload。
- terminal、excluded、transport end 或预算耗尽后清理瞬态 context 并设置对应 done。
- URL consumer 与 DPI consumer 继续独立；URL 失败或关闭不能结束 DPI。
- `app_id` 非零后 DPI 终态，不再重新识别或覆盖。
- disable 不扫描 conntrack。关闭期间，下一包经过 L7 时结束已有 DPI 等待并保留已提交的分类。清空事件不结束等待。

## 10. 历史实施记录

以下条数、工具链和验收结果对应各阶段。后续提交引入了自然对齐的 32 位存储、连接锁保护、本机 DNS、包数上限和额外反例。当前布局见第 7 节。

### M0：设计冻结

- 本文成为新目标架构。
- 更新 `docs/agent/DECISIONS.md`、`ROADMAP.md` 和长期记忆。
- 明确固定 ID、控制 ABI 迁移和测试边界。

退出条件：文档一致，`git diff --check` 通过。

### M1：固定 app catalog 和统一 commit helper

- 在公共 DPI 头中定义稳定 `app_id`、category 和 base protocol。
- 增加静态 app metadata lookup。
- 增加统一 terminal commit helper，保证只写合法固定 ID。
- 暂不改变协议证据边界，用编译检查和用户态测试固定 ID。

退出条件：构建矩阵通过，`natflow_t` 大小不变。

### M2：协议机器静态化

- 现有 18 个 protocol 识别结果直接映射固定 `app_id`。
- active protocol mask 改为编译期候选，不再来自 proto ruleset。
- 移除 protocol rule lookup 和 `proto_no_rule` 路径。
- 更新 75 项 corpus，使其不再创建 proto rules。

退出条件：正反 corpus 结果与当前协议证据边界一致，只改变 app ID 来源。

### M3：域名应用状态机

- 把 HTTP Host、TLS/QUIC SNI 和 DNS QNAME 接入统一静态 matcher。
- 首批每个应用及其域名表单独评审并增加正反 corpus。
- 基础协议事实保持 pending，只有应用终态或预算兜底才写 `app_id`。

退出条件：label-boundary、最长 suffix、source 和过早终态测试全部通过。

### M4：移除用户 ruleset ABI

- 删除 ruleset parser、pending/active RCU 对象和规则计数。
- 收敛 ctl status 和 smoke 工具。
- 同步 README、系统规格、事件 reader 注释和部署示例。

退出条件：旧规则命令明确返回 `-EINVAL`，enable 后无需规则即可分类。

### M5：compact automaton 和多包状态

- 把最后两个 context 字节迁移为 automaton word。
- 先实现一台确有 A -> B -> C 需要的机器。
- 补双向并发、乱序、重传、预算和 transport end 测试。

实现结果：RDP machine 的 A 是未认领 discovery，B 是 request/confirm 任一事实，
C 是两个 state bit 汇合后的固定 RDP 终态。16 位 word 整体使用 `cmpxchg()` 更新；
状态只做 OR，反序、并发和重复事实均不回退。checked-in TCP sequence corpus 覆盖
顺序、反序、同时发送、重复 request、双向预算、FIN 和 malformed confirm。

退出条件：状态转换单调可证明，未扩大 `natflow_t`，没有无界等待或扫描。

### M6：验证和发布

- 对本轮 C/H 文件运行 `astyle -t -n`。
- 运行 `git diff --check`、基础构建和完整 build matrix。
- 运行 corpus、queue pressure、queue stream；真机项目无法执行时明确记录。
- 使用 `.su`/`size`/`nm` 复核栈、代码体积和热路径增长。

发布结果（2026-08-15）：M5 涉及的 C/H 文件已完成 `astyle -t -n`，92 项
fixture 静态检查、用户态工具 `-Werror` 编译、shell 语法检查和 `git diff --check`
均通过。使用 OpenWrt Linux 5.4.281、arm64、GCC 8.4 工具链完成七组合 clean
build；`KCFLAGS=-Wno-unused-function` 只用于兼容该内核头中的静态 helper 告警，
项目其余 `-Werror` 保持生效。

完整 `NO_DEBUG` 配置的 `.su` 对比 M4 基线 `92e8e30`：
`natflow_dpi_consume_packet_view()` 栈帧保持 240 字节，主要 L7 TCP 入口栈帧也未
增长。`natflow_dpi.o` text 从 22381 增至 23373 字节，`natflow.ko` text 从
236354 增至 237346 字节，data/bss 不变；新增 992 字节分别占 DPI object 约
4.4%、完整模块约 0.4%。按维护者本轮“编译验证即可”的验收边界，未在当前 x86
宿主加载 arm64 模块，因此 92 项运行态 corpus、queue pressure 和 queue stream
未执行，不阻塞 M6 发布。

### M7：删除 detector 抽象

- 删除 `struct natflow_dpi_detector`、DNS/payload metadata 实例和 detector 数组。
- 删除按 metadata 查找、方向过滤、预算遍历和通用 detector dispatcher。
- 保留 8 个 discovery machine class 作为 16 位 context 的紧凑候选状态；它们不
  是可注册对象，也不携带 parser 函数指针或动态 metadata。
- 使用固定原生 machine step 直接编码 L4、方向、解析顺序和 `PENDING`、
  `TERMINAL`、`EXCLUDED` 结果；RDP 继续是唯一持久 claimed machine。
- 保持 18 个 app ID、证据边界、每方向 4 包/384 字节预算、8 字节 context 和
  v3 event/control ABI 不变。

退出条件：源码除兼容事件 reason 名称外不再包含 detector 实现符号，93 项 corpus
静态检查和七组合构建矩阵通过。

### M8：nDPI 来源的首批手机 App

- catalog revision 升为 2，固定 catalog 增至 27 项，域名表增至 48 项。
- TEXT discovery class 下增加单包 App step；HTTP view 最多看 512 字节和 32 个
  header，产出 request/response line、Host、User-Agent、Content-Type 和可见 body。
- 第一批 HTTP 终态仍只使用严格 Host；没有真实来源的 header/body 单关键字不分类。
- 钉钉 TCP、QQ/OICQ UDP、爱奇艺 `PPStream` UDP 使用 nDPI 的直接 payload 结构。
- 8 字节 conntrack context 不变；未来只有跨分段/跨方向 HTTP 事实确有收益时才
  评审扩大 `natflow_t`。

M8 退出条件：123 项 corpus 静态检查、用户态工具编译和七组合构建矩阵通过；
运行态 IPv4/IPv6 corpus 仍在目标机执行。

### M9：第二批常见应用和基础协议

- catalog revision 升为 3，固定 catalog 增至 45 项，域名表增至 94 项。
- 新增腾讯视频、WhatsApp、Facebook、Messenger、Instagram、X/Twitter、Discord、
  Spotify、Zoom 和微博；Meta 具体子域和 `v.qq.com` 优先于父域分类。
- 新增 NTP、SNMP、RADIUS、TFTP、LDAP、NFS、SOCKS 和 CoAP；SNMP/LDAP 复用
  有界 BER length parser，SOCKS 使用 original negotiation + reply 的 claimed machine。
- WhatsApp 新前缀在首段至少匹配 2 字节后使用 compact automaton 跨同方向 payload 补全；Discord、Spotify
  和 Zoom 使用 nDPI 直接 payload 证据。8 字节 conntrack context 保持不变。

M9 退出条件：196 项 corpus 静态检查、用户态工具编译、七组合构建矩阵和独立审核通过；
运行态 IPv4/IPv6 corpus 仍在目标机执行。

## 11. 原计划的提交拆分

每个里程碑独立提交，避免把 ABI 删除、数据面迁移和测试重写混成一个不可审查的
commit：

1. `docs: define hardcoded DPI application state machine`
2. `dpi: add fixed application catalog`
3. `dpi: map native protocol machines directly to app ids`
4. `dpi: add static domain application classifier`
5. `dpi: remove runtime classifier rules`
6. `dpi: add compact handwritten automaton state`
7. `dpi: replace detector metadata with native machine dispatch`

本设计文档本身不授权自动提交；提交仍按维护者明确指令执行。
