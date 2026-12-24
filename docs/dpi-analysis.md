# Natflow DPI 实现分析

部署命令见[使用手册](../README.md#dpi)，查询现有连接的 `app_id`、类别和识别状态见[连接快照](../README.md#conntrack)，接口与并发约束见[系统规格](../SYSTEM_DESIGN_SPEC.md#dpi)。

## 修复后复测

以下三项沿用基线实验的流量和虚拟机环境。运行时切换开关仍不扫描或清理既有连接。

| 问题 | 修复方案 | 复测结果 |
| --- | --- | --- |
| 转发 DNS 超出方向预算 | [先检查方向预算再解析](../natflow_dpi.c#L3697)，首次 QNAME 仍可记录意图 | 实验 B 的正向检查从 255 次降至 4 次。单独测试中，第 5 个正向查询跳过，第 8 个载荷包是第 1 个应答，仍能识别 DNS |
| 不对称流量等待过久 | [复用两个方向计数器](../natflow_dpi.c#L3272)，单向最多检查 4 个载荷包，总共等待 8 个载荷包 | 实验 B 的普通 UDP 在有、无 acct 时，经过 FORWARD 的包数分别从 257、300 降为 8。第 8 个载荷包之后才到达的证据不再参与 DPI |
| packet 完成后 domain 仍占用快转发路径 | [在连接锁下同时结束两个 DPI 消费者](../natflow_dpi.c#L3067)，保留 URL 和 Host ACL 的独立状态 | 只开启 DPI 时，反向 SSH 首包命中、反向第 8 个未知载荷包、空 ACK 触发第 257 包兜底，三组在各自终态都观察到两个忙标记清零。开启 URL 后，SSH 命中仍保留 URL 等待，正向 HTTP 请求到达后才放行 |

识别结果保存在 conntrack 扩展的 [`natflow_t.app_id`](../natflow.h#L118)。同一条 STUN 连接在 `events_clear` 和 `enable=0` 后分别从反向、正向观察，仍为 `app_id=4`。换源端口建立的新连接收到未知载荷后为 0。清理临时识别状态不会清除已提交的应用 ID。

以下第 1 至 8 节保留 `44cb13a` 的原始分析、实验数据和当时的改进建议，方便对照修复前行为。

**判断一个连接是否能快转发，需要分别看分类结果、DPI packet 状态和整个 L7 的等待状态。** 例如，服务端先发 SSH banner 后，连接已有 `app_id=2`，DPI packet 已完成。只要客户端尚未发送应用数据，DPI domain 仍可能等待 Host/SNI，连接继续走慢路径。

## 1. 分类结果能说明什么

Natflow 在连接早期提取协议和应用证据，给一个 conntrack 连接写入至多一个固定的 `app_id`。目录修订号为 3，包含 26 个协议、19 个品牌应用和 14 个非零类别。0 同时表示尚未识别和最终未知。只有结合 done 位才能区分两者。

| 观测到的证据 | 连接可能得到的结果 | 如何解读 |
| --- | --- | --- |
| HTTP Host、TLS ClientHello SNI 或 QUIC v1 Initial SNI 为 `www.youtube.com` | YouTube，`0x1001` | 该连接提供了可归属的主机名。无法据此判断用户看了哪个视频或是否播放成功 |
| UDP/53 查询 `www.youtube.com` | DNS，`1`，并可能增加一次 `dns_app_intents` | 客户端查询过这个域名。不会给后续独立连接贴上 YouTube 标签 |
| 服务端返回 SSH identification string | SSH，`2`，证据方向为 reply | 服务端报文提供了协议证据。事件仍使用发起方到服务端的原始五元组 |
| 仅有 TCP 22 或 UDP 51820 端口 | 证据不足，继续等待或最终未知 | 端口可用于选择候选，命中还需要内容或结构证据 |

当前结果用于审计。DPI 负责写连接标签、统计和发布事件。Host ACL 在 URL Logger 路径里执行，认证和 QoS 也各有自己的判断条件。当前代码没有按这个 `app_id` 直接限速、阻断、路由或累计字节数的逻辑。一个连接上复用的多次请求共享同一个结果，因此用事件数统计应用使用次数或带宽会失真。

源码入口包括[固定 ID 和事件定义](../natflow_dpi.h#L13)、[静态目录](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L189)、[URL 和 Host ACL 分发](../natflow_urllogger.c#L1324)。

## 2. 从收包到完成识别

下图展示各模块之间的数据依赖。一个包实际执行哪些分支取决于方向、开关和连接状态。

```mermaid
flowchart LR
    F["FORWARD"] --> V["共享 L7 连接视图"]
    V -->|"正向"| H["HTTP Host / TLS、QUIC SNI"]
    H --> U["URL 记录与 Host ACL"]
    H --> D["DPI 域名分类"]
    V -->|"双向"| P["DPI 包级应用与协议"]
    V -->|"正向查询"| Q["DNS 第一问"]
    L["LOCAL_IN 本机 DNS"] --> Q
    Q -->|"QNAME 命中"| I["查询意图计数"]
    Q -->|"协议证据"| A["首个有效结果写入 app_id"]
    D -->|"应用证据"| A
    P -->|"应用或协议证据"| A
    A --> E["命中统计与可选事件"]
```

以 LAN 客户端经网关访问外部 TLS 服务为例。

1. **建立连接视图。** IPv4、IPv6 和 bridge 的 `FORWARD` hook 在 filter 优先级之后 5 个位置运行。共享 L7 取得 conntrack 和 natflow session，检查已有 drop 标志、桥接重复处理标志和 `IPS_NATFLOW_L7_HANDLED`。没有可用 session 时跳过分类。逻辑客户端和服务端口取自 original tuple，当前包头的端口另存。这样经 NAT 改写后仍能识别原服务。
2. **确定本包还需做什么。** 启用的消费者减去已完成的消费者，得到当前待处理集合。正向可以进入 URL、DPI domain 和 DPI packet。反向只进入 DPI packet。TCP SYN、ACK 等空载荷包可以启动或结束等待，不消耗 payload 包预算。
3. **提取主机名。** 正向 ClientHello 能提供完整 SNI 时，共享 L7 交给域名分类器。启用 URL Logger 后，同一份 host view 还可用于记录和 Host ACL。DPI 的分类结果与 ACL 是否放行分别产生，命中事件不能证明报文已通过策略。
4. **补充包级证据。** 如果域名未能提交应用，且策略允许、packet 仍待处理，则检查直接应用特征和原生协议。反向的服务端首包也能先提交结果。未知连接可继续等后续报文。
5. **提交与退出。** 首个成功提交的非零结果保留至连接结束。packet 完成后释放其上下文，其他消费者独立完成。正常情况下，全部活跃消费者都完成后才清除 L7 忙标记并设置 L7_SKIP。此后还需满足双向路径、协议状态和其他策略条件才能加速。

还有一条独立入口。IPv4/IPv6 `LOCAL_IN` 只处理 original 目的端口为 53 的 TCP/UDP 查询，适用于网关本机 DNS 以及 REDIRECT 到本机其他端口的 DNS。它不经过通用协议状态机，也没有配套的 `LOCAL_OUT` 应答分类。IPv6 只处理固定头后直接跟 TCP/UDP 的情形。

对应[入口注册](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_l7.c#L2445)、[转发分发](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_l7.c#L2209)、[本机 DNS](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_l7.c#L2304)、[消费者终态](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_l7.c#L1004)和[逻辑端口](../natflow_l7.h#L81)。

## 3. 证据如何竞争

### 域名与直接应用特征

域名表包含 14 条精确匹配和 80 条后缀匹配。先查精确项，再按后缀从长到短查找，后缀必须从标签边界开始。`v.qq.com` 可优先归入腾讯视频，`badyoutube.com` 不会命中 `youtube.com`。模块初始化时校验表序、重复项和应用引用。查找按表顺序扫描，当前规模下最坏检查 94 项。

19 个品牌都有域名证据。其中钉钉、QQ、爱奇艺、WhatsApp、Discord、Spotify 和 Zoom 还接受直接载荷证据。其余 12 个品牌主要依赖可见主机名。识别能力受域名覆盖、握手是否可见、报文分段和剩余预算影响。静态特征来自部分 nDPI 规则，运行时由 natflow 自己的 C 代码执行。

HTTP 有两处解析逻辑。共享 L7 提取 GET、POST、HEAD 的 Host 和 URI。DPI packet 还会在当前包前 512 字节内解析 HTTP，接受更多请求方法，最多扫描 32 个完整头字段，当前应用规则只消费 request Host。二者覆盖范围不同。首次请求域名未命中时，可能重复解析和查表。后续完整请求也可能通过 packet 路径命中。

| 隔离 TCP 实验 | 结果 | 含义 |
| --- | --- | --- |
| 完整 GET，Host 为 `www.youtube.com` | `domain_matches=1`，`matches_http=1` | 共享 Host 路径提交 |
| 相同 Host，方法换为 PUT | `domain_lookups=0`，`packet_match_original=1`，`matches_http=1` | packet 内的 HTTP 解析独立命中 |
| 在 `Ho` 和 `st:` 之间拆成两个 TCP 数据段 | 检查 2 包，未命中 | 通用 HTTP 没有跨段拼接 |
| 首次 GET 为未知域名，第二次 GET 为 YouTube | `domain_lookups=1`，`domain_matches=0`，`matches_http=1` | 第二个请求由 packet 路径提交 |
| 完整 ClientHello，或在 SNI 前的第 80 字节拆成两个有序段 | 两组均为 `matches_tls=1` | TLS 有专用拼接逻辑，不能外推到任意乱序或跨 CPU 情形 |

对应[域名表查找](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L609)、[共享 HTTP](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_l7.c#L2724)、[packet HTTP](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L885)、[应用特征](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L1103)和[TCP 分支](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_l7.c#L1659)。

### 协议识别和多包状态

分类按固定顺序短路。共享域名可先提交。在仍需识别的 packet 路径中，有效 DNS 优先，随后是直接应用特征、原生协议。原生分发器根据传输层、方向和候选类别选择分支。网络协议结构检查先于 STUN/TURN，NFS 先于 WireGuard 和 BitTorrent，减少宽松签名抢先命中的机会。

| 协议组 | 方向或证据要求 |
| --- | --- |
| DNS、SSH、WireGuard、STUN、TURN、BitTorrent | 可由任一方向提供对应协议结构。DNS 应答还需校验响应头和第一问 |
| NTP、SNMP、RADIUS、TFTP、LDAP、CoAP、NFS | 组合检查端点、长度、字段或消息结构。NFS 看 RPC 结构，TFTP 的 OACK 可出现在动态端口 |
| FTP、SMTP、POP3、IMAP、SIP、RTSP | 前四项只看正向 TCP。SIP 支持 TCP/UDP，RTSP 支持 TCP，两者可看反向 |
| RESP、PostgreSQL、MySQL、SMB、MQTT | RESP、PostgreSQL 看请求，MySQL 看应答，SMB 看双向，MQTT 看正向 |
| RDP、SOCKS | RDP 累积请求与确认。SOCKS 先识别支持的正向协商格式，再核对相应版本的应答 |

未认领时，8 位候选掩码标识粗粒度协议组。同一连接的 L4 和逻辑服务端口通常不变，普通未命中不会逐项淘汰 26 个协议。RDP、SOCKS 和 WhatsApp 能认领 packet 状态机。认领后只推进相应机器，其他 packet 识别器没有并行的私有状态。WhatsApp 新前缀首段至少匹配 2 字节，后续同方向载荷可补足 8 字节。状态只记录进度和方向，不保存完整 TCP 字节流。

在同一连接上，`ct->lock` 串行化 packet 状态、预算和结果提交。`cmpxchg()` 保证 `app_id` 只从 0 提交一次。事件分配和队列操作在释放连接锁后执行。用“服务端先发 SSH banner，客户端再发送带 YouTube Host 的 HTTP 请求”构造证据冲突，得到 `matches_ssh=1`、`domain_matches=1`、`proto_app_exists=1`，总 `matches=1`。这验证了先提交者保留结果，也说明域名命中和成功分类应分开统计。

对应[原生协议分发](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L3348)、[认领状态](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L2908)、[结果提交](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L3076)和[域名计数](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L1564)。

## 4. 哪些状态会阻止快转发

| 状态 | 谁设置、谁结束 | 对转发的影响 |
| --- | --- | --- |
| `app_id` | 域名或 packet 首次提交后保留 | 表示已分类，单独查看无法判断加速资格 |
| `NF_FF_DPI_USE` | packet 开始等待时设置，命中、排除、预算或连接终止条件触发时清理 | 阻止提前跳过剩余协议证据 |
| `NF_FF_L7_USE` | 共享 L7 等待期间设置，当前活跃消费者全部完成后清理 | 即使 DPI packet 已结束，URL 或 domain 仍可能需要正向数据 |
| `IPS_NATFLOW_L7_HANDLED` | 当前活跃消费者全部完成后设置 | 后续报文跳过 L7。配置切换不会重新激活已跳过的连接 |

IPv4、IPv6 慢路径均先调用 `natflow_session_learn()`，再判断 `NF_FF_BUSY_USE`。因此等待期间仍可从一个方向的入包学习另一个方向的出口。只要 USER、L7、DPI 任一忙标记仍在，转发路径会跳过后续加速处理。异步硬件准入也检查同一个掩码。

### 实验 A · 何时离开 FORWARD

每组使用一个新 UDP 五元组，先各发 1 包，再做四轮“正向 5 包、反向 5 包”，共 42 包。普通载荷为 12 字节 ASCII `abcde1234567`，服务端口 20000。开启软件快转发、关闭硬件加速、设置 `delay_pkts=0`，新连接带 accounting 扩展。统计路由命名空间 FORWARD 链和两端 INPUT 链，所有组均在两端各收到 21 包。

| 组别 | 经过 FORWARD 的包数 | 观测到的行为 |
| --- | ---: | --- |
| 建连前关闭 DPI | 2 / 42 | 双向学习后，后续包绕过 FORWARD |
| 第 3 包提供有效 STUN 证据 | 3 / 42 | packet 提交结果，其他消费者已完成 |
| 全程启用 DPI，普通未知流 | 10 / 42 | 第 4 个反向载荷在总第 10 包到达，两边预算均耗尽 |
| 第 2 包后关闭 DPI | 42 / 42 | 后续没有活跃消费者。原有 L7 和 DPI 忙标记保留 |
| URL 始终开启，第 2 包后关闭 DPI，第 22 包后重新开启 | 42 / 42 | URL 已完成。期间正向包使 L7 设置 HANDLED，DPI 忙标记仍在，重新开启也未恢复处理 |

最后两行属于[已记录的运行时开关边界](agent/DPI_IMPLEMENTATION_CHECKLIST.md#L37)。配置切换不扫描 conntrack，既有连接可以保留到期。尤其要注意 `HANDLED=1` 与 `DPI_USE=1` 可能并存。部署时，关闭 DPI 后要用新连接评估关闭效果。

### 实验 B · 解析停止和转发放行相隔多少包

每组先发 1 个正向和 1 个反向 UDP 包，随后再发 298 个正向包。这样双向路径都有学习机会，只有反向的识别预算始终未用完。普通目的端口为 21000。端口 53 组使用同样的非 DNS 载荷，以观察候选解析开销。

| 新连接及开关状态 | 正向 / 反向 `packet_inspect` | 经过 FORWARD | 结果 |
| --- | ---: | ---: | --- |
| 普通 UDP，无 acct | 4 / 1 | 300 / 300 | 正向停止识别，仍等待反向 |
| 普通 UDP，有 acct | 4 / 1 | 257 / 300 | 第 257 包清除 packet 上下文，后续包绕过 FORWARD |
| 普通 UDP，有 acct，第 2 包后关闭 DPI | 1 / 1 | 300 / 300 | 未继续运行 packet consumer，包数兜底也没有执行 |
| UDP/53，有 acct | 255 / 1 | 257 / 300 | 第 4 个正向载荷后仍继续解析 DNS 候选 |

两个实验都表明，**解析次数和走慢路径的包数必须分开测量**。普通未知 UDP 只检查 5 次，仍可能让 300 包全部经过 FORWARD。表中分母固定为实验包数，无法据此推算吞吐率。

### DNS 预算偏差的直接原因

在[转发 DPI 入口](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L3649)，原始目的端口为 53 的包先解析 query 或 response，并把 `inspected` 设为真。随后才取连接锁、检查 acct、读取当前方向剩余预算。预算耗尽后[方向掩码](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L3710)为零，DNS 识别结果无法提交，但[检查计数](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L3783)仍可增加。第 257 包走 acct 提前退出分支，因此计数也不能精确代表解析函数调用次数。

另一次关闭 acct 的验证中，先发送 9 个非 DNS 载荷，再在同一方向发送 1 个合法 DNS 查询。连接内计数停在 `4/0`，控制口 `packet_inspect_original=10`，`matches=0`。这定位了实际解析与提交预算的差异。本机 DNS 入口使用不同流程。

### 为什么第 257 包后还可能等待

让 TCP 服务端连续发送 150 段未知数据，客户端只回 ACK，启用 acct 并关闭 URL Logger。超过包数阈值后，观测到 `context_cleared_acct_limit=1`、`DPI_USE=0`、`L7_USE=1`，DPI domain 尚未完成。直到客户端方向 FIN 到达，L7 才释放等待。换成 SSH 服务端首包也会出现已分类和 L7 等待并存的窗口。

对应[方向预算](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L3178)、[包数兜底](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L3323)、[TCP 空载荷处理](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_l7.c#L1684)、[IPv4 快转发](../natflow_path.c#L2481)、[IPv6 快转发](../natflow_path.c#L3632)和[异步硬件准入](../natflow_async.h#L116)。

## 5. 内存和 CPU 开销

| 项目 | 实现与成本 |
| --- | --- |
| 每连接状态 | 逻辑识别上下文为 8 字节，包含双向字节计数 4 字节、双向包计数 2 字节、状态机编码 2 字节。实际用对齐的 32 位字保存状态机，只有低 16 位有效。另有 4 字节常驻 `app_id`。本次 x86_64 构建的 `natflow_t` 为 112 字节，`app_id` 偏移 96，状态字偏移 108。两者之间还包含快表复用的独立字段 `ff_fail_second` |
| 载荷准备 | 通用协议最多检查 96 字节，TCP packet HTTP 最多 512 字节，DNS 前缀最多 273 字节。UDP 长度在 121 至 299 字节时会为爱奇艺候选准备完整载荷。共享 Host 路径可能拉取整个 TCP 载荷，QUIC Initial 处理也可能拉取整个 UDP 载荷 |
| 字节预算 | 普通候选每方向最多累计 `4 × 96 = 384` 字节。单包记账已截到 96 字节，所以普通路径不会因字节数早于第 4 个包结束。这个数字不能代表实际线性化、查表或协议分析的总字节数 |
| 跨包缓存 | TLS 和 QUIC 各有每 CPU 64 个槽，超时阈值 4 秒，访问时检查回收。TLS 追加和 QUIC CRYPTO 拼接使用 32 KiB 限制。按每槽 32 KiB 估算，两类数据占满约 4 MiB/CPU，另有节点和加密上下文。实际数据按需分配，TLS 初次缓存按当前载荷长度复制，估算值不能当作硬上限。跨 CPU、乱序或槽位不足时，跨段识别可能失败 |
| 临界区 | 普通 packet 分类、协议分支、状态和预算更新在连接锁内执行。不同连接仍共享全局原子计数器，队列生产者还共享队列锁。应在多核短连接负载下测量锁等待和缓存开销 |
| 栈 | 本次 x86_64 GCC 11.4 的 `-fstack-usage` 显示，packet HTTP 应用识别单帧 464 字节，DNS 查询分类 352 字节，packet 入口 192 字节。单帧数据不能代替完整调用链或目标平台栈余量测量 |

两项优化值得先测量。其一，未命中 HTTP 请求可能重复查静态域名表，且第二次查表位于连接锁内。其二，方向预算用完后，L7 仍可能在进入 packet 状态判断前准备载荷。优化时需要保留 PUT、后续完整 HTTP 请求以及独立 URL/Host ACL 的处理能力。

对应[连接布局](../natflow.h#L106)、[载荷准备](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L3561)、[预算记账](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L3278)、[共享缓存](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_l7.c#L86)和[TCP 数据准备](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_l7.c#L1932)。

## 6. 如何读统计和事件

控制口 `/dev/natflow_dpi_ctl` 默认关闭分类，支持启停和 `events_clear`。目录由编译时确定。启用后即使没有事件读取程序，分类和统计仍然运行。

- **看识别结果**用 `matches` 和 `matches_*`。来源表示提交证据，例如 `matches_http` 表示经 HTTP 证据识别到应用的连接数，不能用它统计所有 HTTP 连接。
- **看查询意图**用 `dns_app_intents`。实验在同一 UDP 五元组上依次查询 YouTube 和 Netflix，得到 1 次查表、1 次意图、1 次 DNS 分类。换源端口再查询 Netflix，三个计数才各自变为 2。连接一旦跳过 L7，就不会逐条审计后续 DNS 请求。事件也不携带 QNAME 或被查询的品牌 ID。
- **看队列健康度**时，在没有并发更新和清零的稳定区间核对 `matches = events + events_suppressed + events_lost`。无 reader 或缓存为 0 会计入 suppressed。队列满或分配失败计入 lost。`events` 表示入队成功，读者是否处理完成需单独统计。
- **看等待成本**时，同时观察 `packet_inspect_*`、`context_cleared_budget`、`context_cleared_acct_limit` 和实际经过 FORWARD 的包数。conntrack 自然销毁没有对应的 DPI 回调，不能用累计 arm 减去累计 clear 来计算当前等待连接数。

`/dev/natflow_dpi_queue` 只允许一个 reader。打开后需用同一文件描述符写入正数 `cache=N`，再用 poll/read 消费固定 78 字节的 v3 事件。事件包含原始五元组、证据方向、来源、应用和类别，`generation=3`、`rule_id=0`。时间戳按启动后秒数计算。`events_clear` 暂停生产、等待在途 hook、清队列和计数器，再恢复开关。它不会清除连接上的 `app_id`，也不会回放历史命中。

对应[事件生产](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L1390)、[计数清理](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L1511)、[队列读取](https://github.com/ptpt52/natflow/blob/44cb13ab4b61337911a64eb689100ac0ef1191be/natflow_dpi.c#L1898)和[用户态解码示例](../tools/natflow-dpi-reader.c)。

## 7. 后续工作优先级

| 优先级 | 建议 | 验收依据 |
| --- | --- | --- |
| 先修正预算偏差 | 在转发 DNS 解析前判断 packet 方向是否仍有资格。保留独立 domain 所需的首次 QNAME 处理，在连接锁内确认并发终态与提交资格 | 用单向超预算、反向仍可识别、DNS 首问、TCP/53、REDIRECT、双向并发及第 256/257 包做回归。既要核对计数，也要确认不再执行多余解析 |
| 固化连接生命周期测试 | 把实验 A、B 和 TCP 仅反向有数据加入回归，分别断言分类结果、两个忙标记和经过 FORWARD 的包数 | 复现等待状态和开关切换时的差异。保持现有不扫描 conntrack 的设计，避免为提前加速跳过 Host ACL |
| 改善可观测性 | 区分域名命中、应用成功提交、packet 等待结束和整个 L7 放行。先用隔离测试采样，无需新增逐包日志 | 能判断未知流量的成本来自解析次数、等待反向还是等待正向 Host |
| 量化后优化 | 先测不同负载下的首包 CPU、进入快路径前的包数分布、队列丢失和长尾时延，再决定是否共用 HTTP 解析结果、调整查表或计数方式 | 分别对比 DPI 关闭、仅 DPI、DPI 加 URL、开启事件读取的同一批流量。保留 PUT 和第二次请求的识别能力 |

## 8. 验证范围

在不接外网的 QEMU/KVM 虚拟机中运行 Linux `6.16.7-ptpt52+`，x86_64，2 个 vCPU。通过两端网络命名空间和 veth 构造路由流量，模块由基线源码在临时目录中编译。自定义实验使用独立只读观测 hook 查看 L7 后的状态。移除观测 hook 后，实验 A、B 的 FORWARD 包数与 DNS 检查计数保持一致。

| 测试 | 结果 |
| --- | --- |
| PATH + URLLOGGER + DPI，`NO_DEBUG=1` | IPv4 198/198、IPv6 198/198。每组包含 110 条正例和 88 条反例 |
| PATH + DPI，未编译 URLLOGGER | IPv4 域名样例 29/29 |
| 两种构建的本机 DNS | 直达与 REDIRECT 均通过 |
| 完整构建控制与队列 | 控制口通过。容量 8 时生成 32 条，保留 8 条、丢失 24 条。并发流式读取 128 条通过 |
| 完整构建的包数边界 | 虚拟机默认缓冲下空 UDP 突发接收超时。仅将虚拟机 `net.core.rmem_max` 和 `net.core.rmem_default` 调至 4 MiB 后，连续三次通过第 256/257 包与无载荷 TCP ACK 测试 |

标准样例及命令见[测试指南](../tests/dpi/README.md)。额外实验使用合成流量，未测生产流量的准确率、PPS、吞吐或时延，未验证硬件接管、真实 QUIC 流量、跨 CPU 乱序和所有桥接场景。上述数字只描述指定软件环境中的行为。
