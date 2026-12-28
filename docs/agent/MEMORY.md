# Natflow 智能体记忆

[文档地图](../README.md) · [路线图](ROADMAP.md) · [实现规格](../../SYSTEM_DESIGN_SPEC.md) · [验证指南](../../tests/README.md)

本文是给智能体快速恢复上下文的压缩记忆，不替代源码。遇到冲突时以源码为准，并修正文档。

## 项目一句话

Natflow 是一个 Linux 内核模块，通过慢路径学习连接和转发信息，再用软件 fast path 或可选硬件 NAT/WED offload 加速后续包，同时提供用户认证、QoS、URL/SNI 记录、Host ACL、zone 标记和 conntrack 观测接口。

## 当前仓库形态

- 主要语言：C，Linux kernel module。
- 构建入口：`Makefile`、`Makefile.dkms`、`dkms.conf`。
- Kbuild 对 ipset 的 `region_lock` 和 Netfilter 的 `hooks_ipv4` 分别探测。`EXTRA_CFLAGS` 中的 `-DNAME` 和 `-D NAME`（可带值）按完整宏名覆盖对应探测，回归见 `tests/test-kbuild-compat.py`。
- Kbuild 的诊断和 `NO_DEBUG` 选项由 `ccflags-y` 保留，可与调用方的 `EXTRA_CFLAGS` 同时生效。模块目录用 `CURDIR`，递归 recipe 保留 jobserver；`natflow_fastnat.o` 单独使用 `-O2`，其余对象在 `NO_DEBUG=1` 下使用 `-Os`。`tools/build-matrix.sh` 检查实际无调试编译命令中的最后一个优化选项。
- DKMS 的显式复制清单必须包含 `natflow_control.h` 等所有构建头文件；可通过 `src_install DKMS_DEST=<临时目录>` 和该目录的独立构建验证，避免漏文件被仓库内构建掩盖。
- 公共用户文档：`README.md`。
- 实现规格记忆：`SYSTEM_DESIGN_SPEC.md`。
- 智能体入口：`AGENTS.md`。
- 智能体流程和任务记忆：`docs/agent/`。
- 当前开发路线图：`docs/agent/ROADMAP.md`。

当前仓库没有完整用户态 portal/authd/web server 实现，源码重点是内核模块接口与网络策略执行点。

## 模块地图

| 文件 | 主要职责 |
| --- | --- |
| `natflow_control.h` | 共享控制行解析、短写和每次打开的独立缓冲。 |
| `natflow_async.h`、`natflow_qca.h`、`natflow_zte.h` | 异步卸载请求生命周期和平台适配。 |
| `natflow_main.c` | 模块入口、`/dev/natflow_ctl`、子模块初始化和退出顺序。 |
| `natflow_common.c/.h` | 日志、兼容封装、conntrack 扩展探测、NAT/ipset 包装。 |
| `natflow.h` | 核心数据结构、fastnat 节点、状态位、哈希与超时常量。 |
| `natflow_l7.c/.h` | L7 hook 生命周期和共享 feature core；packet view 携带 direction、当前 `sport/dport` 和 conntrack original client/server ports。reply 在公共 FORWARD 入口被收窄为 DPI packet consumer，URL、Host ACL 和 domain host producer 保持 original-only；DPI 另有 DNS-only LOCAL_IN。 |
| `natflow_dpi.c/.h`、`natflow_dpi_provider.c/.h` | 主模块保留 DPI 预算、结果提交、统计、事件、识别库注册和目录快照。DNS 由共享解析器提供协议与查询意图 |
| `natflow_dpi_lib.c/.h` | 独立 `natflow_dpi_lib.ko`，含静态应用目录、域名规则、候选分发和状态机。仅使用有界输入与局部状态，不能持有连接、报文或设备 |
| `natflow_path.c/.h` | hook 入口、路由学习、建表和采样、vline/relay、设备 notifier、硬件 offload。 |
| `natflow_fastnat.c/.h` | 双栈 fastnat 查表、改写、记账和发送。用 `tests/test-speed.py --check-object natflow_fastnat.o` 检查逐包除法。 |
| `natflow_user.c/.h` | fakeuser、认证、QoS、用户信息控制设备和 `/dev/natflow_userinfo_queue` 二进制认证事件队列。 |
| `natflow_qos.c/.h` | QoS 有界缓存、发送时间预约和定时 softirq 放行；软件快路径出口和慢路径 POST_ROUTING continuation 共用。 |
| `natflow_urllogger.c/.h` | Legacy URL consumer；通过 `natflow_urllogger_consume_host_view()` 消费 L7 host view，处理 URL record、Host ACL、DPI classify 和 ACL 回复策略，保留 HTTP Host/URI、TLS/QUIC SNI 的 URL 记录、URL store、Host ACL、302/RST 动作和 sysctl 资源。`/dev/natflow_urllogger_queue` 只允许一个 reader；没有 reader 或 reader 未写入正数 `cache=N` 时 URL/SNI record 在 ACL/DPI 处理后直接丢弃，不缓存到 URL store。 |
| `natflow_zone.c/.h` | LAN/WAN zone 规则、设备 zone 标记、zone notifier。 |
| `natflow_conntrack.c/.h` | conntrack 快照、可选 DPI 分类与[摘链结算](../../SYSTEM_DESIGN_SPEC.md#ct-final)、init_net 清表。kickall 保留 fakeuser 和 NATCAP peer，先排空异步卸载和软件计数，遍历后作废软件快表。 |
| `natflow_history.c/.h` | [用户应用历史](../../SYSTEM_DESIGN_SPEC.md#dpi-history)、结算记录与分类状态定义。仅在摘链结算回调内累计。 |
| `natflow_compat.h` | 跨内核版本 API 差异兼容。 |
| `natflow_control.h` | 普通控制设备和事件队列共用半行解析与同 open 写锁，seq 设备使用独立读缓冲。 |
| `docs/agent/DPI_IMPLEMENTATION_CHECKLIST.md` | DPI/L7 实现阶段的每步自审基线，覆盖 legacy URL/Host ACL、conntrack layout、fast path gate 和 DPI ABI。 |

## 长期约束

### QoS 调度与设备生命周期

- `tc_classid_mode=1` 对已有非零 `qos_id` 的包写 mark 后直接返回。下载为 `2 × qos_id − 1`，上传为 `2 × qos_id`。没有组 ID 的包仍可走用户限速。
- Linux >=4.14 的 QoS 默认 `buffer_ms=100`，0 恢复旧丢包模式，最大 1000 ms；
  缓存全局限 4096 skb / 8 MiB，按 payload 和组/用户共同预约的时间放行。
  QoS 配置变化或 clear 丢弃旧队列并推进 generation；token 余额不清零。
  用户速率更新只重置后续预约，已入队包保留原时间。队列/hrtimer/tasklet
  按 CPU 独立，BH 禁止迁移后选队列，timer 在所属 CPU 以 ABS_PINNED 启动；
  tasklet 在入队 CPU 续发，每批最多 128 包，不在 hardirq 中发送。
  非 RT 队列仅由所属 CPU 在 local_bh_disable 区域操作，无队列自旋锁。
  两个 32 位 atomic_t 经 cmpxchg 预占包数/内存额度，失败回退，出队逐节点
  归还；不能用 atomic_read 后递增，也不能在 reset 直接清零全局额度。
  累计统计 per-CPU + u64_stats_sync，读出逐项采样/汇总，包含离线 CPU；
  packets/memory 包括正在入队的预占额度，不是全字段一致快照。
  配置面持 qos_conf_lock，再在 cpus_read_lock 下逐在线 CPU work_on_cpu
  同步更新本地 generation、清队，完成后才发布配置；离线 CPU 上线时读取
  最新 generation。清队不远程改树/重置 timer，group/user 预约锁仍保留。
  CPUHP 下线先拒绝入队，再 cancel/kill/purge；异常跨 CPU tasklet 直接返回，
  不触碰远程树。卸载使用 cpuhp_remove_state 在在线 CPU 执行下线清理。
  同流跨 CPU 入队不保证实际发送顺序；后续 qdisc/驱动可自行调度。
  保留逐包 dev/socket/net/dst 引用，不以 CPU 绑定或 PATH magic 替代生命周期。
  bridge physin/physout 与 fake rtable 所属 bridge 的引用覆盖快、慢路径，
  不依赖保存 hook；fake rtable 按 dst 标志识别，不限定 family。
  netdev GOING_DOWN/DOWN/UNREGISTER 推进独立 QoS 设备代次，使全模块旧缓存
  失效（包括其他设备）。同步 on_each_cpu IPI 只唤醒 online 且未 stopping
  的本地 tasklet；禁止 IPI 改树或唤醒已下线/kill 的 tasklet。随后通过
  synchronize_net 等待 RCU 内已选中的续发。每 CPU 仅含一个设备代次，
  不匹配时忽略预约时间、每批最多丢 128 包，清空后才确认新代次/恢复准入。
  上线必须先置 online 再读设备代次，避免事件 IPI 漏过。初始化 notifier
  失败撤销 CPUHP；卸载先 stopping、注销 notifier，再移除 CPUHP 清队。
  OpenWrt 4.14 可能回移分协议族 hook 数组，Kbuild 根据目标内核
  `netns_nf.hooks_ipv4` 识别回移，保留原版 4.14/4.15 的二维表分支。
  慢路径必须从原 POST hook 之后继续，
  保留后续 conntrack confirm，不能直接调用 okfn 跳过剩余 hook。GSO 仍可能
  成批发出，共享规则没有用户公平保证；构建/宿主机模型不能替代真机抖动验证。

### 控制协议、快照与用户状态

- 源码是最高优先级事实来源，`SYSTEM_DESIGN_SPEC.md` 是反向整理的长期规格。
- 控制命令以 `\n` 结束。普通 `*_ctl` 和三个事件队列的半行按 open 隔离、关闭即丢弃；同 open（含 dup/fork）写锁覆盖 copy/parse/apply。DPI control 保留 512 字节上限，其余 control 和 queue 为 256（含换行）。各 queue 的单 reader 独占写缓冲，上限更新与裁剪或清队在同一个队列自旋锁内完成。短写按消费长度续写，`EAGAIN` 重试完整命令；跨 write 拼接和跨命令 reload 的业务顺序仍由调用者保证。
- auth 的规则/数量/bypass/magic 与 QoS 的规则/数量/classid/buffer_ms/generation/速率分别为不可变 RCU 快照，写端按各自 mutex 克隆发布并等待 grace period 后回收。auth 的 `disabled`、redirect、timeout、HTTPS/WeChat 开关及未知命令改走独立 `auth_scalar_lock`，不分配/发布快照，也不等待 auth grace period；auth seq reader 按 `auth_conf_lock` → `auth_scalar_lock` 同时持锁，写端经 input mutex 后只持其中一把。QoS seq 仍只持配置 mutex。Netfilter hook 使用外层 RCU，rx/tx token 入口显式取 RCU；数据面不取 mutex。auth 的 `update_magic` 仍手动触发；QoS bucket 不随快照复制，速率作为参数传入原 bucket 锁保护的更新，保留 qos_id 槽位复用和 clear 不复位旧 token 余额的语义。
- `/dev/natflow_conntrackinfo_ctl` 默认保留原格式。同一读写 fd 写 `dpi=1` 后按连接输出 `user_ip`、`upload_dir`、十进制 `app_id`、`category_id` 和 `dpi_state`。方向 `0/1` 表示第一组或第二组计数为上传，未知字段为 `-`。与摘链结算共用用户与方向判断，无内核补丁时照常输出。在 `ct->lock` 下取已有 session 的 ID 和状态，锁外查目录。判定顺序为非零 ID → `matched`，packet done → `unknown`，DPI_USE → `pending`，其余 → `untracked`。扫描中禁止切换格式，EOF 后保留选择。回归入口 `tests/dpi/run-corpus.sh [--ipv6] --conntrack`。
- [用户态汇总](../../README.md#dpi-aggregate)用 `tools/natflow-dpi-usage.c`，每轮先读已分配的历史再读一次连接，采样前后复核代次。`--json` 返回 `meta/user_apps/apps`，64 位计数输出十进制字符串，`--top` 在合计后截取。历史启用时用 `dpi=usage`，旧驱动 `EINVAL` 回退 `dpi=1`。只在统计导出中保留超时待摘链业务连接，`expired=1` 在原始 JSON 中对应 `expired:true`。CLI 和前端将其计入 `settling` 与 `total`，排除出活跃连接列表，禁止用秒级 timeout 判断过期。两表采样之间摘链仍可能暂时漏计。测试见 `tests/test-dpi-usage.py`。连接扫描基准用 `natflow-conntrack-dump --dpi --bench N`。
- [未知连接诊断](../../README.md#dpi-unknown)仅在 `dpi=1` 且 `unknown` 时输出 `dpi_end`、`dpi_miss` 和 `dpi_reason`。`--raw` 兼容旧格式，管理端按原因汇总时先筛选再统计，最后截取明细。v1 摘链就绪时可用 `unknown_min_bytes=N` 为 `/dev/natflow_dpi_unknown` 开启最近 128 条达标未知连接采样，默认 0 关闭，换阈值清空，独立于历史表。配套 X-WRT 服务通过 `natflow.dpi.unknown_min_bytes` 在启动或重载时恢复阈值，设备重启不保留样本。管理端 `tools/natflow-dpi-unknown.py` 合看样本和当前连接，不能再叠加历史。关联日志时完整读取一次 `--raw`，用所有 TCP/UDP 五元组查重后再筛选未知连接。旧模块已记录结束原因但未记录无 SNI 标志的连接，重载后可能归入 `no_evidence`，对比新版应排除存量连接。
- [UDP/443 和 UDP/7844 诊断](../../README.md#dpi-quic)仅对已检查的 `unknown/no_evidence` 细分 `dpi_quic`，实际查库未命中和无 SNI 优先。解析进度独立放在 `natflow_t.status` 位 25..27，旧主模块忽略这三位，不能挤占旧主模块读取的未命中来源。在线与摘链共用证据，库 ABI 和包数预算不变。管理端在截取明细前生成 `meta.by_quic` 和 `meta.quic_ports`，旧快照没有细节时不可推断未见 Initial。
- [QUIC 分段观测](../../README.md#dpi-quic-events)由主模块在原方向 DPI 域名检测中按报文计数，`events_clear` 清计数。首次 Initial 查空不算缓存未命中。偏移缺口、缓存未命中、保存失败和内存不足分别记录，允许重叠。不能用这些全局计数直接推导跨核原因或未知流量占比。
- 未知诊断的 `--service tcp/PORT` 或 `udp/PORT` 按原始方向过滤。可选 `--tcp-sizes` 只收集短时 TCP 长度，和 `--with-log` 一样用完整快照查重。端口、长度和同期其他连接都不能独立证明应用。URL 记录默认合并不同源端口，`/proc/sys/urllogger_store/merge_by_sport` 非零时额外比较源端口，便于追踪新连接。保留 `tuple_type=0` 才能与原始五元组核对。
- [前端多视图](../../README.md#dpi-raw)每次刷新调用一次 `natflow-dpi-usage --raw`，返回 `meta/history/connections`，保留未参与排行的连接及双向明细。复核完成前暂存原始行，内存随导出行数增长。[示例](../examples/dpi-usage.mjs)从同一份数据生成全网、各用户应用排行和连接列表，筛选翻页无需重采。
- [X-WRT 设备视图](../../README.md#dpi-xwrt)由 LuCI 另读一次 `get_mac_users`，按当前 MAC 合并 IPv4 和 IPv6 的应用总量，以 `user_ip` 筛选连接。归属缺失或冲突时保留独立 IP。历史和命令行仍按 IP 统计，IP 换用后无法还原原设备。
- 桌面端和手机端的应用排行、用户排行和连接共用一份快照。设备和应用决定概览统计范围，协议和搜索仅筛选连接，列表数量可以小于概览的连接数。切换视图和翻页无需重新采集。
- 连接列表、用户列表和用户 `kickall` 共用 `natflow_ct_scan`。RCU 下按批持桶锁配对取全局表和桶数，4.7 前逐桶锁内复核并复制桶头。禁止跨批保留表指针。扩缩容时允许漏扫或重复。统一用 `natflow_ct_scan_get()` 获取引用并有序复核已确认状态后再访问扩展，调用方用 `nf_ct_put()` 释放。回归见 `tests/test-ct-scan.py`。
- [DPI 连接结算](../../SYSTEM_DESIGN_SPEC.md#ct-final)使用 X-WRT 6.18/7.3 可选 `nf_ct_unlink_api` v1。双向摘链并释放桶锁后立即结算一次，持 `ct->lock` 读取分类，锁外按关联用户 IP 唯一匹配的源方向确定上传。允许 DYING，不保留指针、不按 IP 重查。采样后的在途增量不补差，普通查询仍过滤超时连接，统计扫描不触发 GC。`/dev/natflow_dpi_ctl` 保留 `ct_final=unsupported|busy|ready` 和全局计数，`events_clear` 不清除。无摘链接口时其余功能不变。
- `history_available=1` 时可从 `/dev/natflow_dpi_ctl` 设置 `history_capacity=N`、`history_enable=0|1` 和 `history_clear`。表默认停用，按需分配 4096 个 64 字节节点，按地址族、IP、应用、状态聚合。暂停保留，暂停再清空释放，运行中清空采用 RCU 换表。只读 `/dev/natflow_dpi_history` 可多开，跨代次读取报 `ESTALE` 时整轮重读。满表或桶满继续更新旧键，新增失败和双向流量单列。回归见 `tests/test-history.py`。
- `/dev/natflow_conntrackinfo_ctl` 的精确 `kickall` 命令要求 `init_net` 的 `CAP_NET_ADMIN`，通过内核 cleanup iterator 同步删除除 `IPS_NATFLOW_USER` 和 `IPS_NATCAP_PEER` 外的已确认 conntrack；普通业务流即使关联 fakeuser 仍会删除，fakeuser/NATCAP peer 对象自身保留。PATH 清理后推进全局路径版本并等待在途网络处理。QCA/ZTE 在清理前停止新提交并排空，失败则返回错误，不进入连接删除。传统硬件条目依赖驱动保活撤销。
- `/dev/natflow_userinfo_ctl` 的读列表与 `kickall` 有独立的 per-open 游标，读 EOF 与写成功各自复位。`kickall` 超过时间片时在同一 fd 重试完整命令，读与批量写共用原有 mutex。
- `/dev/natflow_userinfo_ctl` 的 `idle_time` 复用 fakeuser 内部活动 `timestamp` 计算，不要用当前 `no_flow_timeout` 和 conntrack 剩余超时反推。来源学习与单纯保活共用原有 `timestamp`，不增加用户字段；来源学习保留 pre hook 普通包 32 秒、新连接包 2 秒及 vline 8 秒门槛，单纯保活改为 64 秒，为来源学习留出检查窗口。窗口不保证一定有学习机会，普通来源流程的 `USER_BYPASS` 提前退出仍保留；仅有保活回调时页面活动时间粒度变粗。
- 已建立连接的用户保活统一调用 `natflow_user_keepalive(user)`：IPv4/IPv6 慢路径 POST_ROUTING、软件快路径及加速统计回写均接入，包括 `USER_BYPASS`。有效 `offload_keepalive` 回调即使 bytes/packets 都为零也要保活，不增加零增量统计；保留现有 slot/generation/tuple/expected-ct 校验。对存活借用节点按 64 秒节流；配置超时小于 128 秒则使用半个超时、最少一个 jiffy，未知认证用户仍用 300 秒。32 位无符号差值处理回绕，`cmpxchg` 合并并发续期；不学习来源、不生成事件、不创建/重新关联节点。dying 和可检测的 expired 节点不续期，没有流量及有效回调时正常老化。回归入口 `python3 tests/test-user-keepalive.py` 覆盖长连接、零增量回调保活、无回调老化、短超时、回绕、来源学习窗口和并发，不能替代目标设备验证。

### 软件转发与采样

- 启用 ingress 时，命中路径不进入 `natflow_path_slow()`。回退按地址族区分 conntrack、vline 提前退出和普通 PRE_ROUTING，保留入口 path magic、PPPoE 偏移和重学标记。修改入口时用 `tests/test-fastnat-ingress.py` 验证分流，栈占用分别检查命中和回退调用链。
- [PPPoE 回退](../../SYSTEM_DESIGN_SPEC.md#pppoe-收包与记账)保留物理口完整跟踪和反向学习。学习与扣账共用 `natflow_pppoe_ingress()`，要求 PPP 设备带 `IFF_PPPOE` 或 IP 头前有 `PPP_IP` / `PPP_IPV6`。第二次跟踪后核对当前方向的 `rroute[!dir]` 为 PPPoE 且 `ppp[!dir]` 匹配逻辑入口。不写 `skb->cb`，不查询通道。TCP 计数检查与 FIN/RST 失效共用一次预查，UDP 不预查。本机新连接在 PPP 出口确认前补建会话。仅扣回连接计数，保留状态和超时。回归见 `tests/test-pppoe-ingress.py`。
- PPPoE 计数修正以每条连接的逻辑 PPP 收发接口一致、物理口持续记账为前提。已接受跨接口非对称收发时可能多计、存量连接切换隧道且旧 PPPoE 路径仍有效时可能少计，不单独适配。
- [PPE 回注边界](../../SYSTEM_DESIGN_SPEC.md#ppe-reinject)以 MTK RX VLAN stripping 开启为前提。VLAN_HASH 且 WED 禁用时，外部设备方向清除临时索引标签后无标签发送。先清 VLAN magic 再判断标签，旧内核清除存在位后 TCI 可非零。PPPoE 回注检查头部可读性，不额外校验声明长度。重建时先按内层 IP 填好长度，再用 `natflow_pppoe_prepare_xmit()` 将网络头指向会话头，逐段验证见 `tests/test-fastnat-xmit.py`。
- [快表边界](../../SYSTEM_DESIGN_SPEC.md#fastnat)按三种时钟分别处理活动、采样和失败退避。桶忙 `-EAGAIN` 允许后续重试，桶满 `-ENOSPC` 清失败方向的 CHECK 并按整秒差退避约 8 秒。`ff_fail_second` 占用原有两字节空位。
- 路由非 GSO 包超出路径 MTU 时在改写前回退。桥接跳过这项限制，TCP GSO 按路径 MTU 派生 MSS。`NETDEV_CHANGEMTU` 推进全局 path magic。
- path 默认关闭，通常通过 `/dev/natflow_ctl` 的 `disabled=0` 开启。
- `CONFIG_NATFLOW_PATH` 控制 fast path、vline/relay 和硬件 offload 相关能力。
- `natflow_fastnat_node_t` 保留 64/128/192 字节布局。网络序端口对与源、目的端口字段重叠，保持软件和硬件 hash 一致。IPv4/IPv6 校验地址族，先判超时再判入口 ifindex。当前方向软件命中接受恰好 25 秒，保活刷新对端要求小于 25 秒。
- 节点 `owner_cpu` 位于偏移 84，零表示空闲，否则为 CPU 编号加一。总包数在合并速度前对四个 `speed_packets` 求和。建表与认领共用非阻塞桶忙位，同 tuple 优先匹配，归属释放前不可覆盖。
- [CPU 归属](../../SYSTEM_DESIGN_SPEC.md#fastnat-owner)按方向和批次独立。Linux 不保证同一五元组始终同核。保留单写者检查，批次内其他 CPU 的包走 conntrack，可能影响 VLAN 接口计数和硬件卸载门槛判断。批次释放后允许重新认领。
- 报文采样仍按 2 秒或 2 GiB 触发。每个有待结算批次的 CPU 约每 20 ms 扫描 256 个节点。以 `sample_jiffies` 计龄，普通后台补账窗口为闭区间 [3, 8] 秒。失效、CPU 下线、卸载和 `conntrackinfo_ctl kickall` 可提前结算。超过 8 秒丢弃尾量，25 秒只用于转发有效期。补账不续期。批次不持有连接引用，结算时按五元组临时查找，外部删除后立即复用相同五元组不保证隔离。回归见 `tests/test-speed.py`。
- `TRY_OFFLOAD` 先清采样方向的 CHECK，双向校验失败时仅重试失效的对端，按 `-EAGAIN` 处理。保留有效且有 CPU 归属的对端槽，避免持续双向流量反复重建失败。回归见 `tests/test-fastnat-expiry.py`。
- 用户速率统计统一按完整 jiffies 计算 2 秒窗口，字节桶为 64 位，输出保持 u32。读取当前窗口之前的第二个窗口，空闲后的过期采样仅结算累计量。
- `AUTH_BLOCK` 和 TCP 关闭处理按完整 tuple 和路径版本查找并撤销匹配槽。建表写入后复核用户和 TCP 状态。写入与失效同时发生时，两者均按各自所见的节点处理。FIN/RST 漏清时允许软件槽按最后刷新时间自然老化，后续流量或保活可续期。
- 用户限速与 QoS 规则共用连接的 token 标记。保活在回写后使受限连接双向快表过期，取消用户限速时须保留规则约束。
- L1 ingress 延迟 skb 可写化，纯桥且地址和端口保持时跳过 L3/L4 可写检查。克隆 GSO 钳制前解除 `skb_shinfo` 共享，软件分段逐段重建以太网头，MAC 各拷贝 `ETH_ALEN`。普通无标签 Ethernet 单包在头部可写、空间足够且需要重写 MAC 时直接压头发送。通用出口在所有分段就绪后按原始 skb 记一次，硬件接管在交付前记账，硬件回注沿用原记账。`NATFLOW_FF_JIFFIES_REFRESH`（`max(HZ / 4, 1)`）节流更新时间戳。

### Qualcomm 与 ZTE 异步卸载

- 2026-10-27 Qualcomm PPE 使用目标内核 `linux/qca_ppe_natflow.h` API v1/v2，Kbuild
  自动检测后由 `NATFLOW_HAVE_QCA_PPE` 编译独立客户端；不扩展 MTK fake ABI 或
  `natflow_t`。`natflow_async.h` 用 slot owner、64 位发布代次、完整 path generation
  及所持 conntrack 验证异步请求，IPv4/IPv6 节点重写均撤销旧 owner，普通转发不
  取该发布锁。`natflow_qca.h` 和 `natflow_zte.h` 分别负责后端路径、准入和统计。
  QCA 仅准入同 PPE 原生有线 IPv4 TCP/UDP 路由/单侧 NAT，无 zone、
  bridge 或 token control。v2 用新增 submit_encap 入口复制每方向单层 802.1Q、
  PPPoE SID 和 MTU，保持 v1 布局/符号；v1 内核继续只支持无封装。先预持两方向
  uplink/session 再装表，所有项删除后释放预持引用，出口 MTU 计入封装并受物理
  上限约束。回调复核封装/设备/MAC/MTU；PPP/VLAN 事件立即撤硬件，up/change
  推进客户端 generation，重学先清除旧 VLAN metadata。后端双向回滚、每秒
  轮询保活/统计，native nft
  HW 与其互斥；PPE 计 bridge/VLAN，natflow 计 ct/fakeuser。`hwnat=0`、`disabled=1`
  共用控制 mutex，和卸载同步排空请求及回调后再释放软件表。保活的 tuple 查询
  必须命中 ticket 持有的同一 ct。主机测试不替代真机统计/流量验证。
- ZTE ZX279133 使用 `linux/zte_nppt_natflow.h` 的 v2 API 和 `NATFLOW_HAVE_ZTE_NPPT`。
  NPPT 根据 natflow 的双向请求直接编程硬件规则。
  natflow 初始化时可选绑定已加载的 `fnoffload` API，排空回调后释放引用。
  后端缺席时走软件路径。
  共用异步软件槽代次校验，硬件要求 IPv4 TCP/UDP NAT、`AUTH_OK` 和两端记账。
  双向请求使用相同入口、出口及报文动作描述，ZTE 后端决定端口组合准入。默认准入
  LAN ↔ WAN，配套后端的 `lan_lan_offload=1` 可实验准入无标签的 LAN ↔ LAN，
  WAN ↔ WAN 走软件。QoS/用户 token 流保持软件转发。策略写入在完整命令
  校验并准备更新后、实际应用前排空。半行、空白、被拒绝的命令和 `print_zone`
  跳过排空。zone 写 mutex 串行校验到提交，排空时不取规则自旋锁。
  排空失败返回 `EIO` 并保持旧策略，分段写失败后重试完整命令。
  模块退出才强制断开回调，硬件删除继续重试。
  支持物理 WAN 和直接挂在该端口的 macvlan PPPoE，以及单层 802.1Q。每方向复核
  封装和 MTU，PPP 核对当前 SID、对端 MAC 和下层设备。macvlan 的直接下层和当前
  MAC 须匹配已学习的物理出口和发包源 MAC。NPPT 增量回填 ct、用户和匹配的
  PPP 接口，驱动上限 512 条双向连接。配套内核准入 WAN 型 DSA 端口的无标签 IPoE
  和 PPPoE，按端口传输 VID 下表。PPPoE 叠加 VLAN 和该 WAN 口线路用户 VLAN 走软件。

### 统计和卸载标记

- `NATFLOW_USER_BYPASS_BIT` 固定为 15，对应 Linux `IPS_HW_OFFLOAD_BIT`。natflow
  镜像通过构建配置排除 flowoffload 模块。conntrack 显示和 SNAT 端口复用沿用内核语义。
  `natflow_ifname_copy()` 使用固定 IFNAMSIZ 和零填充，兼容旧内核和 Linux 7.3。
- keepalive 的 VLAN 统计通过内核 VLAN 索引按底层设备、协议和 VID 查询，
  不扫描 netdev 列表；结果须匹配原 `real_dev`，拒绝 master 上的 VLAN，
  802.1Q/802.1ad 相同 VID 分别记账。查询及统计使用保持在同一 RCU 临界区。
- PPPoE 路由接口统计只改模块：`natflow_t` 在 `rroute` 后新增 8 字节
  `ppp[2]`（ifindex），随后才是 `app_id` 和 DPI 字段；DPI 保持结构末尾。
  PRE 从实际 PPP
  入口学习反方向出口，IP POST 从真实 out 学习当前出口。IPv4/IPv6 keepalive 独立于
  account_netdev 给逻辑 PPP 补 RX/TX；仅 routed PPPoE L2 路径补账，bridge
  与原生 L3 PPP 不重复计数。慢快输出另计采样当前包，跳过已原生接收的 PPP
  RX。不使用 PPP 锁或 generation：补账按保存的 ifindex 在 init_net 查找，
  找不到、设备不可用或缺少 tstats 时只跳过统计，不阻塞 fast path；ifindex
  被复用后可能使用新接口。需 PPP 使用 dev->tstats；旧 PPP 私有计数、硬件
  缺少增量、未上报尾量和 PPP idle time 不在补齐保证内。回归入口
  `python3 tests/test-ppp-accounting.py`，不能替代设备流量验证。

### MediaTek 与 Airoha

- 2026-10-16 Airoha NPU 无线开关：配套内核导出 `NATFLOW_OFFLOAD_AIROHA_NPU`
  与 `FLOW_OFFLOAD_PATH_WLAN_CHANGE` 后，`hwnat_wed_disabled` 默认 0，并在
  IPv4/IPv6 的硬件路径中传递 WED_DIS。非零强制软件 extdev；控制写入在
  `natflow_wlan_mode_lock` 下布尔化、推进 path magic 并同步后端撤流，错误
  直接返回且不回滚 generation。设备加入 PPE 缓存后重新同步模式，覆盖
  模块重载及上次切换时没有原生接口的情形；无线 owner/peer 由配套 mt76
  维护，NPU/WDMA 出口与统计限制不变。
- 2026-10-16 MTK WED 模式切换复用 `natflow_hwnat_wed_disabled_set()` 控制入口，
  以 mutex 串行、布尔化写入，仅在值变化时推进 path magic。旧软件关联必须
  重学，已有硬件项由后续 keepalive 异步撤销；不要将控制命令成功解释为已
  同步清空 FOE。Airoha 分支继续执行其同步后端通知。
- 2026-09-28 fake HWNAT 编译条件统一为 `NATFLOW_HAVE_HW_OFFLOAD`：
  `CONFIG_NET_RALINK_OFFLOAD`，或 `NATFLOW_OFFLOAD_HWNAT_FAKE` 配合
  `CONFIG_NET_MEDIATEK_SOC`/`CONFIG_NET_AIROHA`。
- 2026-09-29 AN7563 SRAM-only 集成由 995 内核补丁在
  `CONFIG_SOC_AIROHA_AN7563` 下导出 `NATFLOW_OFFLOAD_AN7563_SRAM_HASH`；natflow
  自动选择 512 项、4-way 表和 AN7563 hash，无需包 Makefile 传入私有 `CONFIG_`
  宏。tuple mixer 后按 7-bit 分段异或折叠并左移 2，与 PPE SRAM Hash0 mode 1
  完全一致；不执行通用 `hash ^= hash >> 16`，也不应用 MT7621 skip bucket。
  驱动关闭 SRAM Hash1/DRAM，校验 natflow 的 `base + way` 后直接写该 SRAM
  槽位，目标槽位已有 owner/BND 时拒绝覆盖。AN7563 PPE 在 datapath 初始化时
  以 CPU-direct 模式启用，不依赖 NPU；支持 IPv4 HNAPT、无 NAT IPv6 5T、
  单层 802.1Q、PPPoE、bridge 和 MTK DSA。当前配套 995 可选分配 QDMA
  ACNT0 回传统计；资源不足或读取失败的流仍可 offload，只保活无有效增量。
  包只关闭 extdev 分支，Wi-Fi 单边流保留软件 fast path。
- 2026-10-09 MT7987 SDK 集成由 995 内核补丁导出
  `NATFLOW_OFFLOAD_MTK_HNAT_16K_4WAY`；natflow 自动选择 16384 项、4-way
  表，保持与 SDK HNAT hash mode 1 一致，不通过包 Makefile 传入平台宏。
  X-WRT 6.18 的 995 与 natflow 均把 MT7987 纳入默认 16K、4-way 平台。
  旧 SDK 的 `NATFLOW_OFFLOAD_MTK_HNAT_8K_4WAY` 仍覆盖芯片默认值；回注
  magic/hash mask 根据实际表容量选择，16K 为 `0xc000`/`0x3fff`。
- 2026-10-08 MT7987 SDK 支持 Ethernet 与软件 extdev 间的单边硬件 offload：
  extdev 入方向的 `skb->mark/hash` magic 由 QDMA TX 转为 PPE0 FPORT；非 DSA、
  无 VLAN metadata 的包临时插入 VLAN 1 供 PPE parser 识别，真实出口 VLAN 仍由
  FOE 决定。FOE source port 使用 QDMA；反方向 FOE destination port 使用 PDMA/CPU，
  驱动在 `HIT_BIND_FORCE_TO_CPU` 时恢复 natflow hash，再由 natflow 转给 extdev。
  WED 元数据路径和 extdev-to-extdev 仍不由该后端接管。

### 设备事件、用户引用与 vline

- 启用 `CONFIG_NETFILTER_INGRESS` 时，path netdevice notifier 为合格设备排队
  执行 feature 更新；工作项在 notifier 返回后，按 ethtool feature-set 语义
  从 `wanted_features` 清除 `hw_features` 支持的 GRO/GRO_FRAGLIST、GSO 和全部
  TSO 变体，并调用 `netdev_update_features()`，避免在 `NETDEV_UP` 链内同步改变
  上下层设备的 feature 传播状态。
- 新内核的 `hash:mac` 会拒绝没有 Ethernet `skb->dev` 的包；`ip_set_test_src_mac()` 仅对已经设置且长度至少为 `ETH_HLEN` 的可信合成 MAC header 临时关联静态 Ethernet 身份，并在同步查询后恢复原 `skb->dev`。真实设备或不完整 MAC header 不会被替换。
- fakeuser 的 `ifname` 归 user 模块维护且规格依赖 path：普通 TCP/UDP 单播由 user pre hook 通过 `rroute[!dir]` accessor 同步，original 覆盖用户主动连接，外网主动连接在已关联用户后的 LAN reply 方向仅当 fakeuser 地址与 reply 源地址一致时刷新来源，避免 LAN-to-LAN/hairpin 污染，且不进入认证；空 ifname 绕过活动节流先尝试补齐。Ethernet 且 MAC header 有效时记录真实源 MAC；L3-only 入口生成确定性的本地管理单播伪 MAC并写入 `fud->macaddr`，IPv4 为 `02:00:<IPv4 四字节>`，IPv6 由地址 xor 和固定 seed jhash 派生。广播、组播和 ICMP/ICMPv6 保持 NETDEV ingress 原有校验及早退顺序，只在对应分支内由局部包装器独立校验 IP 长度及 IPv4 checksum 后调用 user 专用入口；入口接受 LAN zone 设备或其 bridge slave并使用同一真实/伪 MAC 规则校验已有 fakeuser，只查找、不创建，MAC 不匹配时不更新 ifname，验证后记录原始 `skb->dev` 并在变化时发布事件。ARP 不经过该入口；path 未启用或未启用 NETDEV ingress 时字段允许为空。
- synthetic fakeuser 创建必须在修改 extension 元数据前拒绝已确认的非 `IPS_NATFLOW_USER` conntrack，并在 `nf_conntrack_confirm()` 后重新读取和验证 winner，之后才能访问 fakeuser 尾部或把它关联为 `master`。
- `natflow_user_uskbs` 的 per-CPU 缓存由 `__alloc_skb()` 分配，退出时在停止相关 hook 后用 `kfree_skb()` 回收，确保数据区和附属资源一并释放。
- `natflow_user_get(ct)` 返回 master 链上的借用指针，不增加引用，调用方保持所属 ct 存活且不得直接 put；PRE_ROUTING reply 源地址不匹配时只退出。`natflow_user_find_get[6]()` / `natflow_user_in_get[6]()` 才返回需要 `natflow_user_release_put()` 的独立引用，不能混淆两类接口。
- IPv4/IPv6 relay 的目标 fakeuser 查找引用必须覆盖所有退出路径；同侧回退内核路由也必须 put，避免逐包泄漏引用。
- IPv6 ND relay 在接管原包或复制 skb 后，拉取/可写化失败须释放当前 skb 并保留原 verdict；`NF_STOLEN` 原包由模块回收，副本路径不影响内核持有的原包。
- plain vline 的 NOARP link-local NS→NA 模拟回复先验证 target 再改长度，用 skb_put/trim 保持 tail/len 一致，更新 IPv6 payload_len 和 Target LL option；DAD 回复 ff02::1 且 solicited=0，准备失败时 drop。
- ND relay 选项长度使用 unsigned int 计算 `len * 8`，通过 IPv6 payload_len 内的剩余长度遍历，不能用 u8 保存字节长度，也不能将 skb 尾部 padding 当成选项或 checksum 输入。
- 字符设备初始化必须返回并记录 `class_create()`/`device_create()` 的真实 `PTR_ERR()`；zone/path netdevice notifier 注册返回值必须检查，失败时中止初始化并只回滚已经成功注册的资源。
- `NETDEV_UNREGISTER` 必须在任何动态分配或 work 排队之前无条件推进 path magic；正常 work 和 allocation/queue failure 的同步 fallback 都要经过 `synchronize_net()`，保证旧 generation 的在途 fast-path 读者退出后才释放设备引用。

### 共享 L7 与分类

- [独立识别库](../../README.md#dpi-library)采用 [ADR-0010](DECISIONS.md#adr-0010)。启用 `CONFIG_NATFLOW_DPI` 生成两个模块。`make dpi-lib` 使用目标主模块的符号表单独构建库。运行时 `enable=1` 且 `library_loaded=1` 才激活 DPI。接口和状态版本均为 1，变更编码时须同步检查兼容性。
- 主模块用 RCU 保护回调，注销等待在途读者。连接不保存库指针。缺库期间来包结束已有 DPI 等待，保留 URL/ACL 独立等待。空窗无包的连接保留状态。保留首个 `app_id`、队列及历史。只读 `/dev/natflow_dpi_catalog` 跨换库保留 ID、名称、类别，最多 4096 项，旧 ID 不得复用。`library_generation` 表示装卸代次，事件 `generation` 仍取目录修订号。
- 主模块的[应用 ID 索引](../../natflow_dpi_provider.c)随目录注册构建。新识别只查当前库，连接快照查保留旧 ID 的累计目录。分组起点只用于预测下标，必须核对完整 ID，失败回退到对应表的二分查找。保留稀疏和 32 位 ID 支持，改动后运行 [test-dpi-index.py](../../tests/test-dpi-index.py)。

- `CONFIG_NATFLOW_URLLOGGER` 控制 URL logger、Host ACL 和相关 sysctl。
- L7 shared hook 固定注册 IPv4、IPv6 和 bridge `NF_INET_FORWARD`；URLLogger 和 DPI 共享该完整 FORWARD pipeline，由 active consumer mask 独立启停。`CONFIG_NATFLOW_DPI` 另注册 IPv4/IPv6 `NF_INET_LOCAL_IN` DNS-only 入口，只处理 conntrack original tuple 为 TCP/UDP 目的端口 53 的 original query，不运行 URL/Host ACL、HTTP/TLS/QUIC、其他 packet machine 或 LOCAL_OUT。
- [DPI 实现规格](../../SYSTEM_DESIGN_SPEC.md#dpi)和[审查清单](DPI_IMPLEMENTATION_CHECKLIST.md)优先于早期草案。识别库默认版本 19，固定目录修订号 17，包含 26 个协议、343 个应用和服务、1331 条域名规则（785 条精确、546 条后缀）。[v7](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md#im-v7) 增加 QQ SSO 12/13 和微信 MMTLS TCP 特征，复用来源 23/37、原检测预算和连接状态。微信增加 10 个精确主机名，未登记的 `weixin.qq.com` 子域仍回落到 QQ。[v6](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v6) 只补充三个 GitHub 精确主机名，保留 Copilot 独立分类，不扩大到整个 `githubusercontent.com`。库注册前建立两个 1024 桶索引。用完整名称查精确桶，失败才按末两个标签查后缀桶。首尾取样哈希只筛候选，仍逐条验证完整规则和标签边界。逆序头插保证最长后缀优先，规则内嵌 u16 下标。见[域名回归](../../tests/test-dpi-domain.py)。元数据按公开 ID 严格递增，协议前缀还按内部协议号索引。新增应用时同步[固定目录](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md#app-catalog)、内核与工具头、控制口测试和双栈用例。共享域只允许具体服务主机名精确匹配。ChatGPT（`0x6001`，类别 15）只匹配 `chatgpt.com` 及其子域。OpenAI API（`0x6010`）只匹配 `api.openai.com`。`docs.qq.com` 等精确项优先于已有父域，未登记的子域沿用父域。目录修订号与 v3 事件格式版本分别维护。识别只用于审计，控制口支持开关、`events_clear`、历史统计与未知连接采样命令，动态规则命令返回 `-EINVAL`。
- 用户希望识别库优先覆盖热门 App。评估扩库时同时检查缺少的应用和误归到通用父域的流量。以应用专属接口、媒体端点和可验证的报文证据为依据。单台设备访问量大的企业网站、共享 CDN 和裸 IP 不作为独立热门 App 的依据。保留历史 ID。
- [v19](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md#wechat-v19) 结合 agent-wechat 和 nDPI 样本增加 42 个微信精确主机名和 1 个企业微信文件主机名。不要扩大到腾讯的共享父域。微信通话中继仅识别原方向、完整且结构与 CRC32 均通过的 UDP 登记包，来源 37，依赖 `CONFIG_CRC32=y`。不推断通话类型、客户端或用户操作。
- [v18](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md#games-v18) 追加 16 款游戏（`0x3020` 至 `0x302f`）。游戏载荷沿用来源 37。原方向需整包可见，端口或共享帧头不能单独判定。未认领状态的 bit 8 保存英雄联盟手游 UDP 请求线索，低八位候选继续有效，回复只读四字节。不要将线索位当成候选类别或已认领机器。回滚 v17 会丢弃线索并继续原有检测。
- [v17](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md#apps-v17) 新增红果短剧、剪映、微信输入法、今日头条、番茄小说，增加资讯阅读（22）与工具（23）。腾讯视频与微信视频号同用 `video.qq.com`，按完整主机名区分。`fqnovel.com` 等共享域名暂不归给单个 App。
- [v16](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v16) 用 `gvt1.com` 后缀识别 Google 下载。企业微信、支付宝静态资源、华泰证券只匹配列出的主机名。保留微信、QQ 邮箱及腾讯企业邮箱的独立分类。静态资源不用于判断交易或调用方。
- TCP/993 的 IMAPS 和 TCP/995 的 POP3S 复用机器 4、状态 1。原方向 ClientHello 与回复方向 ServerHello 都通过结构检查后，按原始目的端口推断服务。优先保留已经命中的具体应用，不据此推断客户端。旧快照中的提示无法追认为双向握手命中。
- [v15](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v15) 对联想的 `lenovomm.cn`、`lenovomm.com` 和招商银行的 `cmbchina.com`、`cmbimg.com` 按标签边界匹配。Intel 通用服务、vivo 浏览器和 OpenAI 下载仅匹配登记的完整主机名，保留驱动助手、应用商店和 API 的独立分类。
- [v14](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v14) 新增 Google Cloud Storage 和腾达服务，补充 Apple、vivo 通用服务。四个端点只匹配完整主机名，不能根据共享云存储端点推断下载客户端。
- [v13](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v13) 只补充 25 个 vivo 精确主机名，复用服务和应用商店 ID。库版本与目录修订号独立，未登记的 vivo 子域不自动归类。
- [v12](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v12) 补充 MQTT 3.1 和格力智能家居。格力使用四个精确域名和原方向 TCP 发现或 MQTT CONNECT 载荷特征。厂商前缀只校验报文中的 12 位标识，不能单凭 MAC、端口或 DNS 查询判定应用。ABI 和状态版本均为 1。
- v12 的 `FOXMAIL`、`QQ_MAIL` 和 `TENCENT_EXMAIL` 分别指已登记的服务主机。
- [v11](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v11) 新增 93 个应用和 485 条规则。京东按完整主机名，物流、支付和金融分列，`cloud.jd.com` 保持未知。微信支付的两个商户接口优先于 QQ。百度地图、Cursor VM 和公共 SDK 单独计数。日志回放按有效主机名记录计，不能推算连接或字节覆盖率。只在服务器端汇总频次，避免收集用户、路径和查询参数。
- [v10](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v10) 新增 24 个应用和 65 条域名规则。区分 Apple PCC、Cloudflare NEL、WARP 和 Tunnel。腾讯共享资源和遥测不推断为 QQ 或微信。新规则只使用已有域名入口，v8 或 v9 可单独换库，旧目录条目保持不变。
- [v9](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v9) 参考 nDPI 追加 48 个应用和 115 条域名规则。GitHub 发布附件、Actions、Packages 和 Copilot 分开处理。Proton 服务只按各自端点判断，不匹配整个 `proton.me`。不改变旧 ID 与类别、检测预算、库 ABI 或状态版本。可在 v8 主模块上单独换库。
- [v8](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v8) 增加 Google 相册（`0x702d`）和 Cloudflare Tunnel（`0x702e`）。`ap2.googleusercontent.com` 等共享端点只归 Google 通用服务。主模块仅对原方向 UDP/7844 增加 DPI 域名解析，按 original tuple 选择入口，不给 URL/ACL 分发，不按端口或 IP 定应用。UDP/443 仍共享。只换库时旧主模块无法检查 UDP/7844。先更新 `natflow-dpi-usage` 和 `natflow-dpi-unknown.py`，旧版对 UDP/7844 的 `dpi_quic` 校验会导致整次读取失败。运行时换库不追溯已结束的识别。
- URL/DPI 开关不遍历连接。关闭 DPI 或缺库期间，下一包经过 L7 时结束已有 DPI 等待，`events_clear` 的临时暂停不触发此清理。`IPS_NATFLOW_L7_HANDLED` 是全部活跃 consumer 完成后的提示，开关变化不会重新激活这些连接。`NF_FF_L7_USE`、`NF_FF_DPI_USE` 参与 busy mask，三个 done 位分别记录完成状态。DPI packet 终态在连接锁内同时结束 DPI domain，URL 和 Host ACL 独立完成。
- `app_id` 是唯一常驻分类结果。其后 12 字节包含双向 byte counter（4 字节）、双向 packet counter（2 字节）、快表重试时间（2 字节）和自然对齐的 `dpi_automaton`（4 字节）。低 16 位由识别库解释，位 16..22 保存首次 HTTP/TLS/QUIC 域名未命中来源，位 23 记录完整 ClientHello 无 SNI，位 24..31 保存检测结束原因。命中清整个字，未命中保留高半部。清上下文不得覆盖 `ff_fail_second`。`ppp[2]` 位于 `app_id` 之前。
- RDP、SOCKS、WhatsApp 和加密邮件（IMAPS、POP3S） 使用认领状态。`ct->lock` 串行化同一连接上的 packet 状态机、预算、结果和终态，首个非零 `app_id` 生效，事件在锁外分配。没有 conntrack 销毁事件时，不可由 arm/clear 差值推算活动连接数。
- [报文分发预筛](../../tests/dpi/cases/dispatch.cases)只影响当前包，不缩减连接候选掩码。HTTP 只解析原方向且满足长度和方法前缀的请求。保留 IMAP 数字和小写开头、SIP/RTSP 回包和后续包检测。新增签名时复核最短可见长度、允许的首字节及方向，防止预筛漏掉新规则。
- 逻辑端口取 original tuple，reply 只进入 DPI packet consumer。DNS 查询和响应校验首问结构，根域和含下划线的查询也可识别为 DNS。查询仅在 `NATFLOW_L7_FEATURE_HOST` 有效时查域名，命中增加 `dns_app_intents`，不把目标品牌写到 DNS 流。本机 DNS 经 REDIRECT 后仍按原始目的端口 53 判断。
- TCP SNI 检测依赖可见的 ClientHello，不要求看到 SYN，也不限定 443 端口。TCP/993 和 TCP/995 已覆盖带与不带 SNI 的对照测试。TCP 和 QUIC 只在完整 ClientHello 无类型 0 扩展时记 `no_sni`。有域名查库未命中时优先 `domain_miss`。截断、空 SNI、错过握手等缺少证据时为 `no_evidence`。旧版 `budget/none` 无法细分，不得单凭端口认定应用。
- [未知连接提示](../../README.md#dpi-hint)仅用于用户态诊断。保持 `tools/natflow-dpi-usage.c` 和 `tools/natflow-dpi-unknown.py` 的规则一致。邮件和文件传输检查 TCP 的 `no_sni` 或 `dpi_miss=tls` 和原始目的端口。Telegram 提示仅适用于 `no_evidence`、双向计费非零、原始目的地址落在官方 IPv4 或 IPv6 段的 TCP/80、443、5222。`dpi_hint` 不参与历史、排行和策略。快照未提供 ALPN。
- 库 v3 对仅在报文路径查过但未命中的 HTTP Host 以 `app_id=0, source=HTTP` 回传。主模块在已有锁内记录首次未命中，不终止识别。TCP packet-only 路径为 HTTP 应用准备最多 512 字节，普通协议解析限于前 96 字节。普通 UDP 载荷长度为 121..299 字节时完整拉取，内建 CRC32 时还覆盖 97..120 字节。爱奇艺候选仍限定 121..299 字节。网络协议先于 STUN，NFS 先于 WireGuard/uTP，修改顺序要复测签名冲突。
- FORWARD 的 DPI packet 每方向最多检查 4 个载荷包，合计等待 8 个载荷包。已耗尽方向的后续载荷仍推进总数。第 8 包先尝试识别再判耗尽。DNS 协议解析与 `packet_inspect_*` 同受方向预算限制，锁内 QNAME 匹配只记录意图。无 payload 的 TCP 包参与 FIN/RST 和包数检查。acct 双向总数超过 256 也会结束正在等待的 DPI。URL/Host ACL 等待仍可阻止快转发。缺少 acct 时未耗尽的上下文可保留到连接结束。
- `matches` 在排队前统计，`events` 仅计成功入队。无 reader 或未设置缓存计入 `events_suppressed`，队列满或分配失败计入 `events_lost`。`events_clear` 暂停生产并等待在途 hook 后清事件和分类计数。测试模式和历史范围见[语料说明](../../tests/dpi/README.md)和[状态机设计](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md)。

### 事件采集与配套软件包

- [X-WRT 应用识别](../../README.md#dpi-xwrt)的 UCI、init 和 LuCI 位于配套 feed 的 `natflow` 与 `luci-app-natflow-users`。`kmod-natflow-dpi-lib` 提供单独换库服务，失败时仅在内存中回滚。`natflow-dpi-usage` 各轮读取一次目录供历史和连接共同查名，装卸代次改变整轮重试，旧内核使用内置名称。`natflow-auth` 持有 `natflow.dpi`，默认关闭，缺少摘链支持只用当前连接。服务重载不得清除历史或强制修改已分配表的容量。

- `/dev/natflow_userinfo_queue`、`/dev/natflow_urllogger_queue` 和 `/dev/natflow_dpi_queue` 只允许一个 reader，默认 cache 为 0；三者都使用 reader count + cache limit 控制入队，reader 打开时清空残留队列并要求同一个 O_RDWR fd 写入正数 `cache=N` 才缓存新事件，最多缓存 N 条，队列满时丢弃新事件；写入 `cache=0` 或关闭 fd 会关闭缓存并清空未读事件；未知 queue 写命令返回 `-EINVAL`。三个队列 `read()` 空队列都返回 0，不挂起，不返回 partial record；用户 buffer 足够时单次 `read()` 可返回多条完整记录，`poll()` 在有可读事件时返回 readable。URL logger 的 `memsize_limit/memsize/count_limit` sysctl 已废弃，`count` 只观测当前待读 URL 记录数；DPI 不再有固定 1024 事件上限。DPI 事件 `timestamp` 是 uptime 秒数，与 URL logger 一致；事件 ABI 为 v3 固定头，original tuple 的 `family/l4proto/tuple_dir/sport/dport/sip/dip` 保持稳定连接身份，新增 `evidence_dir` 记录实际命中 packet 的 original/reply 方向。URL 输出 v2 `natflow_urllogger_event_hdr` 加不带结尾 NUL 的 `host + uri` payload；userinfo 输出 v3 固定头 `natflow_userinfo_event_hdr`，尾部 `ifname[IFNAMSIZ]` 记录 path 学习到的用户侧三层入口设备，字段语义与 `/dev/natflow_userinfo_ctl` 文本快照一致。
- 2026-08-27 OpenWrt userinfo 分发：`natflow-userinfo-eventd` 独占 `/dev/natflow_userinfo_queue` 并同步投递 `/sbin/hotplug-call userinfo`；`ACTION=start/reload` 要求 consumer 全量协调当前快照，`update` 携带 v3 用户字段并只处理单用户，`stop` 在 reader 关闭后清理状态。simple QoS 是 hotplug consumer：全量与增量通过文件锁串行，未匹配规则也写 `set-token-ctrl <ip> 0 0`；兼容 `natflow-simple-qos` init 不再持有 daemon。

### 内核兼容与数据面审查

- 慢路径依赖 Linux 原生 Netfilter、conntrack、NAT、路由和 bridge 行为，fast path 不能破坏慢路径回退。
- 旧内核兼容是项目价值的一部分，修改 API 适配时要确认版本分支。
- ipset 的 `region_lock` 由 Kbuild 优先探测目标内核 `ip_set.h` 设置 `NATFLOW_HAVE_IP_SET_REGION_LOCK`（未找到头文件时回退到 5.4.24/5.5.8/5.6+ 版本判断，且尊重 `EXTRA_CFLAGS` 显式覆盖），普通增删和查询补写共用 `natflow_ip_set_update()`；Linux 6.5+ 下 `natflow_ip_set_test()` 依赖调用方已处 Netfilter/RCU 读临界区。回归见 `tests/test-ipset.py`。
- 非 seek 字符设备使用 `natflow_no_llseek()` 保持 `-ESPIPE`，不要直接依赖新旧内核是否暴露 `no_llseek`。
- 热路径要优先考虑性能、RCU/锁语义、skb 可写性、校验和、MTU、TTL/hop-limit、VLAN/PPPoE 和设备生命周期。
- `inet_proto_csum_replace*()` 的 `pseudohdr` 只对 IP 地址等伪首部字段传 true；端口 NAT 和 DHCP flags 修改必须传 false，避免污染 `CHECKSUM_PARTIAL` 种子。
- QoS 的 IPv4 和 IPv6 IP/CIDR 匹配均须检查 user/remote 各自的 l3num；不能把 IPv6 联合体按 IPv4 地址/掩码解释，空字段和 ipset 仍保持原语义。
- QUIC crypto/HKDF/shash 临时缓冲由 L7 per-CPU `natflow_l7_quic_crypto_ctx` 持有，避免包处理路径栈膨胀和 `CONFIG_VMAP_STACK` scatterlist 风险。初始化时按 `crypto_shash_descsize()` 返回的大小为描述符预留上下文，逐包复用，兼容缺少 `HASH_MAX_DESCSIZE` 的 Linux 4.15。crypto 初始化失败只禁用 QUIC hostname parser，不导致 URL logger 或 L7 初始化失败。
- L7/DPI 数据面栈预算按入口到 consumer 的整条调用链评估，不按单个函数帧孤立评估；HTTP host view 可携带原始 Host 和 `host_flags`，URL/DPI consumer 在边界 normalize，已规范化的 URL/ACL/DNS host 走 DPI normalized classify，URL record 分配失败的 `urllogger_acl_lookup` 大对象只应出现在异常 fallback。
- 完整 L7 构建要求 `THREAD_SIZE >= 8192`；Kbuild 对 L7/DPI/URL consumer 数据面对象设置 512 字节单函数栈帧上限。2026-07-18 使用 x86_64 GCC 9.4、PATH+URLLOGGER+DPI 配置生成 `.su`：最大单帧 360 字节；显式传递 narrowed consumer mask、复用入口 packet view 后，模块内部最坏累计链由约 1936 字节降至约 1624 字节，不含 hook 上游和外部内核函数栈；8 KiB 目标仍需按实际工具链生成 `.su` 并做运行时栈余量验证。
- 2026-07 对 `e3c6601..5430b33` 的提交审核结论：本仓库风格是慢路径保持 Linux 原生语义、fast path 做机会性加速；新增能力后通常继续收紧边界、资源归属、RCU 和 ABI 文档。
- 包处理路径访问头部前必须先证明数据可读，写 skb 前必须确认可写；`pskb_may_pull()`、`skb_try_make_writable()`、`skb_cow_head()`、trim/csum 后要重新获取 `iph`/`l4`/payload 指针。
- TCP L7 的完整 host payload 必须先 pull 再可写化；完整 pull 失败也要刷新 view 指针，并保留已拉取的 DPI 前缀供独立 packet consumer 使用，不能把 skb 总长度当作线性长度。
- TLS/QUIC per-CPU cache 节点显式保存 l3num，attach 查重和 detach 查找均先匹配地址族，再读取地址联合体，避免 IPv4/IPv6 串流。仅检查本 CPU 缓存。需要跨包拼接 SNI 时，同方向分段换核可能导致域名查找缺失。[QUIC 双栈对照](../../tests/dpi/README.md#quic-cpu)。
- QUIC CRYPTO 仅将连续前缀交给 TLS。后段可先到，在前缀之后 4 KiB 内暂存最多 8 个区间，每条流的 CRYPTO 数据上限 32 KiB。前缀为空时仍可占用缓存槽。重叠字节不一致则停止解析。缓存和解析器移交同一缓冲区的所有权。恢复计 `quic_gap_recovered`，超出窗口或区间已满且无法合并时跳过后段，计 `quic_gap_skipped`。恢复和缓存重组可重叠，均不代表命中应用。
- WEB 认证 payload 读取通过 `natflow_auth_tcp_payload()` 验证 IP/TCP 长度并拉取所需范围，GET/POST 只拉取最多 5 字节，WeChat 扫描拉取完整 payload 且 URI 比较要求至少 31 字节；pull 后重新获取头部指针。
- `natflow_auth_convert_tcprst[6](skb, bridge)` 返回转换结果，调用方失败必须 drop；转换先保证可读并解除整个克隆数据区共享（包括 shared_info），trim 后重新获取头部，清 GSO，重建 checksum 状态并同步 PPPoE length。
- 认证/Host ACL 的独立 TCP 回复用 `skb_copy_expand()` 后仍继承原包 GSO 和头偏移；重建头部及软件 checksum 后，发送前必须调用 `natflow_tcp_reply_prepare()` 重设 transport header、清 GSO 并标记 `CHECKSUM_NONE`，避免短回复误入分段路径。
- 策略模块在等待认证、URL/SNI/QUIC 解析、L7 原生协议机器或 Host ACL 决策时必须设置对应 busy bit，完成后再清除，避免 fast path 提前接管。
- 控制面写、数据面读的共享对象优先采用“mutex 串行构造新对象 + RCU 发布 + grace period 后释放”的模式；临时 cache、skb/data buffer 必须有清晰唯一 owner，attach 成功后调用方不要再释放。
- 所有外部输入和内核状态值都按不可信处理：`sscanf` 要有宽度，字符串要保留 NUL，zone id、ifindex、TCP state、QUIC/TLS 长度字段都要先做边界检查。
- PPPoE bridge 场景会临时调整 `skb->protocol`、`network_header` 和 data 指针；任何等待更多数据、drop、reset、redirect 或错误返回都必须走统一恢复路径。

## 常用验证

- 文档检查运行 `git diff --check`，新增链接需确认目标与锚点存在。
- [宿主机测试](../../tests/README.md#host)覆盖控制输入、QoS、快表、统计、PPP、用户保活与 DPI 样本格式。Lua 测试另需配套软件包。
- [构建指南](../../tests/README.md#build)包含八组矩阵、无 ingress 模拟和独立 DKMS 源码构建。缺少目标内核构建树时记录实际覆盖范围。
- [隔离环境验收](../../tests/README.md#forwarding)区分软件转发、驱动回写和性能对照。平台相关结论附内核、配置和设备。

## 记忆维护协议

智能体完成任务时按影响面维护记忆：

- 改了用户可见行为：更新 `README.md`。
- 改了内部流程、状态、兼容约束或数据结构：更新 `SYSTEM_DESIGN_SPEC.md`。
- 改了智能体协作方式或后续任务入口：更新 `AGENTS.md` 或 `docs/agent/WORKFLOW.md`。
- 做了长期架构取舍：更新 `docs/agent/DECISIONS.md`。
- 发现关键事实可压缩成后续上下文：更新本文件。

记忆应该短、准、可验证。不要把临时推测、未确认结论或长篇源码复述写成长期记忆。

## 后续工作展开方式

有了智能体仓库后，后续任务应从“补上下文”变成“执行闭环”：

1. 用 `docs/agent/TASK_TEMPLATE.md` 描述目标、边界、验证标准和交付物。
2. 对齐 `docs/agent/ROADMAP.md` 中的目标和优先级。
3. 智能体读取本文件、相关源码和规格。
4. 智能体实施最小改动并运行验证。
5. 智能体把新增事实写回对应记忆文件。
6. 下一轮智能体从更新后的记忆继续工作，不从零开始。
