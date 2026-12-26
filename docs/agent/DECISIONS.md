# 智能体决策记录

本文件记录需要后续智能体长期遵守的仓库级决策。小型实现细节不要放在这里。

[文档地图](../README.md) · [当前行为](../../SYSTEM_DESIGN_SPEC.md) · [路线图](ROADMAP.md)

早期 ADR 记录作出决定时的背景。涉及动态 DPI 规则、通用 detector 和应用映射的旧方案已由 ADR-0009 更新。现行接口见 [DPI 手册](../../README.md#dpi)。

## 2026-12-26 PPPoE 重复记账修正复用已学习的路径

为保留桥接、vline 透传和反向学习所需的物理口跟踪，在逻辑 PPP 口第二次跟踪后
按连接方向修正计数。复用反向二层路径和逻辑接口索引，不增加逐包标记或通道查询。

接受两种[计数偏差](../../SYSTEM_DESIGN_SPEC.md#pppoe-收包与记账)，不为此增加额外状态。
同一连接经不同 PPP 接口收发时可能多计。沿用同一连接切换到其他 PPP 隧道且旧
PPPoE 路径未失效时可能少计。按连接分流且每条连接收发对称的多 WAN 仍在适用范围内。

## 2026-12-25 在用户态合并历史和当前连接

移除 `409dc44` 引入的内核汇总设备及其可用标记。应用需要同时展示连接、每用户的应用流量和
全网应用流量，接受两次读取间的短时误差。每轮先读历史，再全量读取一次[连接明细](../../README.md#dpi-aggregate)，
同一批数据供多个视图使用，省去额外的内核扫描、重试和每次打开时的汇总表。

`dpi=1` 增加用户地址和上传方向，以已有双向计数为准。查询与摘链共用归属判断，避免把外部发起的
DNAT 流量记反。未打补丁时仍能查询当前连接。快照过滤已超时连接，等待 GC 及采样期间摘链的连接
可能在下一轮才进入视图。展示层每轮重算，不能将相邻两次累计值直接相加。

## 2026-12-25 按用户 IP 和应用累计已结算连接

[历史表](../../SYSTEM_DESIGN_SPEC.md#dpi-history)只接收摘链回调交付的值，按地址族、用户 IP、
应用和分类状态聚合。暂停后保留原表，用户过期和源地址复用都不触发淘汰。容量有限时优先
更新已有键，无法插入的连接及流量进入溢出统计。按用户 IP 汇总的结果不能区分地址复用，
也不能直接作为按自然日切分的流量。

历史表独立于分类开关、事件队列和全局结算。启用时清空采用 RCU 换表，避免在连接摘链回调中
分配或等待。读取时只保证每桶复制一致，换表后继续扫描返回 `-ESTALE`。卸载由 conntrack
模块在注销观察者后释放表。不要在先退出的 DPI 模块中提前回收。

## 2026-12-25 连接摘链时一次结算 DPI 流量

为避免历史统计等待其他引用释放，选择在两个方向都从 conntrack 哈希表移除、
桶锁释放后立即[结算](../../SYSTEM_DESIGN_SPEC.md#ct-final)。在途包仍可能完成分类，
应用 ID 与状态需持连接锁一起读取。接受采样之后的在途流量和硬件回写遗漏，
不保留连接指针，不在最后一次 put 时补差。超时到 GC 摘链的等待依然存在。

使用独立的 `nf_ct_unlink_api` v1，避免旧回调与新时机混用。内核未提供该符号时
只停用结算和历史，保留其余模块能力。保持用户态的 `ct_final` 和 `ct_final_*` 字段名。

## 2026-12-25 软件快表按方向和 CPU 结算

仅靠下一包触发采样会遗漏停发前的最后一批流量。每个方向的计数由首次认领的 CPU 负责。以四个包数桶之和替代重复维护的包数总计，把 CPU 标记放进节点第二个 64 字节区间。保留 64/128/192 字节布局，取消独立批次表和跨批次的 conntrack 引用。扫描按节点步长读取 CPU 标记，普通命中无需访问表外标记。

将同方向收包的 CPU 亲和性作为性能优化前提。保留 `owner_cpu` 检查和跨 CPU 回退，保证每批只有一个写入者，避免逐包原子累加或加锁。正反方向可分核，批次释放后可换核。批次内换核造成的 VLAN 统计偏低和卸载门槛判断偏差按[已知限制](../../SYSTEM_DESIGN_SPEC.md#fastnat-owner)处理。

本决策更新 2026-12-09 的互斥范围。认领和发布共用桶忙位，归属释放前禁止覆盖槽位。普通后台结算窗口为采样年龄 3 到 8 秒，包含两端。结算时按五元组临时查找连接，连接或会话缺失、连接正在销毁或超过窗口时舍弃增量。软件结算不在会话中记录桶内位置，外部删除后立即复用同一五元组不保证新旧连接隔离。后台补账不续期，模块主动清表在删除前排空。详见[软件快表边界](../../SYSTEM_DESIGN_SPEC.md#fastnat)。

## 2026-12-24 PPE 回注与驱动的职责

MTK PPE 回注依赖接收端已剥离 VLAN 头。关闭 WED 的 VLAN 哈希路径把外部设备方向的标签用作临时索引，出口无标签。PPPoE 回注按实际需要检查头部可读性，不额外校验会话声明长度。具体条件见 [PPE 回注边界](../../SYSTEM_DESIGN_SPEC.md#ppe-reinject)。

评估新增逐包处理时，先核对目标驱动会交付的报文形态。单独构造的异常 skb 可用于检查访问边界，不能证明设备会产生这种回注包。评估函数拆分时分别看软件命中、PPE 回注和异常处理的调用链栈占用，代码大小和栈帧变化不能代替吞吐实测。

## 软件快表的策略、时间与回退边界

`081d3da..612620c` 的改动保留每桶建表互斥和普通命中直接转发。下面记录采用这些边界的原因，验收场景见[转发测试](../../tests/README.md#forwarding)。

- 用户限速由建表复核和有效保活发现，保活先结算已有流量再撤销双向软件槽。避免在普通命中上查找用户，也避免每次限速命令刷新全表。持续软件流量通常有一个采样周期的生效窗口。只解除用户限速时仍需尊重连接的 QoS 规则。
- 缓存路径 MTU，超限的路由非 GSO 报文在改写前交回协议栈。让 IPv4 分片和双栈路径 MTU 反馈沿用内核处理。接口 MTU 改变时通过路径版本重学。
- 桶忙属于瞬时竞争，桶满按失败时间退避。仅清除失败方向的检查位，使低频流不必命中特定的重试秒。失败时间使用已有布局中的两个字节。
- 单向累计达到 2 GiB 时在下一次命中提前结算，避免扩大每个快表节点。用户字节窗口使用 64 位，接口速率仍按 u32 饱和。延迟结算只向有效时间窗贡献速率，累计量独立回写。

## 2026-12-09 软件快表仅在同桶建表者之间互斥

同方向固定在一个 CPU 处理仍允许其他 CPU 同时学习映射到同一桶的连接。建表者在选槽前尝试取得桶的忙位，写完再释放，避免两个连接交错写入同一槽。遇忙的方向利用已有的慢路径重试。普通转发直接读取节点，接受在途读包、记账或按 tuple 失效与槽复用重叠。

## 2026-10-27：PPPoE 接口统计在模块中补账

从实际慢路径 PPP 入口和 IP POST_ROUTING 出口学习逻辑接口，复用 keepalive
增量更新使用 dev->tstats 的 PPP 设备，不新增内核 ABI、不推断 PPP 私有布局。
为兼容旧内核并避免 per-flow 分配/销毁旁表，在 natflow_t 的 rroute 之后、
app_id 与 DPI 字段之前新增双向 ifindex 共 8 字节；app_id 和 DPI 字段整体
后移，DPI 字段保持在结构末尾。原有 rroute 偏移不变，模块升级后的旧短扩展由 getter 长度检查
拒绝加速。此项扩容独立于下述 QCA 请求 ABI，QCA v1/v2 不变。
普通逐包 fast path 不新增锁；补账按保存的 ifindex 在 init_net 中查找当前
PPP 设备，找到就用，找不到或没有 tstats 时只跳过该项，不阻塞 fast path。
映射不带设备代次，ifindex 复用后可能使用复用接口；统计完整性受既有软件
采样和硬件计数能力限制，不承诺撤流尾量或更新 PPP 私有空闲时间。

## 2026-10-27：Qualcomm PPE 封装使用兼容的 v2 入口

保留 v1 请求布局和提交符号，以新增 submit_encap 携带两方向独立的 VLAN、
PPPoE 与 IP MTU；新客户端对 v1 内核继续无封装回退，不扩展 conntrack 布局。
先为两个端点准备入口分类及会话，再安装任一方向的项，预持引用覆盖整对规则。
避免入方向先装表时被随后创建的 PPPoE uplink 误清理。回调复核封装及 MTU，
PPP/VLAN 事件同步撤销已装规则，客户端全局 generation 拒绝旧学习数据。

## 2026-10-26：Qualcomm PPE 使用独立异步接口

Qualcomm PPE 的 KEY 模式由硬件分配槽位，现有 PPE 控制面可以睡眠，而 natflow
收包路径不能睡眠。因此使用目标内核的版本化 API，共用 PPE 表项管理，由后端
复制请求、引用设备并排队；保留 MTK/Airoha ABI，不把软件 hash 当硬件索引。
客户端通过独立 slot owner/generation 和持有的 conntrack 验证请求，不扩大已有
conntrack 扩展布局。同步停止必须先 quiesce 收包提交，再排空后端及回调。
首版与 native nft HW 互斥，只覆盖同 PPE 有线 IPv4 TCP/UDP 路由及单侧 NAT。

## ADR-0001：采用“仓库即智能体记忆”结构

日期：2026-07-04

状态：Accepted

### 背景

Natflow 是一个跨内核版本、跨网络子系统的 C 内核模块。单次 AI 会话容易丢失上下文，重复扫描成本高，也容易遗漏字符设备协议、fast path 回退、兼容层和热路径约束。

### 决策

将可复用的智能体上下文直接版本化到仓库中：

- `AGENTS.md` 作为所有智能体的启动入口。
- `docs/agent/MEMORY.md` 保存压缩项目记忆。
- `docs/agent/WORKFLOW.md` 保存任务闭环和记忆维护规则。
- `docs/agent/TASK_TEMPLATE.md` 提供后续任务输入格式。
- `SYSTEM_DESIGN_SPEC.md` 继续作为实现级长期规格。
- `README.md` 继续作为人类用户手册。

### 后果

- 后续智能体应先读取仓库内记忆，而不是从空白上下文开始。
- 行为、接口和设计约束变化时，文档更新成为改动的一部分。
- 记忆必须保持短、准、可验证，避免把聊天记录或推测写入仓库。
- 这个结构不引入运行时代码，不改变内核模块行为。

## ADR-0002：DPI 采用有界 detector 框架而非 nDPI 全量内核移植

日期：2026-07-10

状态：Accepted

### 背景

Natflow 需要识别 HTTP/TLS/QUIC 以外的应用流量，用于后续审计、过滤和 QoS。但仓库是 Linux 内核模块，数据面处在转发热路径，同时还要和 fast path、conntrack、Host ACL、认证、QoS、旧内核兼容和可选硬件 offload 协作。把 nDPI 全库或大正则/大签名库直接移入内核，会引入不可控的 CPU、内存、ABI 和维护成本。

### 决策

DPI 能力采用有界 L7 detector 框架：

- 复用现有 HTTP Host、TLS SNI、QUIC Initial SNI 解析，但不把 DPI 限定为域名分类。
- 非 HTTP/TLS/QUIC 流量通过编译期内置的小状态机 detector 进入，首批只选择 DNS、STUN、SSH、BitTorrent handshake/DHT、WireGuard 等高确定性协议中的子集。
- nDPI 只作为参考来源：DPI detector、`host_match[]` 域名、IP/证书/cache/复合协议能力必须分层评审；Natflow UAPI 不复制 nDPI enum。
- 默认应用规则包只纳入 nDPI 可落地的域名项；IP-only/CDN、证书、缓存和品牌私有 detector 不作为 M1 域名包能力。
- M1 拆成 M1a gate/ABI、M1b HTTP/TLS/QUIC+domain、M1c DNS/SSH/WireGuard、M1d STUN/BitTorrent 子集，避免一次性重写整个 L7 子系统。
- 每个 detector 必须声明方向、包数、字节数、候选裁剪、误判模型、资源上限和 corpus；默认正反向各不超过 4 个 payload 包。
- 端口、IP/CIDR、DNS 关联和其他弱证据不能单独触发阻断。
- 结果以 Natflow 自有 `proto_id`、`detector_id`、`app_id`、confidence 和 terminal reason 输出，不复制 nDPI enum 作为 UAPI。

### 后果

- 后续实现必须先完成 `NF_FF_DPI_USE`/`NF_FF_BUSY_USE` gate、统一 packet view、detector dispatcher、事务规则、版本化事件和资源硬上限；`nf->status` 非原子风险被接受为当前工程约束，不因 DPI 引入 path 侧 repair。
- 新增 detector 必须逐个评审，不能通过通用 payload contains、回溯正则、用户态 bytecode 或线性规则扫描绕过热路径约束。
- M1 默认 audit-only 和 fail-open；drop/reset/QoS 必须等 shadow 数据证明误判可控后再分阶段开放。
- 这个决策改变的是目标设计，不代表当前源码已经提供 DPI ABI 或应用识别行为。

## ADR-0003：L7 统一命名和 URL/HostACL ABI

日期：2026-07-11

状态：Amended 2026-07-12

### 背景

现有 `natflow_urllogger.c` 同时承担 HTTP/TLS/QUIC 元数据提取、URL event 存储、Host ACL、reset/redirect/drop 动作和 sysctl 控制。后续 DPI 需要复用这些 parser，但不能把现有用户接口直接改名为 DPI，也不能让 URL logger 和 DPI 并行重复解析同一 payload。

### 决策

内部统一抽象命名为 `natflow_l7`：

- `natflow_l7` 负责 read-only packet view、bounded prefix、HTTP/TLS/QUIC parser、hostname normalize、共享 context、consumer fan-out 和资源生命周期。
- legacy URL logger 与 Host ACL 是 L7 的 URL consumer，继续保留 `/dev/hostacl_ctl`、`/proc/sys/urllogger_store/*` 和 `CONFIG_NATFLOW_URLLOGGER`；URL queue 用户接口为 `/dev/natflow_urllogger_queue`，输出版本化二进制 URL event。
- DPI 是 L7 的 classifier consumer，新增 `/dev/natflow_dpi_ctl`、`/dev/natflow_dpi_queue` 和 `CONFIG_NATFLOW_DPI`。
- `/proc/sys/urllogger_store/enable=0` 仍表示 URL event 和 Host ACL 都不执行；DPI host consumer 可独立使用 HTTP/TLS/QUIC host parser，但 DPI enable 不能让 Host ACL 悄悄生效。
- M1 阶段曾暂时由 `natflow_dpi.c` 独立持有 DPI protocol-only hook；后续已完成 L7 dispatcher、consumer mask 和 DPI context 生命周期，当前 URL/DPI 统一从 shared L7 hook 入口消费，且 DPI 不受 `urllogger_store/enable` 控制。
- 完整 shared L7 pipeline 保持 FORWARD-only；发往本机解析器的 DNS 只由 DPI 专用 IPv4/IPv6 LOCAL_IN 入口处理，并以 conntrack original tuple dport 53 限定候选。该入口不扩展 URL/Host ACL、HTTP/TLS/QUIC、其他协议机器或 LOCAL_OUT，避免把本机控制面流量整体纳入转发 DPI 生命周期。
- QUIC producer 或 DPI 状态机只要把端口作为逻辑服务或应用端点约束，就使用 conntrack original tuple 的 client/server ports；双向 evidence 使用同一对稳定端口。packet view 仍保留当前 packet `sport/dport`，但不把 NAT 后端口传给这类分类约束。
- MVP 常驻分类结果仍只有 `app_id`；8 字节瞬态预算 context 不属于分类结果，其他分类细节进入 terminal event。

### 后果

- 实现应先拆出 L7 core，再迁移 legacy URL logger 消费 shared features，最后接入 DPI consumer。
- 可以调整内部文件和函数名，但不能破坏当前 URL/Host ACL 命令、sysctl 路径或事件格式。
- URL queue 已从旧 CSV ABI 迁移到 `/dev/natflow_urllogger_queue` 二进制 ABI；后续审查以源码、`README.md` 和 `SYSTEM_DESIGN_SPEC.md` 的当前 ABI 为准。

## ADR-0004：L7 配置变化不清理已标记连接

日期：2026-07-18

状态：Accepted

### 背景

DPI enable、ruleset commit/clear 和 URL consumer enable 变化后，可以通过全局 conntrack registry 枚举并强制完成已经设置 `NF_FF_L7_USE` 的连接，也可以把配置变化限定为后续流量准入。前一种方案会增加 conntrack 引用、全局状态、drain 同步和旧内核兼容复杂度。

### 决策

- 运行时配置变化只控制后续数据包看到的 active consumer 和 active ruleset。
- 不为 enable、rules commit、rules clear 或模块退出枚举 conntrack，不强制退出、补写 terminal 或清理已经标记的连接。
- 已设置 `IPS_NATFLOW_L7_HANDLED` 的连接不重新武装。
- 仍在自然解析路径中的连接若再次分类，读取当时发布的 active ruleset，不 pin arm 时 generation。
- 已标记连接允许自然终态，也允许保留 L7 owner/done 状态直到 conntrack 生命周期结束；配置切换不保证立即恢复其 fast path。
- 后续只有 parser/detector 本身确需更强跨包状态时，才评审最小 context，不得以配置清理为理由引入全局 conntrack registry。

### 后果

- DPI `enable=0`、`rules_clear` 和规则替换保持常数级控制面操作，不执行全表扫描或 drain。
- 配置切换后的验证必须使用新连接；不能用既有连接判断新规则是否生效。
- 运维若要求立即应用新配置，需要在用户态显式重建相关连接；内核 ABI 不提供隐式连接清理。

## ADR-0005：DPI detector 按需声明流量方向

日期：2026-07-18

状态：Accepted

### 背景

L7 reply 入口只准入 DPI packet consumer，`NF_FF_L7_DPI_PACKET_DONE` 是连接级单一终态。URL、Host ACL 和 domain host producer 继续 original-only；方向预算避免任一方向首包过早关闭另一个方向。

### 决策

- 编译期 detector metadata 必须声明 `ORIGINAL_ONLY`、`REPLY_ONLY`、`EITHER` 或 `BOTH`，方向模式不作为首期规则参数开放。
- URL logger、Host ACL、HTTP request Host、TLS ClientHello SNI、QUIC client Initial SNI 和 DNS QNAME domain 保持 original-only；reply 首期只进入 DPI packet consumer。
- `ORIGINAL_ONLY` 不等待 reply；`REPLY_ONLY` 只消费 reply；`EITHER` 允许任一方向确认但一侧未命中不能关闭另一侧；`BOTH` 必须有界关联两个方向，禁止简单拼接上下行字节。
- 只有等待方向或后续 packet 的 detector 才使用 `natflow_t` 尾部 8 字节 bounded context。常驻 conntrack 分类结果仍只有 `app_id`；context 仅保存双向预算和 detector mask。
- context 等待期间使用 `NF_FF_DPI_USE` 阻止 fast path；任一 detector 命中，或所有 active detector 因 FIN/RST、packet/byte budget 终态后，连接级 DPI packet consumer 才终态。
- context 存续期间允许 `NF_FF_L7_USE | NF_FF_DPI_USE` 同时存在，分别表示 shared hook 继续提供 packet view 和 DPI context owner；不能在 owner bit 交接中产生无 busy-bit 窗口。其他 consumer 已写入 `app_id` 时，packet consumer 以 `APP_EXISTS` 终态。
- 2026-12-25 修订后，DPI domain 与 packet 共享结果和等待上限。domain 先结束仍可检查 packet，packet 一旦结束则不再等待域名。首个结果已固定，或识别窗口已经用完，继续等待会推迟快转发。URL 和 Host ACL 保留独立的正向处理机会。
- 每方向仍最多检查 4 个载荷包。2026-12-25 修订后，复用两个方向计数器将等待限制在合计 8 个载荷包内，避免流量不对称时长期挡住快转发。代价是更晚到达的反向证据不再参与 packet 识别。空载荷不推进该窗口，保留 acct 总包数超过 256 的独立兜底。配置变更不枚举或清理 context。

### 后果

- packet view 和 detector dispatcher 必须先补齐 direction 与 client/server port 语义，再放开 reply hook。
- 单向 detector 不为无关方向付出等待成本，双向 detector 也不能被任一方向首包提前关闭。
- DPI event ABI v3 已增加独立 `evidence_dir`，同时保持 original tuple 作为稳定连接身份；domain host event 固定记录 original，protocol-only event 记录实际命中 packet 方向。

## ADR-0006：L7 最低线程栈和单帧预算

日期：2026-07-18

状态：Amended 2026-07-18

### 背景

完整 URLLogger+DPI 构建在 x86_64 GCC 9.4 下测得模块内部最坏累计 L7
调用链约 1936 字节。累计值之外还存在 Netfilter/conntrack 上游和外部内核
函数栈，不能把单函数无告警当作整条数据面调用链安全。

### 决策

- 启用 `CONFIG_NATFLOW_URLLOGGER` 或 `CONFIG_NATFLOW_DPI` 时要求
  `THREAD_SIZE >= 8192`，更小的平台在编译期拒绝。
- `natflow_l7.o`、`natflow_dpi.o` 和 `natflow_urllogger.o` 的单函数栈帧
  上限为 512 字节，并由对象级 `-Werror=frame-larger-than=512` 转为构建
  失败，不依赖调用方是否覆盖全局 `EXTRA_CFLAGS`。
- 512 字节单帧限制不替代累计调用链审核；目标架构和工具链仍须用
  `-fstack-usage` 复核，8 KiB 平台还须做运行时栈余量测试。

### 后果

- 完整 L7 功能不支持 4 KiB 内核线程栈。
- 后续 parser、detector 和 consumer 不得通过拆函数规避累计栈预算；累计链
  接近当前约 2 KiB 基线时，应优先复用 view、缩短调用链或使用有明确并发
  归属的 per-CPU scratch，再扩大识别能力。
- 第一阶段通过显式传递 narrowed consumer mask 和复用入口 packet view，
  把同一 x86_64 GCC 9.4 完整配置的模块内部最坏累计链从约 1936 字节降至
  约 1624 字节；当前不引入 per-CPU hostname scratch。

## ADR-0007：收敛当前 DPI 网络边界验证范围

日期：2026-07-26

状态：Accepted

### 背景

首批 protocol-only detector 已完成 IPv4 和基础 IPv6 各 51 项真机 corpus，
queue pressure 和 queue stream 也已验证。继续扩展 IPv6 extension header、
精确 TCP segmentation、non-linear skb 专项测试和长时间 soak 会扩大当前
阶段，但不影响已确定的轻量 audit-only MVP 交付。

### 决策

- DPI 不解析 IPv6 extension header；固定 IPv6 header 的 `nexthdr` 不是
  TCP/UDP 时不进入当前 parser/detector，并保持 fail-open。
- 精确 TCP segmentation、non-linear skb 专项验证和长时间 soak 暂缓，
  不作为当前阶段退出条件。
- 保留现有 payload 可读性检查和有界跨包 context，不因暂缓专项验证删除
  已有防御性实现。

### 后果

- 当前 DPI 验证基线以 IPv4/基础 IPv6 corpus、queue ABI、queue pressure、
  queue stream 和构建矩阵为准。
- 后续路线图不再自动推进上述暂缓项；只有维护者重新调整范围时才恢复。
- IPv6 extension header 流量不会被当前 DPI 分类，不能据此承诺协议覆盖。

## ADR-0008：conntrackinfo kickall 的清理边界

日期：2026-08-15

状态：Accepted

### 背景

`/dev/natflow_conntrackinfo_ctl` 长期接受 `kickall` 但没有实际动作，成功返回会
误导控制面。维护者要求该命令具备 `conntrack -F` 等价的数据清理语义，同时
不能删除 natflow fakeuser 和 NATCAP peer。

### 决策

- `kickall` 只接受精确命令名，并要求调用者在 `init_net` 所属 user namespace
  中具有 `CAP_NET_ADMIN`。
- 使用 conntrack core cleanup iterator 同步删除 `init_net` 中所有未带
  `IPS_NATFLOW_USER` 或 `IPS_NATCAP_PEER` 的已确认 conntrack；不在 natflow
  自己的 RCU hash 遍历中手工摘链或释放对象。
- 保留判断只看 conntrack 自身 status。关联 fakeuser 的普通业务连接会被删除，
  fakeuser 和 NATCAP peer 对象本身保留。
- cleanup iterator 的签名差异留在兼容分支；不为配置操作维护全局 conntrack
  registry。

### 后果

- 命令在删除连接后推进软件路径版本并等待在途处理退出。异步硬件先停止提交并排空，失败时恢复提交并在遍历前返回错误。传统硬件依赖后续驱动保活撤销。
- 已确认 conntrack 是清理保证；旧内核 cleanup API 可能同时把匹配的未确认
  conntrack 标记 dying。命令不清理 expectation，遍历期间并发新建而未被访问
  的连接也不属于本次清理保证。
- 真机验证必须同时证明普通 IPv4/IPv6 连接被删除、fakeuser/NATCAP peer 保留、
  无权限调用返回 `-EPERM`。

## ADR-0009：DPI 采用固定应用目录和手写应用状态机

日期：2026-08-15

状态：Accepted

### 背景

迁移前 DPI 通过运行时 domain/proto ruleset 把 detector 结果映射为用户指定
`app_id`；M4 已删除这套机制。维护者明确希望只识别有限且确定的协议和应用，并让识别行为完全由
内核模块中的硬编码 C 状态机决定，不再维护用户规则或通用规则 compiler。

### 决策

- L3/L4、基础协议 parser 和结构化 feature producer 负责前四层分类；第五层按
  基础协议选择手写 C 应用状态机。
- 固定 `app_id` 和应用 metadata 编译进模块，状态机只有到达终态才直接写入
  `app_id`，不经过用户规则重映射。
- HTTP Host、TLS/QUIC SNI 和 DNS QNAME 可共享静态域名 matcher，但必须保留
  feature source；DNS 查询不能自动证明后续独立连接属于该应用。
- 禁止逐包遍历全部应用。discovery 只裁剪小型候选集合，claimed 后只运行一台
  机器。
- 保持 `app_id` 是唯一常驻分类结果；多包状态优先复用现有 8 字节瞬态 context，
  不保存域名、payload、指针或动态 candidate 数组。
- compact automaton 保持 16 位编码，但存放在自然对齐的 32 位 word 低半部并以
  32 位原子操作更新，避免依赖并非所有目标架构都支持的 16 位 `cmpxchg()`；该调整
  复用原有尾部 padding，不改变 `natflow_t` 或 conntrack 扩展分配长度。
- 首批手机 App 特征从可审计的 nDPI hostname 和直接 payload parser 提取；宽泛
  substring、共享 CDN 父域和没有抓包/源码依据的 HTTP 单关键字不得直接终态。
- 后续批次继续复用 8 个 discovery machine class；单包协议不占持久状态，只有
  需要跨包/跨方向证据的 RDP、SOCKS、WhatsApp 认领 compact automaton。SNMP/LDAP
  共用严格有界 BER length helper，拒绝 indefinite、超过 4 字节和非最短编码。
- `natflow_t` 可以在确有跨分段或跨方向应用事实需要时扩大，但必须先证明现有
  context 无法表达、评估每 conntrack 常驻内存和布局兼容，并同步构建/栈验证；
  单包或 Host/SNI 事实不以预留未来状态为理由扩容。
- 保留 DPI enable、统计和事件观测；移除 domain/proto 规则事务。事件 ABI 迁移
  首期保留 v3 结构，`generation` 表示静态 catalog revision，`rule_id=0`。
- 迁移按 catalog、protocol detector、domain classifier、ruleset removal、compact
  automaton 分阶段实施，每阶段必须保持可构建、可测试和可审查。

### 后果

- 新增应用、域名或原生协议/App machine 必须修改源码、补 corpus 并重新编译模块。
- 固定 `app_id` 成为稳定接口，发布后不得改号或复用。
- 模块不再支持用户自定义分类规则，控制面只负责启停、状态和事件观测。
- generic TLS/QUIC 等基础协议不能过早写入 `app_id`，否则会阻止后续应用细分。
- 详细数据模型、并发合同和里程碑见
  `DPI_HARDCODED_STATE_MACHINE_DESIGN.md`。

## ADR-0010：QoS 缓存包在入队 CPU 续发

状态：Accepted

### 背景

全局缓存队列的 timer/tasklet 可能在其他 CPU 恢复 skb 处理。当前要求缓存包
由其入队 CPU 续发；CPU 亲和性不能代替跨异步边界的设备生命周期保护。

### 决策

- 使用 per-CPU 红黑树、固定 CPU 的 hrtimer 和本 CPU tasklet；队列选择和
  timer 启动处于 BH 禁止迁移区域，所有启动使用 ABS_PINNED。
- CPUHP_AP_ONLINE_DYN 下线回调先禁止入队，再停止 timer/tasklet 并丢弃
  本 CPU 待发送缓存。异常跨 CPU tasklet 不续发，不触碰远程队列。
- 4096 skb / 8 MiB 是模块总体上限。队列同步、容量和 generation 管理由
  ADR-0011 约束；配置清队不从控制 CPU 重新启动其他 CPU 的 timer。
- 保留逐包 dev/socket/net/dst 引用，不恢复共享设备引用上下文或 PATH magic
  校验方案。

### 后果

- CPU 下线会丢弃该 CPU 的缓存，重新上线后恢复入队；注册 hotplug 回调
  失败时模块初始化失败，不留下缺少亲和性保障的运行状态。
- 同 CPU 续发覆盖 Natflow 调用 dev_queue_xmit 或恢复 POST hook；后续
  qdisc/驱动的执行 CPU 不属于此保证。同流跨 CPU 入队仍可能实际乱序。
- 宿主机测试验证逻辑 CPU 绑定与清理，实际 CPU hotplug 和流量平滑需真机
  验证。

## ADR-0011：QoS 队列使用本 CPU 同步和原子额度

状态：Accepted

### 背景

队列已经按 CPU 划分，全局自旋锁仍串行所有 CPU 的入队、出队和统计。移除
该锁需要同时消除控制面远程改树，并保证配置清队、在途预约和 hotplug 的时序。
本轮按维护者要求仅考虑非 RT 内核，不增加 PREEMPT_RT 适配分支。

### 决策

- 红黑树、本地 generation、online 和统计写入只在所属 CPU 的 BH 禁用区
  操作；不增加 per-CPU 队列锁。hrtimer 回调只唤醒 tasklet，不改树。
- 包数和内存各用一个 32 位 atomic_t，经 cmpxchg 检查并预占；失败回退，
  出队/丢弃逐节点归还，不先递增再判超限，也不在清队时清零全局计数。
- 控制面由 qos_conf_lock 串行，持 cpus_read_lock 更新最新 generation，
  用 work_on_cpu 同步执行各在线 CPU 的本地 generation 更新和清队。
  全部完成后再发布 RCU 配置，确保旧快照不能在清队后重新挂入旧包。
- CPU 下线在所属 CPU 停止准入、timer/tasklet 并清队；上线读取最新
  generation。卸载使用 cpuhp_remove_state 调用在线 CPU 的 teardown。
  意外跨 CPU 的 tasklet 直接返回，不修改远程树。
- queued/sent/dropped 按 CPU 更新，使用 u64_stats_sync 防止 32 位读撕裂，
  读取时汇总全部可能 CPU。保留 group/user 速率预约锁和逐包资源引用。

### 后果

- 数据面不再争用全局队列锁，但全局原子额度仍有共享 cacheline 开销。
- 包数/内存占用包括入队中的预占额度，统计字段独立采样，不能作为全模块
  同时刻快照。控制命令需等待各在线 CPU 的清理工作完成。
- 非 RT 内核的 BH 同步是该方案的运行前提；真实流量下的性能与 CPU 热插拔
  压力仍需目标设备验证。

## ADR-0012：设备事件使 QoS 旧缓存失效

状态：Accepted

### 背景

逐包 dev_hold 只保证设备对象存在，不能防止同一个 net_device 关闭、迁移到
另一个 network namespace 后重开。仅检查出队时 running/present 会错过
该过程。软件快路径的 skb 也可能保留 bridge 物理端口和 fake rtable 元数据，
必须独立持有相关设备引用。

### 决策

- 快、慢路径均持有 physin、physout 和 DST_FAKE_RTABLE 所属 bridge 引用，
  与 skb dev、慢路径 state in/out、socket/net 引用分别配对释放。
- 用独立原子设备代次响应 GOING_DOWN/DOWN/UNREGISTER，保守地使全模块
  已有缓存失效；不复用 PATH magic，不恢复共享引用上下文或队列锁。
- notifier 同步向各在线 CPU 发 IPI，仅唤醒 online 且未 stopping 队列的
  tasklet；树仍只由所属 CPU 在 BH 禁用区操作。旧队列忽略预约时间按
  128 包预算分批清理，清空前不混入新设备代次，清空后恢复准入。
- 续发的代次/设备检查和快、慢 continuation 均在 RCU 临界区；设备事件
  在发出 IPI 后 synchronize_net，等待已开始的处理完成。上线先置 online
  再读取设备代次，避免快照与 IPI 交错后漏掉需要确认新代次的空队列。
- notifier 注册失败撤销 CPUHP；退出先 stopping，再注销 notifier，最后
  CPUHP 清队。同步 IPI 不留卸载后回调，不向已 kill 的 tasklet 重新排队。

### 后果

- 设备切换会连带丢弃其他设备上的旧缓存，各 CPU 清队期间会拒绝新缓存；
  换取无设备索引表、无队列锁且保持本 CPU 清理的生命周期保障。
- 不依靠旧缓存的预约时刻推进清理，设备注销等待引用的时间受分批 softirq
  调度影响；已经交给 qdisc/驱动的包由后续路径自行处理。
- 宿主机模型覆盖引用配对、关闭/迁移/重开、在途续发等待和 CPU 上线竞态，
  真实设备切换、CPU hotplug、KASAN/lockdep 压力验证仍需目标内核运行。

<a id="adr-0010"></a>

## ADR-0010 独立更新内核 DPI 识别库

2026-12-25，已采用。此决策补充 ADR-0009，保留手写状态机和稳定应用 ID。

### 背景

更新域名或报文特征需要发布新的识别代码。重载整个主模块会中断依赖它的观测和转发功能，丢失只保存在内存中的统计。识别库每次更新应能独立发布和回退。

### 决策

- 主模块持有 L7 入口、协议解析共用部分、连接生命周期、预算、事件、流量历史和可查询目录。识别库只注册不可变的有界同步回调和目录。主模块在 `ct->lock` 下统一发布结果与瞬态状态，不向库传递连接指针。
- 单库注册。新旧库之间允许短暂空窗。卸载先撤回回调，等待 RCU 读者退出。空窗期间暂停识别，已有等待在下一包结束，不扫描 conntrack。配置开关、旧结果和历史都保留。没有遇到空窗包的连接沿用兼容的 16 位状态。
- 接口版本、状态版本、库发布版本和目录修订号分开管理。接口或状态版本不兼容时拒绝装载。新增应用使用稳定的 ID、名称和类别。新增载荷来源可复用通用 `payload` 来源 37。旧事件以原目录修订号解释。
- 目录按打开实例固定快照，保留本次主模块运行期出现过的 ID。回滚不删除新 ID，避免历史数据丢失名称和类别。总数上限 4096。CLI 校验装卸代次并在同一次读取中解释两张流量表。

### 验收与限制

使用[换库测试](../../tests/dpi/README.md#library-reload)检查等待释放、已识别连接、版本拒绝、新名称可见性和回滚。旧版单模块设备首次迁移要升级主模块。后续兼容版识别库仍需针对对应内核、架构和符号版本构建。X-WRT 服务在内存中保留上一份可用文件，加载失败时尝试恢复，重启前须修复磁盘包。
