# DPI 实现基线检查清单

依据[当前实现规格](../../SYSTEM_DESIGN_SPEC.md#dpi)和[固定目录设计](../../DPI_HARDCODED_STATE_MACHINE_DESIGN.md)审查改动。涉及控制命令或事件时，对照[使用手册](../../README.md#dpi)和[共享事件头](../../tools/natflow-dpi-event.h)。

## 通用提交流程

每个实现步骤按以下顺序执行：

1. 修改前确认 `git status --short`，避免覆盖未提交改动。
2. 只做当前阶段的最小改动，不把后续阶段的 ABI、策略动作或新协议机器顺手塞进同一提交。
3. 修改后先做代码自审，重点看热路径、锁、RCU、conntrack extension、skb 读写边界和旧 ABI。
4. 修复自审发现的问题后再提交。
5. 人工流量验证、生产 shadow 和需要外部用户态工具的测试可以暂时跳过，但必须记录未执行原因。

## URL logger 基线

- `/dev/natflow_urllogger_queue` 设备名、单 reader 语义、二进制事件头和 payload 格式兼容。
- `/proc/sys/urllogger_store/enable=0` 仍同时关闭 URL 记录和 Host ACL 处理。
- `/proc/sys/urllogger_store/*` 其他节点路径、默认值和读写语义兼容。
- `CONFIG_NATFLOW_URLLOGGER` 仍独立控制 URL logger 和 Host ACL 能力。
- URLLogger 和 DPI 共用 IPv4、IPv6、bridge FORWARD L7 hook，不能为 consumer 重新引入分叉 hook 生命周期。

## Host ACL 基线

- `/dev/hostacl_ctl` 命令格式、槽位范围和动作值兼容。
- Host ACL 继续依赖 `urllogger_store/enable`，DPI enable 不能让 Host ACL 单独生效。
- reset、drop、redirect 和 allow/bypass 的优先级不因 DPI 默认关闭而改变。
- 若拆分 parser/consumer，Host ACL 可以消费共享 feature，但不能依赖 URL record 分配成功。

## Conntrack 与 fast path 基线

- `NF_FF_L7_USE` 和 `NF_FF_DPI_USE` 必须纳入 `NF_FF_BUSY_USE`；shared parser 使用 L7 busy bit，`natflow_t` 内瞬态 DPI context 使用 DPI busy bit，三个 consumer done bit 不纳入 busy mask。
- `natflow_t` 的常驻 DPI 分类结果只有 `app_id`；允许尾部有界瞬态 context 保存双向 packet/byte counter，以及 discovery machine-class mask 或 claimed machine/state。识别库只收发自然对齐的 32 位字的低 16 位。高半部由主模块保存[域名证据和结束原因](../../SYSTEM_DESIGN_SPEC.md#dpi-unknown)，不得传给识别库。不得保存域名、载荷、规则详情或指针。
- DPI 瞬态状态为 8 字节，`app_id` 后的 12 字节尾部还含 `ff_fail_second`。清理 DPI 状态不得覆写快表重试时间。追加字段前必须验证 shared conntrack extension 布局，失败时不能注册 DPI/L7 hook。
- L7 入口必须先调用 `natflow_session_in()` 统一确保 URL/DPI 终态有 `natflow_t.status` 可写；已 confirm 且没有 natflow session 的 flow 仍不能安全追加扩展，必须 fail-open 跳过 L7 解析，不能退回无状态 DPI/URL 事件。
- writer 顺序保持为：写结果、写对应 consumer terminal done bit、所有 active consumer 均 done 后清 busy bit 并设置 `IPS_NATFLOW_L7_HANDLED` L7_SKIP 派生 hint。
- 运行时 URL/DPI enable 只改变后续数据包看到的 active consumer；不得为配置变化增加 conntrack 全表扫描、强制 terminal 或 owner bit 清理。分类需要配置启用且已注册识别库，已标记连接允许自然终态或保留状态直到 conntrack 生命周期结束。
- 已设置 `IPS_NATFLOW_L7_HANDLED` 的连接不因 enable 变化重新武装。
- reply 准入前必须让 packet view 携带 conntrack direction，并提供方向感知的 client/server port 语义；不能在 reply 包上继续把 `dport` 当服务端口。
- 原生协议机器的方向约束必须由固定 dispatcher 分支明确编码。允许任一方向提供证据的机器不能因单个方向未命中而让整个 DPI packet consumer 提前终态；要求双向事实的机器必须使用有界、单调、幂等状态转换。
- 只有等待方向或后续 packet 的原生机器才启用 bounded context；等待时设置 `NF_FF_DPI_USE`。每方向最多检查 4 个载荷包，方向耗尽后仍计入双向 8 个载荷包的等待窗口。第 8 包仍可命中。命中、已有 app、FIN/RST、窗口耗尽或 acct 双向总包数超过 256 时清除。无超时定时器，空载荷不推进窗口。
- context 存续期间可同时设置 `NF_FF_L7_USE | NF_FF_DPI_USE`，但 arm/terminal 顺序不能出现 context 活跃而两个 busy bit 都未设置的窗口；已有非 0 `app_id` 时 packet consumer 应以 `APP_EXISTS` 终态。
- 同一 conntrack 的原生协议机器、compact automaton、双向 packet/byte budget、`app_id`、context owner 和 DPI packet done 必须由 `ct->lock` 串行；packet 终态必须在解锁前清理 owner 并写入两个 DPI done 位，不能再次 arm 或被迟到的域名提交覆盖。反向首包命中后应结束 DPI 等待，仍需等待的 URL/Host ACL 不得被提前完成。事件分配和入队应放在解锁后，避免扩大 conntrack 临界区。
- IPv4/IPv6 TCP 只有 DPI packet consumer 激活时，只拉取有界前缀，HTTP 应用输入最多 512 字节，普通原生协议解析限于前 96 字节；只有 URL 或 DPI domain host consumer 激活时才允许按现有 HTTP/TLS producer 需求线性化完整 TCP payload。
- IPv4、IPv6 和 bridge FORWARD hook 必须沿用 `IPS_NATFLOW_SKIP_BRIDGE` 去重，避免 `br_netfilter` 让同一包重复消费预算、推进 automaton 或累计统计；修改 hook 兼容包装时要覆盖旧内核 hook 签名。
- 检查 LOCAL_IN 仅处理 original 方向的本机 DNS 查询，DNAT/REDIRECT 后端口取 original tuple。FORWARD 的 reply 只进入 DPI packet consumer；URL logger、Host ACL、HTTP/TLS/QUIC host producer 和 DNS QNAME domain 保持 original-only，除非后续单独修改并审核其外部行为。

## 识别库兼容性

- 变更 `natflow_dpi_lib.h` 的回调或状态含义时分别检查 ABI 和状态版本，确保回滚兼容。回调不能阻塞、保存输入指针或越过 `inspect_len`。卸载必须等待最后一个 RCU 读者。
- 只有在库已注册时才启动新识别。缺库时在下一包释放已有 DPI 等待，确认 URL/ACL、已有 `app_id`、历史和排队事件不受影响。
- 检查同一 ID 的名称、类别保持稳定，旧目录 fd 不阻止换库，CLI 读取时换库触发整轮重试。新应用无需扩充 CLI 的旧内核回退表。
- 增加域名时检查精确项、最长后缀、同桶冲突和标签边界。后缀至少包含两个标签，确保候选与查询落在同一个桶。HTTP 查表未命中只记来源，不能阻止同一连接的后续识别。
- 在隔离环境执行[换库测试](../../tests/dpi/README.md#library-reload)，核对独立构建、拒绝不兼容库与回滚。

## DPI ABI 基线

- `/dev/natflow_dpi_ctl` 的命令、错误返回和状态输出。
- `/dev/natflow_dpi_queue` 的固定事件头、长度、版本、短 buffer 行为、poll/read 语义。
- DPI event 的 original tuple 必须保持稳定连接身份，`evidence_dir` 独立记录实际命中 packet 的 original/reply 方向，不能复用或改写 `tuple_dir`。
- `matches*` 必须在 queue reader/cache 判断前统计，`events*` 只统计成功入队，reader/cache 未启用进入 `events_suppressed`，分配失败或队列满进入 `events_lost`；`events_clear` 必须先暂停 producer 并等待在途 Netfilter hook 退出，再清队列和全部 shadow counters，最后恢复原 enable 状态。
- context counters 只记录累计 arm/clear/abort 转换；没有 conntrack destroy 回调时不得发布不准确的 active-context gauge，也不得把 arm/clear 差值描述为当前 occupancy。
- `app_id=0` 永远表示 unknown、未命中、未分类或尚无结果。
- DPI 默认关闭，识别失败时放行，分类结果只用于审计。确认未改变 Host ACL 和用户认证的独立动作。

## 自动检查建议

- 按[宿主机回归](../../tests/README.md#host)检查语料和快表边界，按[示例构建](../../tests/README.md#readers)验证事件读取工具。
- 修改协议或目录时同步固定 ID、计数来源、事件解析及正反例。确认 [DPI 静态控制测试](../../tools/natflow-dpi-ctl-smoke.sh)中的目录期望值。
- [构建矩阵](../../tests/README.md#build)覆盖 URL、DPI 各自启用、共同启用和无 ingress 等配置。
- 在隔离环境按[网络验证](../../tests/dpi/README.md)选择双栈、LOCAL_IN、256/257 包、队列满或并发读取测试。报告中区分格式检查、编译和已加载模块上的结果。
