# Natflow 系统设计与规格限制文档

本文按实现说明接口、数据结构、处理顺序和兼容约束，供内核开发和审查使用。部署命令见[使用手册](README.md)，当前验证方法见[测试指南](tests/README.md)。出现差异时以目标版本源码及对应内核配置为准。

| 查阅任务 | 相关章节 |
| --- | --- |
| 组件、构建和加载 | [仓库结构](#components) · [编译选项](#build) · [初始化和退出](#lifecycle) |
| 控制与观测 | [读写协议](#control) · [设备](#devices) · [sysctl](#sysctl) · [ipset](#ipsets) |
| 会话和转发 | [结构与标志](#state) · [conntrack 扩展](#extensions) · [软件快表](#fastnat) · [硬件卸载](#offload) |
| 策略与识别 | [认证](#auth) · [QoS](#qos) · [共享 L7 和 ACL](#l7) · [DPI](#dpi) |
| 接入网络栈 | [zone](#zone) · [vline](#vline) · [hook 顺序](#hooks) · [设备事件](#notifiers) |
| 复核变更 | [已知限制](#limits) · [兼容约束](#contracts) · [验证清单](#validation) |

## 1. 项目定位

Natflow 是一个 Linux 内核模块，模块名为 `natflow`。它围绕 Netfilter、conntrack、NAT、ipset、网络设备 notifier 和字符设备控制接口实现以下能力：

- 软件快速转发：在慢路径完成路由、NAT、桥转发和 conntrack 学习后，将可加速流写入 fastnat 哈希表，后续包可在 ingress/pre-routing 中直接改写二三层头并发往出口设备。
- 可选硬件 NAT/WED 卸载：配套内核可通过 MTK/Airoha 的设备接口或 Qualcomm PPE、ZTE NPPT 的异步接口接管符合条件的流。
- 用户识别和认证控制：用“fakeuser conntrack”表示用户，跟踪 IP/MAC、认证状态、认证规则、流量统计和事件。
- QoS/限速：按用户、端口、远端地址、协议匹配 QoS 规则，并基于 token bucket 或 `skb->mark` 输出 classid。
- URL/SNI 记录和主机访问控制：解析 HTTP Host/URI、TCP TLS SNI 和 QUIC Initial SNI，记录访问日志，按 host 规则和 ipset 执行动作。
- DPI 分类：共享 L7 解析结果并运行内置状态机，输出固定应用 ID、分类计数与事件。分类结果用于观测，不直接下发拦截或限速策略。
- Zone 标记：按接口名或接口名前缀把设备标记为 LAN/WAN zone，供认证和策略判断使用。
- vline/relay：在 `CONFIG_NETFILTER_INGRESS` 场景下，把指定设备之间建立 L2/L3 直通或 relay 关系。
- 观测接口：输出 conntrack、用户、URL、host ACL、zone、核心配置等状态。

模块不是一个用户态守护进程。当前仓库没有完整的 authd/web server 实现；内核模块只提供底层用户态接口、事件和网络策略执行点。

<a id="components"></a>

## 2. 仓库结构

| 路径 | 类型 | 角色 |
| --- | --- | --- |
| `natflow_main.c` | 编译源码 | 模块入口、`/dev/natflow_ctl`、子模块初始化和退出顺序。 |
| `natflow_common.c/.h` | 编译源码/公共头 | 日志、兼容封装、conntrack 扩展探测、natflow 会话扩展、ipset/NAT 封装。 |
| `natflow.h` | 公共头 | 核心数据结构、fastnat 节点、状态位、哈希算法、表大小和超时常量。 |
| `natflow_l7.c/.h` | 编译源码/头 | L7 hook 生命周期和共享 feature core；当前持有 URL/DPI shared hook ops、内核 hook 签名兼容包装、PPPoE normalize/restore、基础 conntrack 过滤、TCP HTTP/TLS producer、QUIC UDP producer、TCP TLS SNI cache、QUIC cache/crypto、DPI packet consumer 调度和注册/注销流程，并提供 packet view、host/URI normalize、host view contract、HTTP Host、TLS SNI、QUIC Initial/CRYPTO/SNI 和 DNS QNAME parser。packet view 由 L7 producer 填充 L3/L4/payload 指针、payload 长度和已线性化的有界 payload 窗口。 |
| `natflow_dpi.c/.h` | 编译源码/头 | 主模块持有 DPI 开关、预算、DNS 处理、连接提交、统计与事件 ABI |
| `natflow_dpi_provider.c/.h` | 编译源码/头 | 主模块管理识别库注册、RCU 生命周期和跨版本应用目录 |
| `natflow_dpi_lib.c/.h` | 独立模块及接口 | 静态域名、应用元数据、协议与应用状态机，提供域名匹配、载荷检查与拉取长度回调 |
| `natflow_path.c/.h` | 编译源码/头 | hook 入口、route 学习、fastnat 表管理和采样、vline/relay、设备 notifier、硬件 offload。 |
| `natflow_fastnat.c/.h` | 编译源码/内部头 | 双栈 fastnat 查表、改写、逐包记账、软件发送与硬件接管发送。与 path 共享匹配和出口准备逻辑。 |
| `natflow_user.c/.h` | 编译源码/头 | fakeuser、认证、QoS 规则和预约、用户事件、用户信息与速率窗口。 |
| `natflow_qos.c/.h` | 编译源码/头 | 延迟发送、每 CPU 队列、资源额度、设备和 CPU 生命周期。 |
| `natflow_control.h` | 公共头 | 控制行暂存、短写、写锁和 seq_file 辅助函数。 |
| `natflow_async.h`、`natflow_qca.h`、`natflow_zte.h` | 后端头 | 异步请求、槽位归属、保活、撤销与后端适配。 |
| `natflow_urllogger.c/.h` | 编译源码/头 | Legacy URL consumer；通过 `natflow_urllogger_consume_host_view()` 消费 L7 host view，驱动 URL record、Host ACL、DPI classify 和 ACL 回复策略，保留 URL/SNI 记录、URL store、Host ACL、302/RST 动作和 sysctl 资源。 |
| `natflow_zone.c/.h` | 编译源码/头 | LAN/WAN zone 控制、设备 zone 标记、zone notifier。 |
| `natflow_conntrack.c/.h` | 编译源码/头 | 连接快照、过滤清表和可选的摘链结算。 |
| `natflow_history.c/.h` | 编译源码/头 | 共享结算记录、用户应用聚合表和只读历史接口。 |
| `natflow_compat.h` | 公共头 | 大量内核版本和 API 兼容宏。 |
| `Makefile` | 构建入口 | 编译 `natflow.o`，对象始终包含所有 `.o`，功能由 C 宏决定。 |
| `Makefile.dkms`、`dkms.conf` | DKMS 入口 | 安装到 `/usr/src/natflow-<version>` 并通过 DKMS build/install。 |
| `README.md` | 文档 | 面向人类的使用手册和对外接口说明。 |
| `SYSTEM_DESIGN_SPEC.md` | 文档 | 面向开发、审查和自动化重建的系统设计规格。 |
| `DPI_DESIGN.md` | 文档 | 统一 L7 core 的历史基线；分类器目标已由 `DPI_HARDCODED_STATE_MACHINE_DESIGN.md` 和 ADR-0009 修订。当前源码实现 L7 feature core、96 个固定应用、26 个固定原生协议状态机、match event producer、source counters 和固定 `app_id` 写入。 |

### 2.1 如何确认构建输入

[Makefile](Makefile) 的 `natflow-y` 确定参与链接的对象，[Makefile.dkms](Makefile.dkms) 的 `src_install` 单独列出需要分发的源码和头文件。增加公共头文件时两条构建路径都要验证。索引、备份和 Kbuild 生成文件不参与源文件清单。用户态示例在 [docs/examples](docs/examples)，测试与工具的依赖见[测试指南](tests/README.md)。

<a id="build"></a>

## 3. 构建规格

### 3.1 Makefile 行为

主 Makefile：

- Kbuild 生成 `natflow.ko`。`EXTRA_CFLAGS` 显式定义 `CONFIG_NATFLOW_DPI` 时在主模块中加入 `natflow_dpi.o`、`natflow_dpi_provider.o`，并另生成 `natflow_dpi_lib.ko`。`make dpi-lib` 使用 `NATFLOW_CORE_SYMVERS` 指定的已构建主模块符号表，在 `.dpi-lib/` 独立构建识别库。DKMS 默认配置保持不变。
- 对 `NATFLOW_HAVE_IP_SET_REGION_LOCK` 和 `NATFLOW_NF_HOOKS_HAVE_FAMILY_ARRAYS`，Kbuild 在探测前按完整宏名匹配 `EXTRA_CFLAGS` 中的 `-DNAME`、`-D NAME` 及其带值形式。空白归一化只用于匹配，传给编译器的参数保持原样。覆盖一项不影响另一项的探测。
- `natflow-y` 的公共部分包含 `natflow_main.o natflow_common.o natflow_l7.o natflow_path.o natflow_fastnat.o natflow_user.o natflow_qos.o natflow_zone.o natflow_urllogger.o natflow_conntrack.o natflow_history.o`。
- `ccflags-y` 接收调用方的 `EXTRA_CFLAGS`，再追加 `-Wall -Werror -Wno-stringop-overread`。定义 `NO_DEBUG` 时通过 `ccflags-y` 追加 `-Wno-unused -Os -DNO_DEBUG`，关闭 `NATFLOW_DEBUG/INFO/WARN/ERROR/FIXME` 宏输出。构建矩阵通过预包含 `tests/no-ingress.h` 检查缺少 ingress 时的调试构建，vline 报文处理辅助函数和调用方共用 ingress 编译条件。`CFLAGS_natflow_fastnat.o` 单独追加 `-O2`，只为查表、改写和发送代码指定速度优化。矩阵检查 `full-no-debug` 下 `natflow_main.o` 和 `natflow_path.o` 的最终优化选项为 `-Os`，`natflow_fastnat.o` 为 `-O2`，三个对象都保留 `-DNO_DEBUG`。
- 运行时全局日志级别可通过 `debug=<u>` 掩码控制（包含 `debug_ratelimited` 等位）。
- `KERNELDIR` 默认 `/lib/modules/$(KERNELRELEASE)/build`，`KERNELRELEASE` 未指定时取 `uname -r`，通过 `$(MAKE) -C $(KERNELDIR) M=$(CURDIR)` 编译。`CURDIR` 支持从其他目录调用 `make -C`，递归 recipe 保留 make jobserver。

DKMS Makefile：

- 版本来自 `natflow_common.h` 的 `NATFLOW_VERSION`，当前为 `1.0.1`。
- 拷贝源码和头文件到 `/usr/src/natflow-<version>`，包括控制设备共用的 `natflow_control.h`；复制清单不包含 `natflow.mod.c` 等 Kbuild 生成物。
- 生成的 DKMS Makefile 会把 `#EXTRA_CFLAGS` 行替换为 `EXTRA_CFLAGS = -DCONFIG_NATFLOW_PATH -DCONFIG_NATFLOW_URLLOGGER`。
- DKMS 安装位置为 `/kernel/drivers/net`，`AUTOINSTALL="yes"`。

运行时日志参数：

| bit | 十进制 | 宏 | 行为 |
| --- | --- | --- | --- |
| 0 | 1 | `NATFLOW_LOG_ERROR` | 输出 error 日志。 |
| 1 | 2 | `NATFLOW_LOG_WARN` | 输出 warning 日志。 |
| 2 | 4 | `NATFLOW_LOG_INFO` | 输出 info 日志。 |
| 3 | 8 | `NATFLOW_LOG_DEBUG` | 输出完整 debug 日志。 |
| 4 | 16 | `NATFLOW_LOG_FIXME` | 输出 fixme 日志。 |
| 5 | 32 | `NATFLOW_LOG_DEBUG_LIMITED` | 当 bit 3 未置位时输出 ratelimited debug。 |

`debug` 同时是 `module_param(debug, int, 0)` 和 `/dev/natflow_ctl` 命令；module param 权限为 0，不提供 sysfs 运行时写入口，常规运行期应通过控制设备设置。

### 3.2 关键编译宏

| 宏 | 影响 |
| --- | --- |
| `CONFIG_NATFLOW_PATH` | 编译并初始化 fast path、vline/relay、`natflow_ctl` 中 path 相关命令。未定义时 path 能力不生效。 |
| `CONFIG_NATFLOW_URLLOGGER` | 编译并初始化 URL logger、host ACL、sysctl。 |
| `CONFIG_NATFLOW_DPI` | 编译主模块 DPI 接口和独立识别库。开关默认关闭，激活分类需要 `enable=1` 和 `library_loaded=1` |
| `NATFLOW_DPI_LIBRARY_VERSION` | 识别库的非零整数发布版本，默认 19。与目录修订、模块接口和状态编码版本分别维护 |
| `CONFIG_NETFILTER_INGRESS` | 使用 per-netdev ingress hook；当前源码也只在该模式下分配 `natflow_fast_nat_table` 并编译主要软件 fastnat 命中/建表路径；vline/relay 只在该模式下有实际转发路径。 |
| `NATFLOW_HAVE_HW_OFFLOAD` | 统一硬件 offload 编译开关；由 Ralink offload，或 fake HWNAT ABI 配合 MTK/Airoha Ethernet 驱动启用。 |
| `CONFIG_NET_RALINK_OFFLOAD` | 启用 Ralink/MTK 硬件 offload 相关代码，并使 `NATFLOW_HAVE_HW_OFFLOAD=1`。 |
| `NATFLOW_OFFLOAD_HWNAT_FAKE` + (`CONFIG_NET_MEDIATEK_SOC` 或 `CONFIG_NET_AIROHA`) | 使用内核补丁提供的 fake HWNAT ABI，并使 `NATFLOW_HAVE_HW_OFFLOAD=1`。 |
| `NATFLOW_OFFLOAD_AN7563_SRAM_HASH` | 由 995 内核补丁在 `CONFIG_SOC_AIROHA_AN7563` 下导出；将 fastnat 表固定为 512 项、4-way，并选择 AN7563 PPE SRAM hash mode 1 的 7-bit 分段折叠。 |
| `NATFLOW_OFFLOAD_MTK_HNAT_16K_4WAY` | 由 MT7987 SDK 的 995 内核补丁导出；将 fastnat 表固定为 16384 项、4-way，与 SDK HNAT FOE 表及 hash mode 1 保持一致。 |
| `NATFLOW_OFFLOAD_MTK_HNAT_8K_4WAY` | 兼容旧 SDK 内核补丁；将 fastnat 表固定为 8192 项、4-way，优先于按芯片选择的默认容量。 |
| `NATFLOW_OFFLOAD_AIROHA_NPU` | 由配套 AN758x 995 内核补丁导出；允许配置无线 offload 开关，向后端传递 WED_DIS/WLAN_CHANGE 并同步撤销 NPU 无线流。 |
| `CONFIG_NET_MEDIATEK_SOC_WED` | 允许配置 `hwnat_wed_disabled`。 |
| `CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH` | 禁用 WED 时，MTK 外部设备方向通过临时 VLAN 标签传递快表索引，见 [PPE 回注边界](#ppe-reinject)。 |
| `CONFIG_HWNAT_EXTDEV_DISABLED` | 禁用部分外部设备硬件 offload 分支。 |
| `CONFIG_NF_CONNTRACK_MARK` | 认证流程可写 `ct->mark`。 |
| `CONFIG_BRIDGE_NETFILTER` | 用户统计/桥路径有额外物理入出设备判断。 |
| `CONFIG_NF_NAT` 或 `CONFIG_NF_NAT_MODULE` | 必需；缺失会在 `natflow_common.h` 编译期报错。 |
| `NATFLOW_NAT66_AVAILABLE` | 决定是否定义 `NATFLOW_HAVE_NAT66` 并启用 IPv6 NAT66 DNAT 封装。 |

启用 `CONFIG_NATFLOW_URLLOGGER` 或 `CONFIG_NATFLOW_DPI` 时，编译目标必须满足
`THREAD_SIZE >= 8192`；更小的内核线程栈会由 `natflow_l7.c` 在编译期拒绝。
Kbuild 对 `natflow_l7.o`、`natflow_dpi.o`、`natflow_dpi_lib.o` 和 `natflow_urllogger.o` 追加
`-Werror=frame-larger-than=512`，不依赖调用方是否覆盖全局 `EXTRA_CFLAGS`，
单函数栈帧超过 512 字节会直接构建失败。该阈值只约束单帧，累计调用链仍
必须结合目标工具链生成的 `.su` 文件审核。

### 3.3 内核兼容

`natflow_compat.h` 和 `natflow_common.h` 封装了跨内核版本差异，包括：

- Netfilter hook 函数签名、`nf_hook_state`、owner 字段、netdev ingress 注册方式。
- `nf_register_net_hooks`/旧接口差异。
- conntrack 全局 hash、conntrack 扩展 replace/assign 的 RCU 语义。
- `nf_conntrack_find_get` zone 参数差异。
- `nf_nat_setup_info`、NAT66、`nf_nat_range` API 差异。
- ipset state API、新旧 `ip_set_test/add/del` 调用形式。
- 新内核的 `hash:mac` 要求 skb 关联 Ethernet 设备；对于已经设置完整 MAC header、但没有 `skb->dev` 的可信合成 skb，MAC-only 查询会临时关联一个仅提供 `ARPHRD_ETHER` 身份的静态设备，查询结束后恢复原值。真实设备和不完整 MAC header 均不会被替换。
- `skb_try_make_writable`、`skb_make_writable`、`nf_reset_ct`、`get_random_u32`、`class_create`、sysctl 注册 API 差异。
- 非 seek 字符设备使用 `natflow_no_llseek()` 保持 `-ESPIPE` 语义，避免依赖不同内核是否暴露 `no_llseek` 符号。

内核版本适配是模块设计的一部分。重建实现时不能只面向单一新内核 API，除非明确放弃旧内核支持。

## 4. 运行时架构

Natflow 分为控制面、策略面、数据面和观测面。

控制面：

- 字符设备：`/dev/natflow_ctl`、`/dev/natflow_zone_ctl`、`/dev/natflow_user_ctl`、`/dev/natflow_qos_ctl`、`/dev/natflow_userinfo_ctl`、`/dev/natflow_userinfo_queue`、`/dev/natflow_conntrackinfo_ctl`、`/dev/hostacl_ctl`、`/dev/natflow_urllogger_queue`、`/dev/natflow_dpi_ctl`、`/dev/natflow_dpi_catalog`、`/dev/natflow_dpi_queue` 和可选的 `/dev/natflow_dpi_history`、`/dev/natflow_dpi_unknown`。
- sysctl：`/proc/sys/urllogger_store/*`。
- ipset：认证白名单、旁路名单、QoS 集合、vline 过滤集合、host ACL 过滤集合。

策略面：

- zone 匹配决定 LAN/WAN 方向和认证规则适用性。
- user/auth 模块决定用户状态、HTTP/HTTPS 重定向、认证阻断/放行。
- QoS 模块决定限速或 tc classid 标记。
- urllogger/hostacl 模块决定 URL 记录、drop/reset/redirect 标记。
- vline 模块决定指定设备之间的 L2/L3 直通或 relay。

数据面：

- 慢路径仍然依赖 Linux 原生 Netfilter、conntrack、NAT、路由、桥。
- `natflow_session_learn()` 从当前包的入口学习反方向出口。POST_ROUTING 比较入口和出口的 TTL/hop-limit 来判断桥接或路由，并更新当前方向的 MTU 和逻辑 PPP 出口。
- `natflow_path_pre_ct_in_hook()` 在 NETDEV ingress 查软件 fastnat 表。命中时直接更新 L3/L4 校验、MAC/VLAN/PPPoE/TTL 并经 `dev_queue_xmit()` 发送。
- 未命中或需采样时，可进入依赖 conntrack 的转发路径。该路径或 IPv4/IPv6 PRE_ROUTING 根据会话和策略决定直接转发、丢弃或交回原生协议栈。

观测面：

- `natflow_conntrackinfo_ctl` 输出非 fakeuser/non-NATCAP-peer 的 conntrack 文本。
- `natflow_userinfo_ctl` 输出 fakeuser 用户状态和计数。
- `natflow_userinfo_queue` 输出认证二进制事件，默认不缓存，reader 写入正数 `cache=N` 后最多缓存 N 条，空队列 `read()` 返回 0，并支持 `poll()`。
- `natflow_urllogger_queue` 输出 URL/SNI 二进制事件，默认不缓存，reader 写入正数 `cache=N` 后最多缓存 N 条。
- `natflow_dpi_queue` 输出 DPI match 二进制事件，默认不缓存，reader 写入正数 `cache=N` 后最多缓存 N 条。
- 部分控制设备读出配置和说明，连接与用户设备输出快照，DPI 输出目录信息和运行计数。

<a id="lifecycle"></a>

## 5. 初始化和退出顺序

`natflow_init()` 顺序：

1. 无条件向内核日志打印 `version=<NATFLOW_VERSION>`；该日志不受 `NO_DEBUG` 或运行时 `debug` 掩码影响。
2. 注册 `/dev/natflow_ctl` 的主设备号。
3. 前置执行 `natflow_probe_ct_ext()`，探测并验证 shared conntrack extension 布局。
4. 初始化 `/dev/natflow_ctl` 的 cdev/class/device。
5. 初始化 zone：`natflow_zone_init()`。
6. 初始化 user/auth/QoS/userinfo：`natflow_user_init()`。
7. `conntrackinfo_init()` 注册连接快照设备，成功注册摘链结算观察者后尝试注册历史设备。
8. 若 `CONFIG_NATFLOW_PATH`，初始化 path：`natflow_path_init()`。
9. 若 `CONFIG_NATFLOW_URLLOGGER`，初始化 urllogger 设备、Host ACL 和 sysctl：`natflow_urllogger_init()`。
10. 若 `CONFIG_NATFLOW_DPI`，由 `natflow_dpi_init()` 初始化控制、事件和空目录接口。识别库在自己的初始化阶段注册。
11. 若 `CONFIG_NATFLOW_URLLOGGER || CONFIG_NATFLOW_DPI`，初始化 L7 hook 生命周期：`natflow_l7_init()`。

退出顺序反向执行：

1. L7 hook lifecycle 退出。
2. DPI 控制和事件接口退出。
3. URL logger 退出。
4. path 退出。
5. conntrackinfo 注销摘链结算观察者，排空在途回调后注销历史设备并释放表，再移除连接快照设备。
6. user 退出。
7. zone 退出。
8. 注销 `/dev/natflow_ctl`。

设计含义：

- zone 和 user 在 path 前初始化，因此 fast path 可依赖 zone/user 状态位。
- 所有字符设备初始化必须保留 `class_create()`、`device_create()` 的 `PTR_ERR()`，并在日志中输出真实错误码；不能把 `-ENOMEM`、`-EEXIST` 等失败压平为 `-EINVAL`。
- zone/path 的 netdevice notifier 注册失败会中止对应子模块初始化并按已完成阶段回滚；只有注册成功后，失败路径和正常退出才调用 `unregister_netdevice_notifier()`。
- user 子系统初始化时，`userinfo_event_store_init()` 在 `/dev/natflow_userinfo_queue` 的 `cdev_add()` 之前执行；设备节点一旦可打开，事件队列的 spinlock、list 和 waitqueue 已经有效。
- URL logger 在 path 后初始化，shared L7 解析通过 `NF_FF_L7_USE` 与 path 协调，避免未完成 URL/DPI host 处理的流被快速转发。
- L7 hook lifecycle 在 URL logger 资源初始化之后初始化 TCP TLS SNI cache、QUIC cache，并尝试初始化 QUIC crypto ctx；QUIC crypto 初始化失败只告警并禁用 QUIC hostname parser，不导致 URL logger 或 L7 初始化失败。随后注册 shared L7 hook ops；hook 签名兼容包装由 L7 持有，数据面中 TCP HTTP/TLS 和 UDP/443 QUIC 由 L7 producer 解析后交给活跃的消费者。UDP/7844 的 QUIC 主机名仅交给 DPI。退出时先注销 hook、释放 QUIC crypto/cache 和 TCP TLS SNI cache，再释放 URL logger 资源。
- 退出 path 时先 `disabled=1`，再注销 hooks/notifier、同步 RCU、停止硬件 offload、释放表。

<a id="control"></a>

## 6. 公共控制协议

控制设备和事件队列的写入共用 [natflow_control.h](natflow_control.h)。快照读取和队列读取另有各自的边界。

- 单条命令最长 `MAX_IOCTL_LEN = 256` 字节，包括换行；DPI control 保留 `NATFLOW_DPI_CTL_MAX_LINE = 512`。
- 普通 `*_ctl` 命令必须以换行 `\n` 结束，否则暂存在本次 open 的 `natflow_ctl_input` 中；关闭后丢弃，不允许跨 open 拼接。
- 行过长返回 `-EINVAL` 并丢弃当前缓冲。
- 仅在没有未完成行时跳过开头空格、制表符、换行；续写的空白保留为命令的一部分。
- 解析成功时返回本次消费字节数。
- 未识别命令打印 `ignoring line`，多数情况下仍返回已消费长度；若解析过程中设置了错误码，则返回对应错误。
- `natflow_userinfo_queue`、`natflow_urllogger_queue` 和 `natflow_dpi_queue` 的写接口共享更窄的缓存数量协议：只接受 `cache=N`，N 为十进制无符号整数。`N > 0` 表示最多缓存 N 条新事件；`cache=0` 关闭缓存并清空未读事件；未知命令返回 `-EINVAL`。
- `natflow_control.h` 为 main、zone、auth、userinfo、conntrackinfo、QoS、HostACL、DPI control 和三个事件队列提供半行缓冲与写 mutex；锁覆盖 copy/解析/命令执行和 offset 更新。seq_file 的读缓冲与写缓冲分离，普通控制设备使用各自的 per-open 结构。每个事件队列只允许一个 open 占用写缓冲，open/release 都清空半行。队列自旋锁保护上限更新及裁剪或清队，释放节点在锁外完成。`dup`/`fork` 共享同一个 open，跨多次 write 拼接仍需调用方串行。

AI 重建时必须保留换行结束、上述长度上限、per-open 半行状态和短写返回语义。单次最多执行一行；调用方按返回长度续写。执行错误丢弃当前行，`EAGAIN` 重试完整命令。普通控制设备还应保留“未识别命令只记录日志”的行为，DPI control 和三个 queue 保留未知命令返回 `-EINVAL` 的严格行为。

常见错误返回：

| 返回值 | 场景 |
| --- | --- |
| `-EACCES` | `copy_from_user()` 失败。 |
| `-EPERM` | `conntrackinfo_ctl kickall` 调用者缺少 `init_net` 的 `CAP_NET_ADMIN`。 |
| `-EFAULT` | `copy_to_user()` 失败。 |
| `-EINVAL` | 控制行超过该设备的上限（256 或 512 字节）、字段格式非法或首条队列记录放不下。 |
| `-ENOMEM` | 规则、per-open 缓冲、skb 或工作队列分配失败。 |
| `-ENOENT` | 用户控制命令找不到指定 fakeuser。 |
| `-ENODEV` | vline/relay 应用时找不到配置的 endpoint 设备。 |
| `-EAGAIN` | 分批扫描尚未完成、暂时无可读数据、互斥锁被信号中断等。 |
| `-EBUSY` | 事件队列已有 reader，或尝试在连接扫描结束前切换 DPI 输出格式。 |
| `-EOPNOTSUPP` | 例如未编译 DPI 时向 `natflow_conntrackinfo_ctl` 写入 `dpi=1`。 |
| `-EBADF` | 读接口缺少 per-open 私有数据。 |

读接口分为三类：

- `seq_file` 配置接口：`natflow_ctl`、`natflow_zone_ctl`、`natflow_user_ctl`、`natflow_qos_ctl`、`hostacl_ctl`、`natflow_dpi_ctl`。只读的 `natflow_dpi_catalog`、`natflow_dpi_history` 和 `natflow_dpi_unknown` 也用 `seq_file` 分批输出。
- 支持 partial read 的流接口：`natflow_conntrackinfo_ctl` 和 `natflow_userinfo_ctl`，都使用 per-open residual buffer 把一条长记录分多次 copy 到用户 buffer。
- 不支持 partial record 的接口：三个 `natflow_*_queue` 不拆分单条二进制记录，用户 buffer 小于单条记录时返回 `-EINVAL`，buffer 足够时一次 `read()` 可返回多条完整记录。

<a id="devices"></a>

## 7. 字符设备规格

### 7.1 `/dev/natflow_ctl`

读接口输出：

- `Version: <NATFLOW_VERSION>`。
- 使用说明。
- `debug=<value>`。
- 启用 PATH 时输出 `disabled`、`delay_pkts`、`go_slowpath_if_no_qos` 和 `ifname_group_type`。`hwnat` 依赖硬件后端，`hwnat_wed_disabled` 还受无线接口宏限制。
- 当前 ifname group 和 vline/relay 配置的可重放命令。

默认值：

- path `disabled=1`，模块加载后 fast path 默认关闭。
- `delay_pkts=0`，`go_slowpath_if_no_qos=0`。
- HWNAT 分支中 `hwnat=1`；`hwnat_wed_disabled` 在 `CONFIG_NET_MEDIATEK_SOC_WED` 或 `NATFLOW_OFFLOAD_AIROHA_NPU` 下默认 0，否则默认 1。

写命令：

| 命令 | 条件 | 行为 |
| --- | --- | --- |
| `debug=<u>` | 总是可用 | 设置全局日志 bitmask（1=error, 2=warn, 4=info, 8=debug, 16=fixme, 32=debug_ratelimited）。 |
| `disabled=<u>` | `CONFIG_NATFLOW_PATH` | 设置 path `disabled`，布尔化。 |
| `hwnat=<u>` | HWNAT 分支 | 设置硬件 offload 开关。 |
| `hwnat_wed_disabled=<u>` | HWNAT 分支，且有 `CONFIG_NET_MEDIATEK_SOC_WED` 或 `NATFLOW_OFFLOAD_AIROHA_NPU` | 布尔化无线硬件 offload 禁用标志；MTK 仅在变化时触发重学并异步撤流，Airoha 每次写入均推进 path magic 并同步后端状态、返回撤流错误。 |
| `delay_pkts=<u>` | path | fastnat 建立前延迟包数阈值。 |
| `go_slowpath_if_no_qos=<u>` | path | 无 QoS 命中时是否停止 fast path。 |
| `ifname_group_type=<u>` | path | 接口组过滤模式：0 全部；1 仅 group 双向；2 group 双向走慢路径。 |
| `ifname_group_clear` | path | 清除所有设备 `IFF_IFNAME_GROUP`。 |
| `ifname_group_add=<ifname>` | path | 在 `init_net` 中找到设备并设置 `IFF_IFNAME_GROUP`。 |
| `vline_clear` | path | 清空 vline 配置和运行映射。 |
| `vline_add=<src>,<dst>,<family>` | path | 追加 vline 配置，family 为 `ipv4`/`ipv6`/`all`。 |
| `relay_add=<src>,<dst>,<family>` | path | 追加 relay 配置，family 同上。 |
| `vline_apply` | path | 清除运行状态并应用所有 vline/relay 配置。 |
| `list_net_device` | path | 打印设备、ifindex、flags 到内核日志。 |
| `update_magic` | path | 递增 path magic，使现有 fastnat 条目失效/重新学习。 |

`vline_add`/`relay_add` 解析使用 `%15[^,],%15[^,],%7s%c`，必须正好解析 3 个字段；接口名可见部分最多 15 字节，family 最多 7 字节，行尾不能带额外非空字符。

### 7.2 `/dev/natflow_zone_ctl`

读接口输出 usage、当前 zone 规则和可重放命令。

写命令：

| 命令 | 行为 |
| --- | --- |
| `clean` | 清空 zone 规则；当前实现不会自动刷新已有设备缓存标记，调用者应继续执行 `update_match`。 |
| `lan_zone <id>=<if_name>` | 追加 LAN zone 规则。 |
| `wan_zone <id>=<if_name>` | 追加 WAN zone 规则。 |
| `update_match` | 重新扫描 `init_net` 设备并应用匹配。 |
| `print_zone` | 输出设备 zone 信息到内核日志。 |

规则匹配：

- `<if_name>` 最大解析 14 字符。
- `+` 表示前缀通配终止，例如 `eth+` 匹配所有以 `eth` 开头的设备；无 `+` 时要求完整匹配。
- 写解析会拒绝 `id > MAX_ZONE_ID` 并返回 `-EINVAL`；`natflow_zone_id_set()` 内部仍以 `ZONE_ID_MASK` 做防御性裁剪。
- 同一个 zone id 只能属于一种类型；如果某个 id 已经被 `lan_zone` 使用，再添加同 id 的 `wan_zone` 必须返回 `-EINVAL`，反之亦然。同 id 同类型的多条接口匹配规则允许存在。

### 7.3 `/dev/natflow_user_ctl`

读接口输出：

- `disabled`、`auth_conf_magic`、`redirect_ip`、`redirect_ip6`、`no_flow_timeout`。
- `auth_open_weixin_reply`、`https_redirect_en`、`https_redirect_port`。
- 规则数量、`dst_bypasslist_name`、`src_bypasslist_name`。
- 每条 auth 规则的可重放命令。

写命令：

| 命令 | 行为 |
| --- | --- |
| `clean` | 清空所有认证规则，同时清空 `dst_bypasslist_name` 和 `src_bypasslist_name`。 |
| `disabled=<u>` | 布尔化设置用户认证模块开关。默认 `1`。 |
| `update_magic` | 更新认证配置 magic。 |
| `dst_bypasslist_name=<name>` | 设置目标 IP 旁路 ipset 名称，空值清除。 |
| `src_bypasslist_name=<name>` | 设置源 IP 旁路 ipset 名称，空值清除。 |
| `auth id=<id>,szone=<idx>,type=web/auto,sipgrp=<name>[,ipwhite=<name>][,macwhite=<name>]` | 追加认证规则。 |
| `redirect_ip=a.b.c.d` | 设置 HTTP 302/认证跳转目标 IPv4。 |
| `redirect_ip6=<ipv6>` | 设置 HTTP 302/认证跳转目标 IPv6。默认为 `::`，当请求为 IPv6 且此项未配置时，默认 Fallback 倒退使用 IPv4 `redirect_ip` 作为 HTTP 302 Location URL 目标。 |
| `no_flow_timeout=<u>` | 设置 fakeuser 无流超时秒数，默认 1800。 |
| `https_redirect_en=<u>` | 开启/关闭 HTTPS DNAT 重定向。 |
| `auth_open_weixin_reply=<u>` | 开启/关闭 WeChat 自动 portal 响应。 |
| `https_redirect_port=<u>` | 设置 HTTPS DNAT 端口，合法范围 `0..65535`，内部保存为网络字节序。 |

默认值：

- `disabled=1`。
- `redirect_ip=10.10.10.10`。
- `redirect_ip6=::`。
- `no_flow_timeout=1800` 秒。
- `auth_open_weixin_reply=0`。
- `https_redirect_en=0`。
- `https_redirect_port=443`。
- `auth_conf_magic` 初始化时由 `jiffies` 赋值到 `uint16_t`，高位会按 C 整数转换语义截断；`update_magic` 后自增。

限制：

- 最多 `MAX_AUTH = 16` 条 auth 规则。
- ipset 名称字段类型为 `IPSET_MAXNAMELEN`。当前 `auth` 命令中 `sipgrp/ipwhite/macwhite` 拷贝循环最多写入 `IPSET_MAXNAMELEN - 1` 字节并补 NUL，避免越界写；但过长名称会被静默截断而不是返回 `-EINVAL`，集成层仍应主动限制长度。
- 认证类型仅 `web` 和 `auto`；非法 type 会返回 `-EINVAL`。当前解析没有强制要求提供 `type=`，缺失时规则内 `auth_type` 保持 0；匹配阶段只有 `AUTH_TYPE_AUTO` 走自动认证，其余值按 web 认证处理。
- `sipgrp` 必填；`ipwhite` 和 `macwhite` 可选。

### 7.4 `/dev/natflow_qos_ctl`

读接口输出：

- usage。
- `tc_classid_mode=<0|1>`。
- 可重放的 `buffer_ms=<0..1000>`，以及注释形式的缓存占用和累计统计。
- `clear` 和所有 QoS 规则的可重放命令。

写命令：

| 命令 | 行为 |
| --- | --- |
| `clear` | 发布规则数为 0 的 QoS 快照，清空缓存并切换预约 generation；不复位旧 token bucket 的历史余额/时间。 |
| `tc_classid_mode=<u>` | 布尔化设置 classid 模式。 |
| `buffer_ms=<0..1000>` | Linux >=4.14 默认 100 ms；0 恢复丢包 policing，非零设置预计排队时延上限。旧内核只接受 0，非零返回 `-EOPNOTSUPP`。 |
| `add user=<addr/set>,user_port=<port/set>,remote=<addr/set>,remote_port=<port/set>,proto=<tcp/udp/>,rxbytes=<u>,txbytes=<u>` | 追加规则。 |

字段规格：

- `user`、`remote` 支持 IPv4、IPv4 CIDR、IPv6、IPv6 CIDR、ipset 名称或空字符串通配。
- CIDR 输入必须是网络地址形式，不能包含 host bits。
- `user_port`、`remote_port` 支持 `0..65535` 数字端口、ipset 名称或空字符串通配。
- `proto` 支持 `tcp`、`udp` 或空字符串通配。实现要求字段后面有逗号；读接口输出 `proto=,` 表示通配。
- set 名称数组为 16 字节，因此最多 15 字节。
- 最多 `QOS_TOKEN_CTRL_GROUP_MAX = 64` 条规则。
- token 速率保存为 `bytes / HZ`；若 `rxbytes` 或 `txbytes` 小于 `HZ`，`tokens_per_jiffy` 会变成 0，实际限速行为可能不符合预期。
- `rxbytes/txbytes` 字段未提供时规则仍可能被加入，速率默认为 0；匹配后 token 控制函数会因 `tokens_per_jiffy == 0` 放行。

`tc_classid_mode=1` 且连接的 `qos_id` 非零时，rx/tx 分别设置 `skb->mark = qos_id * 2 - 1` 和 `qos_id * 2`，跳过组和用户的令牌检查。其余包按 `buffer_ms` 和内核支持情况使用缓存调度或旧 token bucket。

### 7.5 `/dev/natflow_userinfo_ctl`

读接口输出 fakeuser 列表，每行：

```text
ip_or_ipv6,mac,auth_type_hex,auth_status_hex,rule_id,idle_time,rx_pkts:rx_bytes,tx_pkts:tx_bytes,rx_speed_pkts:rx_speed_bytes,tx_speed_pkts:tx_speed_bytes,ifname
```

写命令：

| 命令 | 行为 |
| --- | --- |
| `kickall` | 分批重置所有 fakeuser 的认证状态和计数。返回 `-EAGAIN` 时在同一 fd 重发完整命令，从下一个桶继续。扫描完成后重置写游标。 |
| `kick <ip>` | 重置指定 IPv4/IPv6 用户。 |
| `set-status <ip> <status>` | 设置用户认证状态。 |
| `set-token-ctrl <ip> <rx> <tx>` | 设置用户级 token ctrl；`rx/tx` 为字节每秒，内部转为 `bytes/HZ`。 |

限制：

- 单次 read 如果生成行长度大于用户提供 buffer，会先拷贝 buffer 能容纳的部分，剩余数据保留在 per-open residual buffer 中，下次 `read()` 继续输出，与 `conntrackinfo_read()` 行为一致。
- fakeuser 是特殊 conntrack，不是独立用户态表。
- `idle_time` 复用 fakeuser 内部 `timestamp` 计算，输出值为经过秒数，不从当前 `no_flow_timeout` 反推。创建/获取、来源学习、流量记账及有效加速保活回调共用此时间戳，不增加来源时间戳字段。来源学习保留 user pre hook 普通包 32 秒、`IP_CT_NEW` 新连接包 2 秒及 vline 8 秒门槛；单纯保活使用 64 秒间隔，为来源学习留出检查窗口，但不保证后续一定有符合条件的报文进入该流程。`USER_BYPASS` 对普通来源学习的提前退出保持不变。
- `natflow_user_keepalive(user)` 接受调用者持有引用所保护的借用 fakeuser；IPv4/IPv6 慢路径 POST_ROUTING 在限速判定后调用，软件快路径在用户记账后调用，加速路径在通过已有 slot/generation/tuple/expected-ct 校验并取得关联用户后调用，因此 `USER_BYPASS` 不再跳过长连接保活。有效的 `offload_keepalive` 回调即使包数、字节数增量都为零，也会续期；零增量不增加流量统计。dying 用户以及支持 `nf_ct_is_expired()` 的内核上的已过期用户直接跳过。函数按 64 秒节流；配置超时小于 128 秒时使用半个超时、最少一个 jiffy，未知认证类型沿用 300 秒超时。无符号 32 位差值处理 jiffies 回绕，`cmpxchg` 合并同一活动窗口内并发流量的续期。保活不学习 MAC/ifname、不生成 userinfo 事件、不分配或重新关联节点；没有流量及有效回调时仍正常老化，已老化用户仍需新连接创建。
- `ifname` 的所有权在 user 模块，功能规格依赖 path。普通 TCP/UDP 单播由 user pre hook 通过 `natflow_session_ingress_dev(ct, dir)` 读取当前 generation 下 `rroute[!dir].outdev`：original 方向覆盖用户主动连接，已由 post hook 关联 fakeuser 的外网主动连接在 LAN reply 方向仅当 fakeuser 地址与 reply 源地址一致时刷新已有用户来源并立即退出，避免 LAN-to-LAN/hairpin 应答污染原用户，且不进入认证或重定向流程。字段为空时先于活动节流尝试 path accessor，成功后立即发布事件；普通 MAC/ifname/timeout 刷新仍沿用 32 秒和新连接 2 秒节流。`natflow_get_mac_or_fake()` 在 Ethernet 设备且 skb 已设置 MAC header 时返回真实源 MAC，否则生成确定性的本地管理单播伪 MAC；IPv4 格式为 `02:00:<IPv4 四字节>`，IPv6 的前两字节来自地址四个 32 位分量的 xor，后四字节来自固定 seed `0x12345678` 的 jhash。普通来源刷新把该真实或伪 MAC 写入 `fud->macaddr`，因此 `tun`、`ppp` 等 L3-only 接口也能保存稳定用户身份。对于不建立 route 的广播、组播和 ICMP/ICMPv6，NETDEV ingress 必须保持 path 原有校验及早退顺序；局部 IPv4/IPv6 包装器只在对应早退分支内独立验证 IPv4 total length、header checksum 或 IPv6 payload length，验证通过后才调用 `natflow_user_ingress_ifname_learn(skb, saddr, family)`。该入口仅接受 LAN zone 设备或其 bridge slave，使用同一真实/伪 MAC 规则按源地址校验已有 fakeuser；用户不存在时直接返回，不创建 fakeuser，已有用户 MAC 非零且不匹配时不更新 ifname，验证后记录原始 `skb->dev` 并在 ifname 变化时发布 userinfo 事件。ARP 不经过该 IP 入口；path 未启用、未启 NETDEV ingress 或没有可用入口信息时字段可以为空。
- 列表按约 100 ms 或 4096 条快照分批扫描，在桶边界保存读游标。无缓存数据且扫描未结束时返回 `-EAGAIN`，EOF 时重置读游标。读游标与 `kickall` 游标独立，同一 open 仍通过读 mutex 串行列表读取与全量重置。
- 速度字段来自 4 个 2 秒窗口，读写统一使用完整 jiffies 计算窗口索引。读取当前窗口之前的第二个窗口，为软件快表延迟结算留出一个完整窗口。最后写入时间早于目标窗口时返回 0。空闲后回写的采样区间若已整个早于目标窗口，只更新累计量，避免旧速率出现在下一轮。每用户每方向用 64 位原子字节计数，换算为每秒速率后按 u32 饱和输出。

### 7.6 `/dev/natflow_userinfo_queue`

行为：

- `open` 时持有队列锁检查全局 reader 计数，只允许一个 reader；已有 reader 时返回 `-EBUSY`。成功打开后把 reader 计数置 1、cache 置 0、清空 queue 写半行缓存并清空残留队列，行为与 `natflow_urllogger_queue`、`natflow_dpi_queue` 对齐。
- 事件只在 reader 已打开且 cache limit 为正数时入队，最多缓存 reader 设置的条数；入队前和持有队列锁后都会检查 `readers/cache`，避免 close 或关闭 cache 竞态后继续挂入全局队列。
- `write` 只接受 `cache=N`；正数 N 设置最多缓存 N 条新事件，`cache=0` 关闭缓存并清空未读事件，未知命令返回 `-EINVAL`。
- `read` 从全局队列取出一个或多个事件并输出连续的版本化二进制固定头事件；用户 buffer 小于固定头时返回 `-EINVAL`，剩余 buffer 放不下下一条时停止并返回已拷贝字节数，队列为空时返回 0，不挂起。
- `poll` 在有事件时返回 readable；长期 reader 应保持 fd 打开，并使用 `poll()`、`select()` 或 `epoll` 等待可读。
- `release` 会把 reader 计数置 0、cache 置 0、清空 queue 写半行缓存，唤醒等待中的 poller，并清空全局待消费事件队列。
- 用户 buffer 小于 `sizeof(struct natflow_userinfo_event_hdr)` 时返回 `-EINVAL`。
- 固定头为：

```c
struct natflow_userinfo_event_hdr {
	__u16 version;
	__u16 header_len;
	__u16 record_len;
	__u16 family;
	__u32 idle_time;
	__u8 ip[16];
	__u8 mac[6];
	__u8 auth_type;
	__u8 auth_status;
	__u16 auth_rule_id;
	__u64 rx_packets;
	__u64 rx_bytes;
	__u64 tx_packets;
	__u64 tx_bytes;
	__u32 rx_speed_packets;
	__u32 rx_speed_bytes;
	__u32 tx_speed_packets;
	__u32 tx_speed_bytes;
	__u8 ifname[IFNAMSIZ];
} __packed;
```

- `version=3`，`header_len=record_len=sizeof(struct natflow_userinfo_event_hdr)`。
- 除地址字节数组外，整数按内核本机端序输出；`family` 为 `AF_INET` 或 `AF_INET6`，IPv4 地址存放在 `ip[0..3]`，IPv6 地址使用完整 16 字节。
- `idle_time`、认证字段、计数和速度字段语义与 `/dev/natflow_userinfo_ctl` 文本输出一致。
- `ifname` 是以 NUL 结尾的用户侧三层入口设备名，字段固定占用 `IFNAMSIZ` 字节。

#### 7.6.1 OpenWrt userinfo eventd 与 hotplug consumer

`natflow-auth` 用户态包以 procd 管理 `natflow-userinfo-eventd`，该进程是
`natflow_userinfo_queue` 的唯一 reader。启动顺序固定为：

1. `O_RDWR` 打开 queue，并在同一 fd 写入 `cache=256\n`。
2. 同步投递 `ACTION=start`，由 consumer 自行读取当前快照完成全量协调；
   由于 queue 已先启用，协调期间的新事件会进入缓存。
3. `poll()` 等待并批量读取 102 字节 v3 记录，解析后按队列顺序同步投递
   `ACTION=update`。

每次投递通过 fork/exec 调用 `/sbin/hotplug-call userinfo`，子进程在 exec 前
关闭继承的 queue fd，父进程等待 hotplug 完成后再处理下一条记录。这样既不
产生第二个 reader，也不让并行 update 改变事件顺序。二进制字段转成十进制
环境字符串，MAC 规范成大写冒号格式，IPv4/IPv6 地址保持文本形式；
`IFNAME` 同时映射到 `DEVICE`。事件 ABI 版本通过 `USERINFO_VERSION=3` 暴露。

procd 的 `natflow` 配置 trigger 投递 `ACTION=reload`，不关闭 reader；
`service_stopped()` 在 procd 已杀死 eventd 后投递 `ACTION=stop`，避免 consumer
清理完成后又被旧 reader 的在途 update 恢复。consumer 必须把
`start/reload/stop` 当作无用户字段的生命周期事件，只在 `update` 使用用户
字段。对外保证的完整环境变量、值格式、单位、OpenWrt 通用 hotplug 环境和
consumer 脚本约束集中记录在 `README.md` 的“OpenWrt userinfo hotplug 分发”
章节；新增或修改环境字段时必须同步更新该接口表和解析测试。

simple QoS 是首个 userinfo hotplug consumer：

- `start/reload`：读取一次 `qos_simple` UCI 规则，扫描
  `/dev/natflow_userinfo_ctl`，对全部在线用户执行一次 `set-token-ctrl`；扫描显式
  处理内核用于分片续读的 `EAGAIN`，并拼接 partial line，不能把 `EAGAIN` 当 EOF。
- `update`：重新读取 UCI，只重算事件中的一个 IPv4/IPv6 用户。
- `stop`：扫描当前在线用户并把 rx/tx token 都清零。
- 第一条启用且匹配的规则生效；没有规则匹配时也写入 `0 0` 清除旧值。
- `qos_simple` 规则可选 `mac` 字段。存在时先要求事件 MAC 与该字段匹配，再按原有 `user` IP/CIDR 条件匹配；仅有 `mac` 时可在 DHCP/IP 变化后继续绑定同一设备，`mac` 与 `user` 同时存在时为 AND 语义。没有 `mac` 的旧规则保持原有按 IP 行为。
- `apply-all`、单用户 `apply` 和 `cleanup` 共用
  `/var/lock/natflow-simple-qos.lock`，避免 reload 与 update 并发写
  `natflow_userinfo_ctl` 时全量与增量策略互相覆盖；控制输入已改为 per-open 缓冲，业务批次仍需串行。
- `/etc/init.d/natflow-simple-qos` 不再拥有 daemon，保留启用状态仅供 LuCI
  `ucitrack` 调用 reload；其启动为空操作，实际服务生命周期由 eventd 持有。

### 7.7 `/dev/natflow_conntrackinfo_ctl`

读接口：

- 连接列表、用户列表和 `userinfo_kickall()` 共用 `natflow_ct_scan`。每批在 RCU 读侧临界区内通过桶锁与扩缩容同步。Linux 4.5 起使用 `nf_conntrack_lock()` 协议（`NATFLOW_HAVE_NF_CONNTRACK_LOCK_FN`），更早版本直接取得分桶锁或全局锁。
- Linux 4.7 起在同一把桶锁下取全局表地址和桶数，扩缩容通过 `synchronize_net()` 延迟释放旧表。4.7 以前的每网络命名空间表可能立即释放，因此逐桶加锁复核范围并复制桶头。两种路径都在释放桶锁后遍历节点。批次间只保存桶号，扩缩容可能导致漏扫或重复，不保证同一时点的全表视图。
- 三个入口通过 `natflow_ct_scan_get_entry()` 或其 `natflow_ct_scan_get()` 封装 取得非零引用后复核 `IPS_CONFIRMED`，防止 RCU 遍历中槽位复用后访问未确认对象。`refcount_t` 分支补 acquire 屏障，旧 `atomic_inc_not_zero()` 成功时已有序。只处理 original 方向，确认后通过读屏障再访问超时和扩展，内核提供 `nf_ct_is_expired()` 时，默认过滤过期项。仅统计模式传入过期标志指针，由扫描函数一次判断，原方向的过期项继续持有同一引用。过滤分支释放已取引用，成功时交给调用方释放。
- 连接列表跳过 fakeuser (`IPS_NATFLOW_USER`) 和 NATCAP peer (`IPS_NATCAP_PEER`)。用户列表与用户 `kickall` 只处理 fakeuser。
- 输出类似 `/proc/net/nf_conntrack` 的文本，包括 l3/l4、超时、tuple、协议私有状态、acct、`[UNREPLIED]`、`[ASSURED]`、mark、use 等。
- 默认输出不变。开启扩展格式后，在 `use=` 前输出 `user_ip=%s upload_dir=%c app_id=%u category_id=%u dpi_state=%s`。当且仅当状态为 `unknown`，在 `user_ip` 前再输出 [`dpi_end=%s dpi_miss=%s dpi_reason=%s`](#dpi-unknown)，有 UDP/443 或 UDP/7844 细分诊断时紧随 `dpi_quic=%s`。行长上界额外计入最长诊断名称、最长 IP 文本、方向、两个十进制 u32、最长状态名、字段名和分隔符。
- 对 `init_net` 已确认的 TCP/UDP 业务连接，快照与[摘链结算](#ct-final)共用 `natflow_ct_user()` 和 `natflow_ct_upload_dir()`。用户 IP 按历史表格式输出 IPv4 或压缩 IPv6 地址。只有用户地址唯一匹配原始或应答元组的源地址时，才输出对应方向 `0` 或 `1`。方向不明时保留已知用户并输出 `upload_dir=-`，没有归属时两个字段均为 `-`。归属查询独立于分类与 accounting，不依赖 `nf_ct_unlink_api`。
- 两组 `packets` 和 `bytes` 沿用原始、应答顺序，`upload_dir` 指向上传组，另一组为下载。无 accounting 时两组均省略。用户态[先读历史再读连接](README.md#dpi-aggregate)，按地址族、用户地址、应用和分类状态重算本轮结果。两个接口无跨表锁或共同采样时点。
- 在持有 conntrack 引用期间，用 `natflow_session_get_safe()` 读取已有会话。在 `ct->lock` 下复制 `app_id`、`status`、结束原因和域名证据，锁外按主模块保留的目录查询类别并格式化。查询不创建会话、不修改包处理状态、不读事件队列。类别 ID 不常驻连接，目录中查不到时为 0。
- 状态按优先级取值。非零 `app_id` 为 `matched`。否则 `NF_FF_L7_DPI_PACKET_DONE` 为 `unknown`，`NF_FF_DPI_USE` 为 `pending`，其余情况（含无会话）为 `untracked`。共享的 `NF_FF_L7_USE` 也可能由 URL 或 Host ACL 持有，不能据此推断 DPI 正在等待。全局开关不改变快照判定。

写命令：

- `dpi=0`、`dpi=1`、`dpi=usage` 分别选择当前 open 的默认、DPI 和流量统计格式。统计格式保留 DPI 常规行，并对 `init_net` 中已超时未摘链的 TCP/UDP 业务连接增加 `expired=1` 行标志。仍跳过 fakeuser 和 NATCAP peer，不主动回收连接。输入按行解析，值非法返回 `-EINVAL`，未编译 `CONFIG_NATFLOW_DPI` 时开启返回 `-EOPNOTSUPP`。格式与扫描游标共用 `user->lock`。从开始扫描到返回 EOF 期间更改格式返回 `-EBUSY`，重复选择当前格式成功。EOF 重置游标并保留格式，独立 open 互不影响。
- 精确命令 `kickall` 要求调用者在 `init_net` 所属 user namespace
  中具有 `CAP_NET_ADMIN`，否则返回 `-EPERM`。
- `kickall` 通过 conntrack core cleanup iterator 同步删除 `init_net` 中除
  fakeuser (`IPS_NATFLOW_USER`) 和 NATCAP peer (`IPS_NATCAP_PEER`) 外的所有
  已确认 conntrack，数据效果等价于带上述保留 predicate 的 `conntrack -F`。
- 启用 PATH 和 ingress 时，清理前暂停新软件计数批次和异步硬件提交，等待在途网络处理退出。QCA/ZTE 同步排空失败时恢复提交并返回错误。成功后由有待结算流量的在线 CPU 在遍历前分别回写仍能匹配到原连接且未超过 8 秒的软件增量。遍历后递增 path magic，等待在途网络处理退出再恢复。传统硬件项通过保活校验路径版本。
- 删除 predicate 只检查 conntrack 自身的 status；关联到 fakeuser 的普通业务
  conntrack 仍会删除，fakeuser 对象本身保留。
- cleanup API 的跨内核差异由 `natflow_compat.h` 版本宏收敛：旧接口使用
  `nf_ct_iterate_cleanup()`，4.13 起使用 `nf_ct_iterate_cleanup_net()`，5.19
  起传递 `struct nf_ct_iter_data`。

性能限制：

- 每次扫描时间片约 100ms。
- 每个打开实例以 256 个约 4 KiB 的块为分批阈值，扫描在桶边界暂停。同一桶内的剩余条目可能使缓存超过该阈值。
- 缓存为空且扫描未完成时 read 返回 `-EAGAIN`，调用方应继续读。返回 EOF 时重置扫描游标，同一 fd 可以重复读完整快照。零长度读取不推进扫描。
- `kickall` 是同步全表 cleanup；大 conntrack 表上的 write 延迟随表规模增长。
  遍历期间并发新建的连接可能不在本次清理快照内。
- 输出行长大于用户 buffer 时会 partial copy 并保留剩余数据，用户列表同样支持按 open 暂存未读部分。

<a id="ct-final"></a>

#### 连接摘链时的 DPI 流量结算

X-WRT 的 `999-Z-0400-netfilter-conntrack-unlink-callback.patch` 为 6.18 和 7.3
提供 `nf_ct_unlink_api` v1。内核在 `__nf_ct_delete_from_lists()` 内移除两个方向的
元组，释放哈希桶锁后立即通知。此时 BH 已禁用，回调运行在 RCU 读侧，表引用仍保护
已确认的连接、master 链和扩展。`nf_ct_delete()` 用 `IPS_DYING` 防止重复删除。
正常删除与 DESTROY 投递失败均经过同一摘链点，事件重试、最后一次 put、哈希表扩缩容
均不触发结算。`kickall` 和快表回写不单独累计历史。

仅编译 DPI 且目标头文件提供 `NF_CT_UNLINK_API_VERSION == 1` 时，`natflow_ct_unlink_init()`
用 `symbol_get(nf_ct_unlink_api)` 获取可选接口并检查版本和两个函数指针。注册失败立即释放符号。
缺少支持、只有旧版 `nf_ct_final_api` 或已有观察者时，模块其余功能照常初始化。
该接口不占用 ctnetlink 的事件回调，不依赖 `CONFIG_NF_CONNTRACK_EVENTS`。
`conntrackinfo_exit()` 在 PATH 退出后、
用户模块退出前注销。内核清除 RCU 指针并等待在途回调，随后 natflow 释放符号。

1. 只处理 `init_net` 的 TCP/UDP 业务连接。排除 fakeuser、NATCAP peer、无
   natflow 会话和 `untracked`。在途包仍可完成识别，摘链回调和连接快照共用
   `natflow_ct_dpi_state()`，持 `ct->lock` 一并读取应用 ID、状态和诊断字段，释放锁后再汇总。
   即使识别已关闭也处理此前参与过 DPI 的连接。
2. 最多沿 `master` 读取两级，校验 `IPS_NATFLOW_USER`。已进入 DYING 的用户仍由
   master 链持有，只取原始地址族和地址。禁止重查同 IP 的新用户或刷新保活。
3. 用户地址应唯一匹配正向或反向元组的源地址，匹配方向为上传。按顺序区分
   无用户、方向不唯一或不匹配、无 accounting。成功时复制用户 IP、地址族、
   应用 ID、分类状态及上传下载的 64 位包数和字节数。记录只在栈上存在，
   回调不额外持有连接引用、不分配、不睡眠。全局结算后将同一份记录交给[用户应用历史表](#dpi-history)。
   对 `unknown` 另用这份记录和原始元组做[可选采样](#dpi-unknown)。
4. 摘链时分别读取双向 64 位包数和字节数，各字段独立原子采样。接受在途包和硬件
   回写在采样后更新计数造成的尾量遗漏，最终释放时不补差。外部清零、超过软件补账窗口
   或提前删除导致未回写的流量也无法恢复。注销本身不触发存活连接的结算。
5. 到期时计数仍在 conntrack 内，查找或 GC 摘链后才进入历史。`dpi=usage` 读取待结算计数，普通查询继续忽略过期项。若读取对应历史桶后、读取连接桶前摘链，本轮仍可能少计。

**诊断接口** 读取 `/dev/natflow_dpi_ctl` 时，原有字段之后追加 `ct_final`。
编译或运行时无兼容接口为 `unsupported`，回调被占用为 `busy`，注册成功为 `ready`。
仅 `ready` 输出以下 64 位计数。各字段单独原子读取，跨字段无一致快照。

- `ct_final_matched`、`ct_final_unknown`、`ct_final_pending` 只记成功结算的连接。
- `ct_final_no_user`、`ct_final_bad_direction`、`ct_final_no_acct` 依次记录首个跳过原因。
- `ct_final_upload_packets`、`ct_final_upload_bytes`、`ct_final_download_packets`、
  `ct_final_download_bytes` 汇总三种成功状态。统计随模块加载初始化，独立于分类开关和事件队列。
  统计区间由摘链回调的采样时刻决定，可能包含区间开始前已经记入连接的流量。

### 7.8 `/dev/natflow_urllogger_queue`

条件：`CONFIG_NATFLOW_URLLOGGER`。

写命令：

- `cache=N`：N 为十进制无符号整数；正数 N 设置最多缓存 N 条新 URL/SNI record。
- `cache=0`：关闭缓存并清空 URL store。

读接口：

- 每次取出并删除一个或多个超过 `timestamp_freq` 老化阈值的 URL 记录。
- 只允许一个 reader，第二个 reader 打开返回 `-EBUSY`。
- 没有 reader 或 reader 未写入正数 `cache=N` 时 URL/SNI record 直接丢弃，不缓存、不增加 `count`；reader 打开时 cache 默认为 0 并清空残留记录，正数 `cache=N` 最多缓存 N 条记录，队列满时丢弃新记录，`cache=0` 或关闭时清空未读记录。
- 队列为空或首条记录未超过 `timestamp_freq` 老化阈值时，`read()` 返回 0；用户 buffer 小于首条 ready 记录时返回 `-EINVAL`，如果已经拷贝了至少一条完整记录且剩余空间放不下下一条 ready 记录，则返回已拷贝字节数并保留下一条。`poll()` 只在首条记录已达到读出条件时返回 readable。由于没有为老化到期单独挂 timer，长期 reader 应保持 fd 打开并使用带超时的 `poll()`/`select()`/`epoll` 循环。
- 输出格式为版本化二进制记录，固定头后直接跟 payload：

```c
struct natflow_urllogger_event_hdr {
	__u16 version;
	__u16 header_len;
	__u16 record_len;
	__u16 family;
	__u32 timestamp;
	__u16 sport;
	__u16 dport;
	__u8 sip[16];
	__u8 dip[16];
	__u8 mac[6];
	__u16 hits;
	__u16 host_len;
	__u8 method;
	__u8 source;
	__u8 acl_idx;
	__u8 acl_action;
} __packed;
```

字段说明：

- `version=2`，`header_len=sizeof(struct natflow_urllogger_event_hdr)`，`record_len` 为固定头加 payload 的总长度。
- 除地址字节数组外，整数按内核本机端序输出；地址字段保持网络字节序字节数组。
- `family` 为 `AF_INET` 或 `AF_INET6`；IPv4 地址存放在 `sip/dip` 的前 4 字节，IPv6 地址使用完整 16 字节。
- `timestamp` 仍为 uptime 秒数。
- `method` 数值：0 NONE，1 GET，2 POST，3 HEAD。
- `source` 数值：1 HTTP，2 TLS/HTTPS SNI，3 QUIC。
- `acl_action` 数值：0 accept/record，1 drop，2 reset，3 redirect。
- payload 长度为 `record_len - header_len`，内容为 `host + uri` 且不带结尾 NUL；`host_len` 标出 host 部分长度，剩余部分为 HTTP URI。TLS/QUIC 记录通常没有 URI。

限制：

- 如果没有满足老化条件的记录，read 返回 0。
- 如果用户 buffer 小于固定头或当前完整记录，返回 `-EINVAL`；记录会保留在队列中，等待更大的 buffer 读取。
- 如果编码后的 `host + uri + NUL` 超过内部 `URLLOGGER_DATALEN`，该记录在创建阶段被拒绝，不会进入队列。
- 内部 `URLLOGGER_DATALEN` 当前为 2048，包含 URL record 内部尾随 NUL；用户态读取 buffer 应能容纳固定头加最多 2047 字节 payload。
- HTTP 记录的 `url` 字段是 `host + uri` 拼接结果，中间没有额外分隔符；HTTPS/QUIC 记录只保存 SNI hostname。

### 7.9 `/dev/hostacl_ctl`

条件：`CONFIG_NATFLOW_URLLOGGER`。

读接口输出默认 action、usage，以及 `ACL0..ACL31` 的规则内容。

写命令：

| 命令 | 行为 |
| --- | --- |
| `clear` | 清空所有 ACL 规则。 |
| `acl_action_default=accept/drop/reset/redirect` | 设置默认动作。 |
| `redirect_url=<http_url>` | 设置 Host ACL redirect 动作使用的 HTTP 302 Location URL。 |
| `add acl=<id>,<act>,<host>` | 添加 host ACL。 |

限制：

- `ACL_RULE_MAX = 32`。
- `<act>` 必须是 `0..3`，含义同 URL logger。
- `<id>` 必须是 `0..31`。
- host 原样追加进规则 buffer，匹配时会按 host 和域名后缀查找。
- 规则 buffer 容量按 `ACL_RULE_ALLOC_SIZE = 256` 对齐；每次追加规则都会构造新的完整 buffer，并通过 RCU 指针发布，旧 buffer 在 RCU grace period 后释放。
- host ACL 控制面读写由 `acl_rule_lock` 串行化；URL consumer 在 shared L7 hook 数据面中通过 RCU 读侧保护读取当前规则 buffer。
- 规则内部用 host 前一个 marker 字节保存 high-bit、action 和 rule id；读 `/dev/hostacl_ctl` 时会把 marker 内容直接夹在规则 buffer 输出中，不是结构化 JSON/CSV。

关联 ipset：

- `host_acl_rule<id>_ipv4`
- `host_acl_rule<id>_ipv6`
- `host_acl_rule<id>_mac`

对当前地址族的源 IP 和源 MAC 集合执行或匹配。任一命中，或两次查询均返回 `-EINVAL` 时，继续匹配该槽的 host。若存在集合但均未命中，跳过该槽。

### 7.10 DPI 控制与事件

`CONFIG_NATFLOW_DPI` 注册控制、只读目录和事件设备。历史和未知连接采样设备还要求可用的摘链结算接口。控制命令与事件定义分别见 [natflow_dpi.c](natflow_dpi.c) 和 [natflow_dpi.h](natflow_dpi.h)。

| 设备 | 写入 | 读取 |
| --- | --- | --- |
| `/dev/natflow_dpi_ctl` | `enable=1` 或 `enable`，`enable=0` 或 `disable`，`events_clear`、`unknown_min_bytes=N` 和下述历史命令 | 开关、目录修订号、条目数与统计，按 seq_file 输出 |
| `/dev/natflow_dpi_catalog` | 只读 | 每次打开固定一份按 ID 排序的目录，每行 `app_id=N category_id=N name=NAME` |
| `/dev/natflow_dpi_history` | 只读 | 按用户 IP、应用、状态输出已摘链连接的累计值 |
| `/dev/natflow_dpi_unknown` | 只读 | 按摘链顺序倒序输出最近 128 条达标的未知连接 |
| `/dev/natflow_dpi_queue` | `cache=N` | v3 固定 78 字节记录，连接身份取 original tuple，`evidence_dir` 单独记录证据方向 |

DPI 默认关闭。旧版动态规则命令返回 `-EINVAL`。`events_clear` 暂停生产、等待在途 hook 退出、清队和清分类计数，再恢复开关状态。保留已写入连接的 `app_id` 和[连接结算统计](#ct-final)。分类路径及计数口径见[第 15.4 节](#dpi)。

<a id="dpi-unknown"></a>

#### 未知连接诊断

- `tools/natflow-dpi-unknown.py --service tcp/PORT` 或 `udp/PORT` 同时筛选在线和摘链记录的原始协议、目的端口。对筛选后的全部记录生成 `meta.service`，上传和下载字节以十进制字符串输出。所有分组均先于 `--top`。端口过滤不修改分类。
- `--tcp-sizes` 仅供实时 TCP 诊断。目标端在读表前以非混杂模式观察 1 至 300 秒，最多 256 包。仅传回数字端点和长度，管理端按原始五元组配对，原、回方向各保留观察到的前 4 个非零长度。与日志关联共用全量快照查重。样本已在观察前摘链、双端口相同或五元组在快照中重复时不附长度。此工具不持有连接引用，无法排除两次读取之间的端口复用。观察不占用内核 DPI 状态，也不改变协议预算。
- [未知连接提示](README.md#dpi-hint)在用户态生成。`natflow-dpi-usage --raw` 只在输出已有诊断的 `unknown` 行时检查，`natflow-dpi-unknown.py` 对在线和摘链行独立复算，兼容无提示的旧快照。仅处理结束原因有效且非 `aborted` 的 TCP 连接。有 TLS 查库未命中或明确无 SNI 证据时，根据原始目的端口 465、990、993、995 给出 `SMTPS`、`FTPS`、`IMAPS`、`POP3S`。`no_evidence` 且双向计费字节均非零时，若原始目的地址命中内置的 Telegram 官方 IPv4 或 IPv6 网段、目的端口为 80、443 或 5222，则提示 `TELEGRAM`。其余行省略 `dpi_hint`。不使用回复元组、上传方向或外部日志补证。快照不含 ALPN，无法排除同端口的 HTTPS。
- 提示不写回连接、不产生应用事件、不改变历史表、分组键或库 ABI。诊断工具先按用户和字节阈值过滤，在截取明细前按提示汇总 `meta.by_hint`。提示是原因统计中的部分连接。LuCI 在连接明细中显示和搜索提示，传输协议筛选仍按 IP 协议号，应用排行仍按原分类计算。

- [主模块](natflow_dpi.c)在 `ct->lock` 内复用 `dpi_automaton` 的高半部。位 16..22 记录首次未得到有效应用 ID 的 HTTP Host、TLS SNI 或 QUIC SNI 来源，沿用事件源编号 1..3。仅处理已注册库实际查过的主机名，不含 DNS 查询。位 23 记录完整 ClientHello 没有 `server_name` 扩展。位 24..31 记录首次结束原因，取值和文本见 [natflow_history.h](natflow_history.h)、[字段说明](README.md#dpi-unknown)。没有来源时显示 `none`，没有结束原因时显示 `unavailable`。
- 共享域名入口与库内 HTTP 报文解析共用首次未命中记录。库 v3 对已规范化并实际查表但没有命中的 Host 可返回 `app_id=0, source=HTTP`。主模块仅接收 TCP 原始方向的该提示，在原有 `ct->lock` 内、更新预算前记录。提示不改变候选、计数口径或事件。随后任一有效命中仍清除诊断。旧主模块忽略此提示，旧库不返回此提示，ABI 和低 16 位状态版本均为 1。
- L7 的 TCP、QUIC 共用解析结果。只有 ClientHello 结构完整、扩展边界恰好覆盖剩余握手且没有类型 0 才能置位，允许旧版握手省略扩展区。TCP 还要求本条 TLS record 已收齐。缺少 QUIC CRYPTO、截断、扩展长度异常、存在但为空或无可用主机名的类型 0 均不置位。已有可见主机名的提前返回逻辑保留。此判断检查结构边界，不校验所有扩展内部语义。
- L7 通过 packet view 的 `NATFLOW_L7_PACKET_F_NO_SNI` 传递结果。QUIC 先结束 host consumer，故在 packet consumer 原有锁内检查本包入口的原始方向与 DPI domain 掩码，在检测结束前记入位 23。在线与摘链输出共用 `natflow_unknown_reason()`。结束原因缺失时返回 `unavailable`，否则依次检查查库来源、无 SNI 标志，分别输出 `domain_miss`、`no_sni`，余下为 `no_evidence`。位 23 不影响 `dpi_miss` 文本。
- IPv4 和 IPv6 仅在原始方向、原始 UDP 目的端口为 443 或 7844 且 DPI 域名检测运行时采集 [QUIC 解析结果](README.md#dpi-quic)。检查长包头及固定标志位，版本 0 不作为未知版本。按版本解释包类型，非 v1 的非零版本只有在 DCID 长度为 1..20、SCID 长度为 0..20 且两个字段均完整时才报告 `unsupported_version`。仍只解析 v1 Initial，不额外拉取报文。
- `view->quic_diag` 经 packet consumer 原有的 `ct->lock` 保存到 `natflow_t.status` 位 25..27，零表示没有细分记录。这几位不参与转发、等待条件或库状态，旧主模块回退时可直接忽略。按 `no_initial`、`unsupported_version`、`parse_failed`、`incomplete` 依次保留较深进度，后续短包不能覆盖先前分段证据。只有 `unknown` 且 `no_evidence` 才输出 `dpi_quic`。查表未命中和完整握手无 SNI 仍优先，应用命中仍清除全部诊断。在线和摘链时复制同一进度值并共用输出逻辑。连接结构大小不变，不增加锁或报文计数器。
- [QUIC 分段计数](README.md#dpi-quic-events)在 IPv4/IPv6 主机名解析期间用栈上的位掩码按报文去重，退出时仅当原始 consumer mask 含 DPI_DOMAIN、方向为 original 且 DPI 仍启用才累计到 `/dev/natflow_dpi_ctl`。计数包括后来命中应用的包。各项可重叠，`events_clear` 随其他 DPI 计数重置。未增加会话字段、预算、定时器或跨 CPU 查找。
- 取到缓存的前缀或后段计 `quic_cache_hit`，随后得到 FOUND 或 NO_SNI 再计 `quic_reassembled`。先前状态为 INCOMPLETE 且域名检测仍在继续时，有效 Initial 查空计 `quic_cache_miss`，NO_INITIAL 结束域名检测计 `quic_non_initial_stop`。原状态为无锁采样，并发、重载或换核时不能据此归因。NEED_MORE 计 `quic_need_more`。存在前缀或后段时尝试保存，按结果计 `quic_cache_saved` 或 `quic_cache_store_failed`。
- 有效非空 CRYPTO 帧从连续前缀之后开始时计 `quic_crypto_gap`。超过乱序窗口或区间数量限制另计 `quic_gap_skipped`，分配失败计 `quic_crypto_nomem`。暂存区间使连续前缀延长时设置流内 `used_pending`，之后得到 FOUND 或 NO_SNI 的报文计 `quic_gap_recovered`。同包乱序也可恢复，跨包恢复可同时计入 `quic_reassembled`。完整重传覆盖后段而未借助它延长前缀时，不据此设置 `used_pending`。
- 管理端的 `meta.by_quic` 汇总通过用户、服务和字节筛选的未知 UDP/443 和 UDP/7844 连接，`meta.quic_ports` 列出实际参与的端口。按上述四个细分值、`no_sni`、QUIC 的 `domain_miss` 和 `unavailable` 互斥分组，统计早于 `--top`。无细分信息的旧版 `no_evidence` 归入 `unavailable`。该分组描述解析证据，不能作为 QUIC 协议或具体应用判定。
- 保留 conntrack 重载主模块时不追溯旧证据。早期模块已写结束原因但没有无 SNI 标志的终态连接，在来源为零时会显示 `no_evidence`，在线和摘链输出相同。跨版本比较只统计新连接。
- 识别库仅收发低 16 位。等待时保留已记录的证据。未命中终态清除预算和低 16 位，保留诊断信息。命中清除整个状态字。终态后的清理和迟到的域名结果均不能改写诊断。诊断字段不参与应用判定、加速准入或事件编码。在线诊断随 DPI 编译，独立于摘链接口和采样开关。
- 配套 X-WRT 的 `natflow-dpi` 服务在启动和重载时读取 `natflow.dpi.unknown_min_bytes`，缺省为 0。仅当 `unknown_available=1` 时才下发阈值，独立于历史开关。通过服务关闭 DPI 时将运行阈值置零，保留 UCI 中的配置值。直接写内核 `enable=0` 不修改阈值。持久化范围只含配置，样本保留在内存中。
- [摘链采样](natflow_unknown.c)在 v1 回调注册成功后独立注册 0400 的 misc 设备。不可用时 `unknown_available=0`，设置阈值返回 `-EOPNOTSUPP`，不影响全局结算和历史。设置阈值和打开设备都检查 `ns_capable(&init_user_ns, CAP_NET_ADMIN)`。默认 `unknown_min_bytes=0` 不分配常驻缓存。启用时写十进制 u32 正数，输出 `unknown_capacity=128`、`unknown_recorded` 和 `unknown_overwritten` 等状态。
- 只采集成功结算的 `unknown`。按上传和下载字节之和判断是否达到阈值，使用差值比较避免 u64 回绕。先用 `READ_ONCE` 快速排除，再持 `raw_spin_lock_irqsave` 复核缓存及阈值，直接覆盖最旧槽。按值保存用户、原始五元组、上传方向、上下行字节、诊断字段和摘链时的运行秒数。回调不分配、格式化或持有指针。读取量与历史表大小无关。
- 配置写由 mutex 串行，先分配新缓存，再持自旋锁交换，释放锁后回收旧缓存。分配失败或重复写原值保留旧样本。换阈值清空计数，设零停采并释放。改 DPI 开关、换库、清队或清历史均不清样本。每次打开先分配一份有界快照，在自旋锁下复制，锁外用 `seq_file` 输出，关闭时释放。已打开的快照不随新写入或停采改变。卸载时先注销摘链回调再销毁设备和缓存。
- [管理端工具](tools/natflow-dpi-unknown.py)先读已摘链样本，再读一次连接快照。默认用 `--raw --app 0`。关联日志时用完整 `--raw`，在筛选前把所有 TCP/UDP 原始五元组和摘链样本一起查重，包括未跟踪、等待、已识别以及不满足归属或记账条件的行。只有可统计的未知连接进入报告。按用户和阈值过滤后，先按原因汇总连接数和字节，再截取前 N 条明细。旧快照仅有明确的查库来源时可推断 `domain_miss`。跨表读取可能短暂漏掉刚摘链的记录。样本不能再叠加到历史流量。可选 X-WRT 日志只按原始五元组关联，在线采集时还排除显著晚于摘链时刻的日志。重复元组、多个主机、`no_sni` 或来源冲突不选域名。本地源码对照仅说明该份静态域名表是否覆盖候选，不能证明连接使用了同一版本的库。

<a id="dpi-history"></a>

#### 用户应用历史表

- `natflow_ct_unlink_init()` 成功获取并注册 v1 接口后调用 `natflow_history_init()`。
  只读 misc 设备 `natflow_dpi_history` 使用动态 minor 和 0400 权限。接口缺失、已占用或
  设备注册失败时 `history_available=0`，不影响原有模块初始化及可用的全局结算。设备注册失败
  记录实际错误码。只在 `history_available=1` 时输出其余 `history_*` 字段。
- 唯一写入入口为 `natflow_final_account()`。复制用户地址族、IP、`app_id` 和分类状态作为键，
  `unknown` 和 `pending` 都是 ID 0，按状态分开。每次累计连接数及上下行包数、字节数，
  共五个 u64。仅按 IP 识别用户，同 IP 重用会合并。统计仅驻内存，无自动老化或淘汰。
- `history_capacity` 默认为 4096。预分配等量的 64 字节节点和一半数量的 u16 桶头，
  1 起始的节点编号同时用作链表 next，0 表示链尾。每张表有随机种子，用 jhash2 选桶。
  64 把共享的 raw spinlock 以 irqsave 保护桶的查找、插入、累计和复制。每桶最多 16 项，
  未命中才通过 `atomic_fetch_add_unless()` 预留槽位。表满仍更新已有键，未能插入的每条
  连接累计到 `history_insert_failed` 和 `history_overflow_{upload,download}_{packets,bytes}`。
  `history_chain_full` 是其中桶满的次数。计数独立采样，不承诺跨字段的一致快照。
- 历史命令复用 DPI control 的单 open 输入锁。错误语法返回 `-EINVAL`，无可用设备返回
  `-EOPNOTSUPP`，缺少 init_net 的 `CAP_NET_ADMIN` 返回 `-EPERM`。配置与读取共用
  `history_lock` mutex，回调只在内核提供的 RCU 读侧访问 `history_active`，不取 mutex。
  `history_capacity=N` 仅允许 64..32768 的 2 的幂。表已分配时修改容量返回 `-EBUSY`，
  重复设置同一容量成功。
- `history_enable=1` 首次分配或恢复原表，`history_enable=0` 撤销发布并等待在途写入，
  保留数据供查询。`history_clear` 在启用时先分配空表、发布替换、等待 RCU 读侧退出后释放旧表，
  内存不足返回 `-ENOMEM` 且保留旧表。暂停时清空直接释放。记录归属取决于摘链回调读取到的
  表指针。修改 DPI 开关或 `events_clear` 不改变历史状态。暂停、清空均不改变 2.1 全局结算。
- `history_enable` 与 `history_allocated` 分别表示正在写入与保留表内存。`history_entries`
  统计已预留槽位。`history_generation` 在首次分配及每次清空时递增。历史设备支持多读者，
  不可 seek。每个 open 有独立的代次及 16 项暂存区。`seq_file` 每次填充持有控制锁，按桶迭代，
  在桶锁内复制，锁外用 `ip app_id state connections upload_bytes download_bytes upload_packets download_packets`
  顺序输出一行一项的 `key=value` 文本。读操作不消费记录。换表后旧缓冲可能仍有剩余数据，
  下一次继续扫描时返回 `-ESTALE`，调用方须丢弃整次采样并重新打开。
- `natflow_dpi_exit()` 不持有历史表。PATH 退出后，`conntrackinfo_exit()` 在注销观察者并
  等待 RCU 后移除历史设备和表，最后释放可选内核符号。新源码和头文件需同时进入 Kbuild 与 DKMS 源码清单。

<a id="dpi-usage"></a>

### 用户态应用流量汇总

[natflow-dpi-usage](tools/natflow-dpi-usage.c) 是一次性 C 采集程序。[选项及 JSON 字段](README.md#dpi-aggregate)由工具提供。它不创建内核统计表，不接管事件队列。

[X-WRT 配套包](README.md#dpi-xwrt)把识别库、采集命令与配置服务分开。`kmod-natflow-dpi-lib` 依赖主模块，S95 服务加载并在内存文件系统中保留当前库。`reload` 只替换识别库，失败时尝试恢复旧库并返回失败，磁盘软件包须另行回退。`natflow-auth` 在用户和区域初始化后应用 `natflow.dpi.enabled`、`history_enabled` 和 `history_capacity`。服务根据 `history_available` 判断能否写历史控制命令，关闭识别或停止服务时暂停历史，重载不清表，不调整已分配表的容量。该联动由 init 脚本实现，内核的 `enable` 和 `history_enable` 仍可独立控制。LuCI 的应用识别页面只需在刷新时执行一次 `natflow-dpi-usage --raw`，不占用 DPI 事件队列。

- 控制口提供 `library_generation` 时，工具每轮读取一次只读目录。检查 ID 递增、名称、条目数后，历史和当前连接共用同一名称表。旧版控制口缺少该字段时使用内置名称。JSON 的 `meta` 附带识别库状态。
- 每轮读取 DPI 控制状态，历史表已分配时读取一次历史（含暂停的表），历史启用时在连接 fd 上选择 `dpi=usage`，旧主模块返回 `EINVAL` 时回退 `dpi=1`。历史未启用时直接选择 `dpi=1`。同一 fd 读到首个 EOF，最后重新打开控制口复核识别库代次、目录修订号以及历史可用性、代次、分配和启用状态。变化或 `ESTALE` 导致整轮重采，最多 3 轮。各轮共享约 30 秒的单调时钟预算，在读写系统调用之间检查。
- 64 KiB 缓冲按换行分割，跨 read 保留未完成行。`EINTR` 和 `EAGAIN` 在同一 fd 重试，写操作遇到 `EAGAIN` 重发完整命令。缺失必需字段、只有一组计数、记录截断或数值越界使本轮失败。输出从采集、复核和所需汇总全部成功后开始。
- 汇总模式的用户应用表按 16 字节二进制地址、地址族、u32 应用 ID、分类状态索引，按需扩容。每个值分别保存历史、当前、待结算的五项 u64 统计。`expired=1` 行贡献一条 `settling`，其余连接行贡献一条 `live`，历史行取 `connections`，累计溢出报错。跳过 `untracked`、无用户、无方向、无计数的连接。保留 ID 为 0 的 `unknown` 和 `pending` 两组。全局结算和历史溢出计数不参与分组。
- 汇总时先按可选的地址和应用筛选，再从所有命中分组按应用及状态生成合计。两表各自按双向总字节数降序，同值按应用 ID、状态、地址族、地址升序。`--top` 仅限制输出。内存随分组数增长，不保存整张连接表。
- [`--raw`](README.md#dpi-raw) 共用采集和重试流程，跳过分组和排序。按扫描顺序每 128 行分配一块，暂存筛选后的二进制记录。内存随输出行数增长。复核通过后一次输出 `meta/history/connections`，重试时释放本轮全部记录。历史沿用已结算的用户应用行，连接保留原始和应答两个方向、计数和上传方向，未纳入汇总的连接仍可查，缺失值用 `null`。未知连接只透传内核提供的诊断字段，兼容无字段、仅 `dpi_end/dpi_miss`、追加 `dpi_reason` 和可选 `dpi_quic` 的格式。其他状态、旧内核格式和汇总输出保持不变。原始输出不支持 `--top` 或 `--apps`。
- 原始 `connections` 中待结算行带 `expired:true`，`meta.expired_rows` 单列过期数。缺失标记按未过期处理，禁止按剩余秒数推断。CLI 与 JS 汇总将可归属的待结算行按原方向规则计入 `total`，仅有待结算量时输出 `settling` 分项。前端连接索引及在线未知诊断排除过期行，关联日志时仍保留同元组冲突检查。
- [前端示例](docs/examples/dpi-usage.mjs)每次刷新只解析一份全量响应。按用户建立连接引用索引，用 `BigInt` 计算各用户和全网的应用排行。后续按用户、应用、状态、协议筛选和分页均在本地完成。回归入口为 [test-dpi-usage.py](tests/test-dpi-usage.py)。
- 配套 X-WRT LuCI 从 `1.0.2-r14` 起，每次刷新并行读取一份 `--raw` 和一次 `luci.natflow.get_mac_users`。以用户表的 `ip[]`、`ip6[]` 建立地址到 MAC 的映射，主机名只用于显示和搜索。按 MAC、应用 ID 和分类状态合并各 IP 的 `total` 字节数，不叠加用户表计数。以 `user_ip` 关联未过期的连接，保留实际用户地址和方向。缺失或冲突的映射回退到独立 IP。历史表没有保存当时的 MAC，IP 复用可能改变页面归属。回归入口在配套软件源的 `luci-app-natflow-users/tests/dpi-users.mjs`。
- 从 `1.0.2-r15` 起，宽度不超过 800 CSS 像素时按应用排行、用户排行和连接分视图展示。点击排行项后切到另一维度，设备和应用均选中时打开匹配的连接。三个视图复用同一份快照。协议、搜索和排序只作用于连接列表，连接页签计数为筛选后的总条数，切换视图保留筛选条件。
- 从 `1.0.2-r16` 起，桌面端按 LuCI 内容区可用宽度调整双排行与连接表布局，复用同一份连接行。点击排行后保留原项的键盘焦点，概览中的“当前连接”和翻页操作定位到列表标题。概览计数取设备与应用的交集，列表标题计数再叠加协议与搜索条件。排行条长度相对本榜第一名，百分比按本榜总流量计算。

<a id="sysctl"></a>

## 8. Sysctl 规格

条件：`CONFIG_NATFLOW_URLLOGGER`。

路径：`/proc/sys/urllogger_store/`

| 名称 | 默认值 | 权限/行为 |
| --- | --- | --- |
| `enable` | 0 | 开关 URL event 和 Host ACL consumer；不控制 DPI consumer。 |
| `count` | 0 | 当前已缓存待读 URL 记录数，只读语义。 |
| `timestamp_freq` | 10 | 相同 URL 合并时间窗口，也是读出前的最小老化秒数。 |
| `merge_by_sport` | 0 | 非零时，合并同一 URL 还要求记录中的源端口相同。按每条新记录读取一次开关，不清队、不回溯。 |
| `tuple_type` | 0 | URL 记录使用的 conntrack tuple 方向。0=dir0 src/dst；1=dir0 src/dir1 src；2=dir1 dst/dir1 src。 |

URL 日志的 `enable=0` 关闭 URL 事件和 Host ACL。共享 L7 hook 仍可根据独立的 DPI 开关处理域名和报文分类。

<a id="ipsets"></a>

## 9. ipset 契约

Natflow 不创建 ipset，只按名称查找和测试/添加/删除。用户态负责创建合适 family/type 的 set。

取得集合引用并检查类型、维度和地址族后，直接调用 `variant->kadt`。Linux 4.2 前使用集合读写锁。4.2 至 6.4 的查询使用 `rcu_read_lock_bh()`，6.5 起沿用调用方的 RCU 读侧保护。查询返回 `-EAGAIN` 时先退出查询读侧临界区，再通过与普通增删相同的 `natflow_ip_set_update()` 补写，保留命中返回值。

从 4.2 起，写操作默认持有 `set->lock` 自旋锁。内核有 `region_lock` 字段且集合类型自行分区加锁时，跳过外层集合锁。Kbuild 优先检测目标内核 `include/linux/netfilter/ipset/ip_set.h` 中的 `region_lock` 字段并为 `natflow_common.o` 设置 `NATFLOW_HAVE_IP_SET_REGION_LOCK`，未找到头文件时回退到版本判断（5.4.24+、5.5.8+、5.6+）；显式通过 `EXTRA_CFLAGS` 传入时跳过自动探测。

公共封装：

| wrapper | dim/flags | set 不存在时返回 |
| --- | --- | --- |
| `ip_set_test_src_ip()` | `IPSET_DIM_ONE` + `IPSET_DIM_ONE_SRC` | `-EINVAL` |
| `ip_set_test_dst_ip()` | `IPSET_DIM_ONE` + dst 语义 | 0 |
| `ip_set_test_dst_netport()` | `IPSET_DIM_TWO` + dst 语义 | 0 |
| `ip_set_add_src_ip()` | `IPSET_DIM_ONE` + `IPSET_DIM_ONE_SRC` | 0 |
| `ip_set_add_dst_ip()` | `IPSET_DIM_ONE` + dst 语义 | 0 |
| `ip_set_del_src_ip()` | `IPSET_DIM_ONE` + `IPSET_DIM_ONE_SRC` | 0 |
| `ip_set_del_dst_ip()` | `IPSET_DIM_ONE` + dst 语义 | 0 |
| `ip_set_test_src_mac()` | `NFPROTO_UNSPEC` + `IPSET_DIM_ONE_SRC` | `-EINVAL` |

这种“不存在时有的返回 0、有的返回 `-EINVAL`”是行为契约的一部分：host ACL 用 `-EINVAL` 判断对应 IP/MAC set 是否根本不存在，vline 过滤则把不存在视为未命中过滤。

使用点：

| 名称来源 | 用途 |
| --- | --- |
| `auth sipgrp` | 认证规则源 IP 范围。 |
| `auth ipwhite` | 认证规则源 IP 白名单。 |
| `auth macwhite` | 认证规则源 MAC 白名单。 |
| `dst_bypasslist_name` | 认证阻断/重定向时目标 IP 旁路。 |
| `src_bypasslist_name` | 认证阻断/重定向时源 IP 旁路。 |
| QoS `user`/`remote` 名称 | 用户/远端 IP 集合。 |
| QoS `user_port`/`remote_port` 名称 | 端口集合。 |
| `vline_filter_dst_netport`、`vline_filter_dst`、`vline_filter_src`、`vline_filter_src_mac` | IPv4 vline 过滤。 |
| `vline_filter6_dst_netport`、`vline_filter6_dst`、`vline_filter6_src`、`vline_filter_src_mac` | IPv6 vline 过滤。 |
| `host_acl_rule<id>_ipv4/ipv6/mac` | host ACL 规则附加过滤。 |

<a id="state"></a>

## 10. 核心数据结构

### 10.1 `natflow_route_t`

每个方向保存一次慢路径学习得到的转发信息：

- `mtu`：路由 MTU。
- `vlan_present`、`vlan_proto`、`vlan_tci`：出口 VLAN 信息。
- `l2_head[NF_L2_MAX_LEN]`：二层头缓存，最大 `14 + 8 = 22` 字节，可包含 Ethernet + PPPoE。
- `l2_head_len`：二层头长度；PPP/RAW 等可能为 0。
- `ifname_group`：出口设备是否在 ifname group。
- `ttl_in`：IPv4 TTL 或 IPv6 hop-limit 入值，用于区分 bridge/route 转发。
- `outdev` 为出口 `net_device` 指针，偏移 32。

### 10.2 `natflow_t`

挂在 conntrack 扩展中的 NATflow 会话对象：

- `magic`：path magic 快照。magic 变化后重新学习。
- `qos_id`：匹配到的 QoS 组 id，从 1 开始。
- `status`：`NF_FF_*` 状态位。
- `rroute[2]`：两个方向的 `natflow_route_t`。
- `ppp[2]`：逻辑 PPP 接口的 ifindex，索引与 `rroute[]` 一致，用于接口补账。
- `app_id` 是 DPI 的常驻应用分类结果。L7 shared hook 在解析前先确保 natflow session，静态域名和固定协议或应用状态机只在确认命中后提交非零 ID。连接快照结合状态位解释 `app_id=0`，证据来源和方向见 DPI 事件。
- `dpi_byte_count[2]`、`dpi_packet_count[2]` 和自然对齐的 `dpi_automaton` 低 16 位共 8 字节，保存等待期间的检测预算和识别库状态。低半部 `bit15=0` 时低 8 位保存 discovery machine-class mask，bit 8 记录英雄联盟手游 UDP 请求线索，`bit15=1` 时 `bits14..8` 保存 claimed machine、`bits7..0` 保存 state。RDP、SOCKS、WhatsApp 和加密邮件（IMAPS、POP3S） 使用 claimed machine。高 16 位保存[主模块诊断信息](#dpi-unknown)。整个字在 `ct->lock` 内更新，不属于事件 ABI。

重要 `NF_FF_*` 位：

- `NF_FF_ORIGINAL_DSA` / `NF_FF_REPLY_DSA`：记录硬件 offload/DSA 方向相关状态。
- `NF_FF_ORIGINAL_OFFLOAD` / `NF_FF_REPLY_OFFLOAD`：记录方向化硬件 offload 状态。
- `NF_FF_ORIGINAL` / `NF_FF_REPLY`：方向标记。
- `NF_FF_ORIGINAL_OK` / `NF_FF_REPLY_OK`：对应方向路由学习完成。
- `NF_FF_ORIGINAL_CHECK` / `NF_FF_REPLY_CHECK`：对应方向已经检查过。
- `NF_FF_FAIL`：fastnat/offload 失败，使用 `ff_fail_second` 记录失败秒数的低 16 位。按无符号差值退避约 8 秒，到期后的首个可用包重试。桶满仅清除失败方向的 CHECK，硬件失败时若双向 CHECK 仍在，则重新检查一个方向以触发下发。旧 `NF_FF_RETRY` 位保留。
- `NF_FF_BRIDGE` / `NF_FF_ROUTE`：桥转发/路由转发判断。
- `NF_FF_QOS_TESTED` / `NF_FF_TOKEN_CTRL`：QoS 已测试/需要 token 控制。
- 用户限速与连接的 QoS 规则独立要求 token 控制。发布时复核限速标记，保活完成计数回写后撤销受限连接的双向快表。连接辅助转发和 POST_ROUTING 按当前用户标记及 qos_id 同步控制位，两项都解除时清除双向 CHECK 以允许重新建表。
- `NF_FF_FORCE_FASTNAT`：强制 fastnat 相关标记。
- `NF_FF_USER_USE`：用户认证模块正在占用该流，fast path 必须暂停。
- `NF_FF_L7_USE`：shared L7 parser 正在等待 HTTP/TLS/QUIC 解析、URL consumer 或 DPI host consumer terminal，fast path 必须暂停。
- `NF_FF_IFNAME_MATCH`：ifname group 过滤已检查。
- `NF_FF_DPI_USE`：`natflow_t` 内 DPI 瞬态 context 有效，packet consumer 正在等待 terminal，fast path 必须暂停。
- `NF_FF_L7_URL_DONE`：URL/HostACL consumer 已进入终态；不属于 busy bit。
- `NF_FF_L7_DPI_DOMAIN_DONE`：DPI domain consumer 已进入终态；覆盖 HTTP/TLS/QUIC host 和 DNS QNAME domain 分类，不属于 busy bit。
- `NF_FF_L7_DPI_PACKET_DONE`：DPI packet consumer 已进入终态；覆盖全部固定原生协议机器，不属于 busy bit。
- `NF_FF_BUSY_USE = NF_FF_USER_USE | NF_FF_L7_USE | NF_FF_DPI_USE`。

### 10.3 conntrack status 位

Natflow 复用 `ct->status` 的高位和扩展位：

- `IPS_NATFLOW_MASTER`：bit 31。
- `IPS_NATCAP_SESSION`：bit 30。
- `IPS_NATFLOW_SESSION`：bit 29，表示 conntrack 已挂载 natflow 会话扩展。
- `IPS_NATFLOW_USER`：bit 16，表示 fakeuser conntrack。
- `IPS_NATFLOW_USER_TOKEN_CTRL`：bit 17，用在 fakeuser 上表示用户级限速。
- `IPS_NATFLOW_CT_DROP`：bit 17，用在普通 ct 上表示该连接应丢弃；与上一个宏同 bit，不同上下文使用。
- `NATFLOW_USER_BYPASS` 在所有内核上固定使用 conntrack bit 15，对应内核的 `IPS_HW_OFFLOAD`。构建 natflow 镜像时，通过构建配置排除 Netfilter flowoffload 模块。内核 conntrack 仍会输出 `HW_OFFLOAD`，SNAT 候选端口接近耗尽时仍用该位判断能否立即复用 TIME_WAIT 连接的端口。
- `IPS_NATFLOW_FF_STOP`：bit 18，永久停止该 ct 的 fast path。
- `IPS_NATFLOW_L7_HANDLED`：bit 19，当前复用为 L7_SKIP 派生 hint。真实 URL/DPI shared L7 终态仍使用 `natflow_t.status` 中的 URL、DPI domain 和 DPI packet done bit；当这些 done bit 证明当前 active consumer 全部完成后，L7 设置该 conntrack status bit，后续包在 L7 入口快速跳过解析和 session 检查。
- `IPS_NATFLOW_SKIP_BRIDGE`：bit 20，用于 bridge/non-bridge 双 hook 去重。
- NATCAP 相关位保留用于兼容。

AI 重建时必须注意 bit 17 在 fakeuser 和普通 ct 上语义不同，不能简单合并成一个枚举。

### 10.4 `natflow_fastnat_node_t`

fastnat 哈希表节点，cacheline 对齐，保存：

- `outdev`、`ifindex`：出口设备和入口 ifindex 校验。
- `jiffies`、`magic` 保存节点活动时间和路径版本。`sample_jiffies` 单独记录软件采样时间，与 `jiffies` 同宽。
- `vlan_present/proto/tci`。
- `flags` 保存地址族、TCP/UDP、bridge 和出口封装标志。`FASTNAT_L2_FWD` 允许复用 L2 头，`FASTNAT_L3_FWD` 允许复用 IP 地址和端口。`hw_offloaded` 单独记录硬件接管状态。完整 L2 头和长度保存在会话的 `rroute[]` 中。
- 原始 tuple、NAT 后 tuple、IPv6 地址。
- `h_dest`、`h_source`、PPPoE SID、路径 MTU 位于前 64 字节。源、目的 MAC 分别按 `ETH_ALEN` 读写。
- `flow_bytes` 用于采样阈值判断。每个原始 skb 同时更新一组 `speed_bytes[]`、`speed_packets[]`。结算时先将四个包数桶相加，速率窗口过期也保留累计包数。
- `u16 owner_cpu` 位于偏移 84，复用原总包数字段的空间。零表示空闲，非零值为归属 CPU 编号加一。节点内没有连接指针，无需为软件结算另建按槽索引的数组。
- `csum_diff_addr`、`csum_diff_all`：建表预计算的 IP 地址伪首部一补数校验和差值与含端口总差值。节点字段占 192 字节，由 `BUILD_BUG_ON` 约束 64/128/192 字节边界及对齐后的大小。keepalive 通过 conntrack 关联的 fakeuser 回写用户统计。

表大小：

- `natflow_fast_nat_table` 只在 `CONFIG_NETFILTER_INGRESS` 下分配；未定义该宏时，path 仍注册 IPv4/IPv6 PRE_ROUTING 和 POST_ROUTING hook（以及 bridge PRE_ROUTING 兼容 hook），但没有软件 fastnat 表和实际 vline/relay 数据面。
- 内核导出 `NATFLOW_OFFLOAD_MTK_HNAT_16K_4WAY`：`16384`，`4-way`；旧 `NATFLOW_OFFLOAD_MTK_HNAT_8K_4WAY`：`8192`，`4-way`。AN7563 SRAM 专用配置优先于 MTK 配置。
- MT7988/MT7987/MT7986/MT7981 且启用相关 offload：默认 `16384`，`4-way` 相邻槽探测；内核显式表容量宏优先。
- x86/x86_64：`16384`，`4-way` 相邻槽探测。
- 其他常见 64 位/ARM/ARM64：`8192`，`2-way` 相邻槽探测。
- ATH79/MT7620 等资源较小平台：`4096`，`2-way` 相邻槽探测。

hash 和冲突模型：

- IPv4 hash 输入为源 IP、目的 IP、源端口、目的端口；IPv6 hash 输入为源/目的 IPv6 地址 4 个 32 位分片和端口。
- ingress 确认 TCP/UDP 固定头可读后用 `memcpy` 读取 4 字节网络序端口对，哈希和同桶比较复用该值。槽位的 `ports` 与 `source`、`dest` 共用偏移 32 至 35 的空间，建表和匹配分别用一次 `WRITE_ONCE` 和 `READ_ONCE` 访问端口对，整槽仍可并发复用。conntrack 和硬件调用方保留分离端口参数，哈希结果与原算法一致。
- hash 结果会左移 1 位或 2 位，使低位预留给相邻槽探测；因此逻辑 bucket 数量是 `NATFLOW_FASTNAT_TABLE_SIZE / NATFLOW_FASTNAT_TABLE_WAYS`。
- 2-way 平台最多检查 `base`、`base + 1`；4-way 平台最多检查 `base` 到 `base + 3`。
- 冲突处理不是链表、开放寻址全表探测或动态扩容；只能在固定相邻窗口中使用空槽、过期槽或同 tuple 槽。
- 若固定窗口内都是未过期且不同 tuple 的节点，该方向不能写入 fastnat 表；双向流要求 original/reply 两个方向都获得可用节点。
- IPv4/IPv6 共用每桶一个忙位，16K 项、4 路时位图占 512 字节。建表与认领新批次互斥。只要归属标记非零，建表者就不能覆盖该槽。按 tuple 撤销路径可以立即使其失效，计数仍归原批次。后续普通命中和结算不取桶忙位。
- `natflow_offload_keepalive()` 和硬件 offload 路径用保存的 hash 回查节点，因此 hash/way 语义是软件 fast path 与硬件 offload 的共享契约。

超时：

- `NATFLOW_FF_TIMEOUT_HIGH = 30s`。
- `NATFLOW_FF_TIMEOUT_LOW = 25s`。
- `NATFLOW_FF_SAMPLE_TIME = 2s`。单槽累计到 2 GiB 后下一个命中提前采样，防止 32 位计数回绕。采样和后台补账均在回写后清空窗口，即使没有关联用户也不跨周期累积。
- `NATFLOW_FF_JIFFIES_REFRESH = max(HZ / 4, 1)`：软件 fastnat 成功准备出口时节流刷新 `nfn->jiffies`。`cmpxchg` 仅更新仍等于查表时读值的时间戳。2 秒采样窗口按实际 jiffies 计算。

### 10.5 fakeuser 与认证数据

fakeuser 不是普通用户态对象，而是特殊 conntrack：

- IPv4 fakeuser tuple：源地址为用户 IP，目标地址为 `NATFLOW_FAKEUSER_DADDR`，UDP 源端口 0、目标端口 65535。
- IPv6 fakeuser tuple：源地址为用户 IPv6，目标地址以前缀 `ffff::` 形式构造。
- fakeuser 扩展尾部挂 `fakeuser_data_t`，保存活动时间戳 `timestamp`、MAC、源流量入口设备名、认证状态、规则 id、vline LAN 侧标志、速度窗口、token ctrl 等；来源学习和单纯保活共用 `timestamp`，使用不同时间门槛。
- fakeuser 生命周期依赖 conntrack timeout；默认无流超时 1800 秒。已关联业务连接的流量记账及有效 `offload_keepalive` 回调通过 `natflow_user_keepalive()` 节流更新活动时间及超时，回调不要求流量增量。持续有流量或有效保活回调的长连接不依赖新连接续期；没有两者时正常老化，已老化节点不因此复活。
- synthetic fakeuser 使用的 per-CPU skb 由 `__alloc_skb()` 分配，user 模块退出且相关 hook 停止后必须用 `kfree_skb()` 完整回收，不能用 `kfree()` 只释放 skb 本体。
- `natflow_user_get(ct)` 沿 `ct->master` 链返回借用指针，不增加引用计数；调用方必须保持所属 conntrack 存活，且不得直接对返回值调用 `natflow_user_release_put()`。PRE_ROUTING reply 源地址不匹配时只退出，不释放该借用指针。`natflow_user_find_get[6]()` 和 `natflow_user_in_get[6]()` 返回独立引用，调用方使用后必须释放。
- `NATFLOW_FAKEUSER_DADDR` 定义为 `htonl(0x7fffffff)`；实现注释把它作为 fakeuser 专用目的地址，不应与真实业务 tuple 混用。
- synthetic fakeuser 路径必须把 `nf_conntrack_in()` 和 `nf_conntrack_confirm()` 返回的 conntrack 当作不可信 winner：已确认但没有 `IPS_NATFLOW_USER` 的对象必须在修改 extension 元数据前拒绝；confirm 后必须重新取回 winner，并在读取 fakeuser 尾部或关联 `master` 前再次验证该状态位。

认证状态：

- `AUTH_NONE`
- `AUTH_OK`
- `AUTH_BYPASS`
- `AUTH_REQ`
- `AUTH_NOAUTH`
- `AUTH_VIP`
- `AUTH_BLOCK`
- `AUTH_UNKNOWN`

认证类型：

- `AUTH_TYPE_UNKNOWN = 0`
- `AUTH_TYPE_AUTO = 1`
- `AUTH_TYPE_WEB = 2`

### 10.6 URL store 数据

`urlinfo` 保存：

- `timestamp`：以 uptime 秒为基准。
- 源/目标 IPv4 或 IPv6、端口。
- MAC。
- flags：hostname 来源协议 HTTP/HTTPS/QUIC、IPv6。
- HTTP method：NONE/GET/POST/HEAD。
- `hits`：合并命中次数。
- `acl_idx`、`acl_action`。
- 可变长 `data`：HTTP host+URI、TCP TLS SNI 或 QUIC Initial SNI。

同一时间窗口内相同 tuple/dport/data/flags/method 会合并，超过内存/数量限制时驱逐最老记录。
`timestamp` 使用 `(jiffies - INITIAL_JIFFIES) / HZ`，不是 Unix epoch；用户态若要转换为墙钟时间，需要结合系统 uptime。

<a id="extensions"></a>

## 11. conntrack 扩展和会话初始化

`natflow_session_init()` 在未确认 conntrack 上挂载 natflow 会话扩展：

1. 使用 `IPS_NATFLOW_SESSION_BIT` 防止重复初始化。
2. 确保 NAT 扩展存在。
3. 探测/使用固定扩展偏移，把 `nat_key_t` 和 `natflow_t` 放在 conntrack ext 尾部。
4. 兼容 NATCAP：若已存在 NATCAP key，则在 NATCAP 后追加 natflow key；否则写入 natflow key。
5. 设置 `natflow_off`，并写入共享 key 的 `NATCAP_MAGIC`、`len` 和 `ext_magic = (unsigned long)ct & 0xffffffff`。

硬约束：

- 代码依赖 `krealloc()` shrink 行为和当前内核分配器实现。源码明确说明在 KASAN、SLUB debug、redzone、poisoning 或对象移动语义下存在风险。
- `ct->ext->len` 超过 `NATCAP_MAX_OFF = 512` 不支持。
- `natflow_session_get()` 会校验 status bit、ext、magic、ext_magic 和 offset；任何不匹配均视为无 natflow 会话。
- `static_fixed_ext_off` 会在 `natflow_probe_ct_ext()` 中通过构造临时 conntrack 并添加所有扩展来探测；探测失败时使用默认 `256 / NATCAP_FACTOR`。
- 编译期通过 `BUILD_BUG_ON()` 验证 L7/DPI busy/done bit、`NF_FF_BUSY_USE`，并确认 `app_id` 后的 DPI 尾部布局为 4 字节 byte counters、2 字节 packet counters、2 字节快表失败时间 `ff_fail_second` 和 4 字节自然对齐的 `dpi_automaton`。automaton 使用低 16 位编码，高 16 位为主模块保留的域名证据和结束原因。DPI 尾部共 12 字节。conntrack ext 分配长度按目标 ABI 的 `sizeof(natflow_t)` 和对齐计算，包含 `ppp[2]`。`natflow_ct_ext_layout_validate()` 在运行期校验探测得到的 `nat_key_t` 偏移和 `natflow_off`。

AI 重建实现时必须显式处理 conntrack ext 内存布局，不能把 `natflow_t` 放进独立哈希表后声称兼容。

### 11.1 NAT 改写和校验和契约

认证/Host ACL 的原包 RST 转换先验证并拉取 IP/TCP 固定头，解除克隆数据区共享
（包括 shared_info），裁剪为无 payload 的 TCP RST，再重新获取指针。成功后清除 GSO 分段信息，
保留并重建 `CHECKSUM_PARTIAL` 种子或重算软件 checksum 并标记 `CHECKSUM_NONE`；
PPPoE 包同步更新 length。转换失败时调用方丢弃当前包。

认证和 Host ACL 用 `skb_copy_expand()` 构造独立 TCP 回复时，复制会保留原包 GSO 和头部偏移。
完成回复头部及软件 checksum 后，发送前统一调用 `natflow_tcp_reply_prepare()`：
按实际 TCP 位置重设 transport header，清除 GSO 分段信息，将 checksum 状态设为 `CHECKSUM_NONE`
并清零 skb csum，避免短回复继续按原 GRO/GSO 包分段。该 helper 只用于数据区独占且 checksum 已完成的回复。

`natflow_path.h` 提供 fast path 使用的内联改写函数：

- IPv4 SNAT/DNAT 会同时改写 IP 地址、TCP/UDP 端口、IPv4 header checksum 和 L4 checksum。
- IPv6 SNAT/DNAT 不存在 IPv6 header checksum，只逐个 32 位分片更新 TCP/UDP pseudo-header checksum，再改写地址。
- checksum 增量更新时，IP 地址变化传 `pseudohdr=true`，TCP/UDP 端口和 DHCP flags 等 L4 内容变化传 `false`；`CHECKSUM_PARTIAL` 的伪首部种子不随端口或 payload 修改，后续 offload/软件完成 checksum 时计入新内容。
- 软件 L1 fastnat 命中路径使用建表预计算的 `csum_diff_addr`（仅地址伪首部差值）和 `csum_diff_all`（地址加端口差值），由 `natflow_csum_replace_l3/tcp/udp()` 单次折叠更新校验和：`CHECKSUM_PARTIAL` 仅叠入 `csum_diff_addr`，`CHECKSUM_COMPLETE` 仅在 IPv4 地址变化时抵消 `skb->csum`（端口变化与 IPv6 地址变化均与 L4 checksum 变化相消）。依赖 conntrack 的慢快路径仍使用逐字段 `natflow_nat_ip_tcp/udp()` 和 `natflow_do_snat6/dnat6()`。
- UDP checksum 为 0 且 skb 不是 `CHECKSUM_PARTIAL` 时不会强制计算；若更新后 checksum 为 0，会写 `CSUM_MANGLED_0`。
- IPv6 分支只按固定 IPv6 header 后的 TCP/UDP 头计算，不解析 extension header。
- 非 TCP/UDP 返回失败或跳过，因此 fast path 建表和命中都围绕 TCP/UDP。

<a id="fastnat"></a>

## 12. fast path 算法

### 12.1 学习阶段

1. `natflow_session_learn()` 按 conntrack 方向，从当前 skb 的入口设备和 L2 头学习反方向出口，记录 MAC、VLAN、PPPoE、ifname group 和 `ttl_in`。
2. `natflow_path_post_ct_out_hook()` 确认 conntrack 后重新获取 ct 和会话，并在 IP POST_ROUTING 记录当前方向的逻辑 PPP 出口。
3. 反方向路由就绪时，POST_ROUTING 比较 `ttl_in` 和当前 TTL/hop-limit，判断桥转发或路由转发。判断阶段遇到有 helper 的 conntrack 时，设置 `IPS_NATFLOW_FF_STOP`。
4. POST_ROUTING 根据 `skb_dst()` 更新当前方向的路由 MTU。

学习会跳过不适合 fast path 的设备或协议，例如不运行/无 carrier、bridge/ovs/bond/macvlan、部分 PPP/PPPoE 或无法可靠构造 L2 头的路径。

#### PPPoE 收包与记账

Linux PPP 解封后调用 `skb_scrub_packet()`，释放 skb 上的连接引用。物理口已经记入已确认连接的流量仍在，逻辑口再次跟踪可能重复计数。修正只影响当前包的连接计数，保留协议状态和超时。

1. **物理口保留连接跟踪。** 方向 `dir` 的入口学习 `rroute[!dir]`。普通物理口报文不增加查表，纯桥接、vline 透传、快表直接发送和 PPE 回注均不扣账。
2. **学习和扣账共用入口判断。** `natflow_pppoe_ingress()` 先要求 `ARPHRD_PPP`。已有 `IFF_PPPOE` 标志时直接匹配，否则检查 IP 头前是否有两个可读字节，内容需为 `PPP_IP` 或 `PPP_IPV6`。沿用原有设备通知逻辑设置标志。有硬件卸载支持时检查 `ndo_flow_offload_check()` 返回的 PPPoE 标志，其他构建根据接口名的 `pppoe` 前缀设置。扣账还要求设备属于 `init_net`、正在运行且有 carrier。
3. **按连接和方向修正。** `natflow_track_slow()` 对匹配的 TCP 报文预查一次连接，FIN/RST 失效处理与计数检查共用查找结果。某些 TCP 段会被接受但不记账，因此用跟踪前的计数加 1 包及 IP 长度作为预期值。UDP 直接读取跟踪后的值。仅在跟踪成功、连接已确认且未在销毁、方向匹配、有记账扩展时继续。PPP 协议字段也可出现在其他隧道中，因此 `natflow_pppoe_rx_match()` 还要检查路径代次、非桥接、`ppp[!dir]` 的 ifindex 和反向路由就绪状态。`natflow_pppoe_route()` 要求反向二层头长为 `ETH_HLEN + PPPOE_SES_HLEN` 且协议为 `ETH_P_PPP_SES`。
4. **撤销一次增量。** 预期值至少为 2 包及两倍当前 IP 长度。通过 `atomic64_cmpxchg()` 分别比较并扣回 1 包和本包 IP 长度，扣字节失败时尝试恢复包数。
5. **本机发起的连接**在首次经 PPP 出口的 IP POST_ROUTING 中，若 TCP/UDP 连接尚未确认、有记账扩展且缺少 natflow 会话，补建会话并记录逻辑 ifindex，仍由内核正常确认。首个回包可在物理口学习反向出口。出口只记录 PPP 接口，扣账还须通过入口和反向路由检查。

**记账精度边界。** 在同一连接的路径有效期内，逻辑 PPP 入口应与反向发包的 PPP 出口一致，且到达该入口的慢路径报文应已在物理口记入同一条内层连接。多 WAN 可以按连接分流，只要每条连接满足这两个前提。修正复用连接的学习结果，不写 `skb->cb`，不依赖 `ndo_fill_forward_path`，也不逐包查询 PPP 通道或比对 SID、MAC。

| 不单独适配的场景 | 对连接计数的影响 |
| --- | --- |
| 同一连接固定从 `ppp0` 发出、从 `ppp1` 收回 | 反向发包的 POST_ROUTING 和当前收包的入口学习共用 `ppp[!dir]`。即使各方向都固定，接口索引也可能交替覆盖，导致漏扣、包数和字节数偏高。 |
| 同一条 conntrack 从 PPPoE 切到 PPPoL2TP，旧 PPPoE 反向路径仍有效 | 新入口也可能保留 PPP 协议字段。学习新接口索引后，旧 `rroute[!dir]` 仍可能匹配，导致仅在逻辑口记账的包被误扣，包数和字节数持续偏低。 |

缺少学习信息或入口标志和 PPP 协议字段均不可用时可能多计。包数和字节数的更新不具备跨字段原子性，并发清零、更新或摘链快照仍可能造成误差。见 [PPPoE 收包测试](tests/test-pppoe-ingress.py)。

### 12.2 命中阶段

下表区分槽位活动时间、报文触发的采样、后台补账和建表失败退避。后台扫描只结算已处理的流量。

| 触发条件 | 处理 | 观察边界 |
| --- | --- | --- |
| 已发布槽位命中 | 准备好出口后按约四分之一秒间隔刷新活动时间 | 当前方向软件命中允许恰好 25 秒，刷新对端要求年龄小于 25 秒。其他元组需等空槽或年龄超过 30 秒 |
| 距上次采样满 2 秒，或单向槽累计已达 2 GiB | 归属 CPU 的下一次有效命中回写累计量和有效速率，清空旧计数，当前包交给依赖 conntrack 的路径 | 有效保活会复核用户封禁和限速 |
| 采样年龄在 3 至 8 秒之间，含两端 | 归属 CPU 扫到该槽时尝试最后一次统计回写并释放批次 | 无需下一包。保持活动、保活和采样时间，跳过策略和卸载决策 |
| 未结算计数的采样年龄超过 8 秒 | 放弃这批增量，清空计数并释放归属 | 即使报文先于扫描到达或触发强制排空也不再补账。与 25 秒转发有效期独立 |
| 同桶建表竞争 `-EAGAIN` | 清失败方向的 CHECK | 后续符合条件的包可重试，不因竞争启动桶满退避 |
| 桶满 `-ENOSPC` | 只清失败方向的 CHECK，连接进入退避 | 以整秒计数差达 8 为门槛。持续流量通常等约 7～8 秒，稀疏流等下一个符合条件的包 |
| 硬件下发失败且两方向已检查 | 退避到期后重新开放一个方向检查 | 保留已有软件转发能力，硬件是否下发仍受平台和策略约束 |

`natflow_path_pre_ct_in_hook()` 在 NETDEV ingress 处理软件 fastnat 命中：

1. 如果 `disabled=1`，直接 accept。
2. 启用硬件转发且入口设备支持 offload 时，`natflow_ppe_returned()` 同时检查 `skb->hash` 和 `skb->vlan_tci` 的回注标记。命中后 IPv4 和 IPv6 均由 `natflow_ppe_reinject()` 处理，见 [PPE 回注边界](#ppe-reinject)。其他包继续下列步骤。
3. PPPoE session 包只解析一次 PPP 协议。IPv4/IPv6 路径按已识别的头长度临时剥离封装，回退时恢复封装和 checksum 状态。
4. IPv4/IPv6 基本校验：
   - 必须是 TCP 或 UDP。
   - IPv4 必须头合法、非分片、非组播/广播、校验正确。
   - ingress IPv4 会按 `iph->tot_len` 用 `pskb_trim_rcsum()` 截掉二层 padding/trailer；后续回慢路径采样不会恢复原始尾部字节。
   - IPv6 只直接支持 `nexthdr` 为 TCP/UDP；不解析扩展头。
   - 跳过已有 nfct 的包。
   - 处理线性/非线性/GSO 限制。
5. IPv4 和 IPv6 分别调用独立的 `natflow_fastnat_ingress4/6()`，与 conntrack 和 vline 的大函数隔开。两者内联同一份命中逻辑，地址族为编译期常量。按 tuple 计算 hash，在 2 或 4 个 slot 中匹配地址族、地址、端口和协议。
6. 校验 `magic` 后先检查超时，再检查入口 ifindex。已老化的同一 tuple 即使从新端口到达也会触发反方向出口重学。TCP FIN/RST 命中有效入口时进入关闭处理。其余包先确认或认领本方向的计数批次，只有归属 CPU 可以进入软件采样和快表转发。软件命中允许当前槽年龄恰好 25 秒，保活刷新对端槽要求其年龄小于 25 秒。
7. 直接读取出口、NAT tuple 和校验和差值并准备报文。出口设备为空时交回慢路径。通过 TTL/hop-limit 检查后，仅对需要修改 L3/L4 的 skb 执行 `skb_try_make_writable()`。GSO MSS 钳制在克隆 skb 上先解除 `skb_shinfo` 共享。纯桥转发且地址、端口保持时跳过 L3/L4 可写化。
8. 软件命中的单个非 GSO skb 若不带 VLAN 标签、出口不添加标签、需要重写普通 Ethernet 头，且头部可写、空间足够，则直接填充 Ethernet 头，按添加头部前的长度记账后发送。其他情况保留通用出口处理。
9. GSO 包先检查是否为 TCP 且出口头长度为 `ETH_HLEN`，再检查出口及 VLAN 能力。IPv4 使用 `NETIF_F_TSO`，IPv6 使用 `NETIF_F_TSO6`，校验和能力也按地址族检查。需要软件分段时，在重建封装前执行。
10. 软件分段从 L3 开始，新分段逐一填写以太网头及所需 VLAN/PPPoE 封装。所有分段都准备成功后按原始 skb 记一次，再逐段调用 `dev_queue_xmit()`。出口准备失败时按 skb 所有权清理。硬件接管出口同样在发送前记账，硬件回注沿用已记录的统计。
    - PPPoE 出口先读取内层 IP 长度并完成封装，再调用 `natflow_pppoe_prepare_xmit()`。此时 `skb->data` 位于以太网头，`mac_len` 为 `ETH_HLEN`，`protocol` 为网络序 `ETH_P_PPP_SES`，`network_header` 指向 PPPoE 会话头。软件快表、硬件接管和依赖 conntrack 的双栈出口共用该约定。

启用 ingress 时，`natflow_path_pre_ct_in_hook()` 只在回退时调用独立的 `natflow_path_slow()`，以免快表命中期间保留 conntrack 和 vline 的局部变量。入口保留本次读取的 path magic、已剥离的 PPPoE 长度和 `natflow_fastnat_action`。该枚举区分无额外动作、重学反向路由、尝试硬件卸载、清除当前方向的卸载标记和处理 TCP 关闭。慢路径按 `natflow_path_stage` 继续处理。

- `NATFLOW_PATH_CT4/CT6` 对应查表未命中、需要重学、触发采样或跳过查表的 NETDEV 报文。按地址族执行 conntrack 或 TCP 关闭处理，再依据会话状态和策略决定直接转发、丢弃或交回原生协议栈。
- `NATFLOW_PATH_VLINE4/VLINE6` 保留原有提前退出路径，直接进入对应地址族的 vline 和封装恢复逻辑。
- `NATFLOW_PATH_PRE_ROUTING` 用于已有内核 conntrack 处理的 PRE_ROUTING hook，跳过 NETDEV 入口和手动 conntrack 调用。未启用 ingress 时保留原来的直接入口。

- 依赖 conntrack 的 IPv4/IPv6 出口共用 GSO 判定。软件分段在逐段封装和 QoS 发送前完成。启用 ingress 时，逐段出口可更新 PPPoE 长度并补账，分段期间保留入口设备指针供 PPP RX 补账判断使用。
- 软件命中以 `NATFLOW_FF_SAMPLE_TIME = 2s` 或累计 2 GiB 为采样门槛，批量向 conntrack、用户和适用的设备回写累计量，再把当前包交给依赖 conntrack 的转发路径。
- 达到硬件卸载门槛时，先清除采样方向的 CHECK，保留有效对端槽及其未结算批次。双向校验发现对端五元组或路径版本不匹配、槽龄达到 25 秒时，按 `-EAGAIN` 只清除对端 CHECK，不触发桶满退避。建表顺序为正向、反向。正向发现反向失效时可在同一轮补建，反向发现正向失效时等下次建表机会。硬件下发仍要求双向槽有效。
- 依赖 conntrack 的转发路径发现双向累计包数对 256 取余等于 63 时，当前包继续由原生协议栈处理。该检查需要 conntrack accounting 扩展。

<a id="fastnat-owner"></a>

#### 软件快表批次的归属和结算

软件快表利用同一方向的收包 CPU 亲和性。正反方向独立，批次之间允许换核。
Linux 不保证同一五元组始终由同一 CPU 处理。`owner_cpu` 只记录本批次的计数
写入权，不绑定收包 CPU。PPE 回注走独立路径，不参与软件批次认领。

判断亲和性要看执行 `NF_NETDEV_INGRESS` 的 CPU。RSS 选择 RX 队列，未启用
软件分流时还要看 IRQ 和 NAPI 的执行位置。启用 RPS 时，内核在进入该 hook
前按流哈希和接收队列的 CPU 列表选核。哈希、映射和目标 CPU 在线状态稳定且
没有 RFS 改选时，多核 RPS 也能保持同流同核。调整 `rps_cpus` 或改变 IPv6
Flow Label 等参与软件哈希的字段，都可能让同一方向换核。

1. 每方向独立认领。首包尝试取得桶忙位，复核地址族、五元组、路径版本、入口和年龄后写入归属 CPU。冲突、其他 CPU 已认领或正在清表时，当前包回到依赖 conntrack 的路径。批次期间不持有连接引用。同 CPU 后续命中直接累计。
2. 有待处理批次时启动本地 delayed work。每轮最多检查 256 个节点的 `owner_cpu`，只处理归属本 CPU 的节点。有剩余批次时约 20 ms 后继续。16K 槽扫描一圈名义间隔约 1.28 秒，实际受时钟粒度和调度影响。转发和本地扫描都在禁止 BH 的上下文中处理计数。
3. 按 `now - sample_jiffies` 的无符号差值计龄。普通后台补账只在 [3, 8] 秒内执行。路径失效、CPU 下线、模块卸载和 `conntrackinfo_ctl kickall` 可以提前结算。空批次和超窗批次直接释放，避免无效查找。
4. 软件采样和最后一次补账都按节点五元组临时查找 conntrack。连接缺失、正在销毁或会话缺失时放弃增量并撤销仍有效的旧路径。槽位归属只保护计数与发布，无法区分同一五元组先后对应的连接。外部删除后立即重建同一五元组时，旧转发信息和未结算增量可能影响新连接。
5. 累计量回写已有的 conntrack accounting 扩展及仍有效的关联用户。速率仅合并未过期的时间桶。路径版本仍匹配时才尝试补记 PPP 和 VLAN。即时释放查找引用，清空批次计数后以 release 语义清除 CPU 归属。发布者和下一批次用 acquire 语义确认槽已释放。
6. 后台补账仅复用 keepalive 的查找和统计逻辑，不续期、不更改采样时间、不重新建表。外部删除或极短超时可能令尾量无法回写，硬件增量仍由后端上报。CPU 下线和模块卸载停止新增批次后排空，4.10 起使用 CPU 热插拔状态回调，旧内核在 CPU 停机后由通知回调接管。

批次内换核时，原 CPU 继续负责已累计的流量。其他 CPU 的包经
`NATFLOW_PATH_CT4/CT6` 进入 conntrack，不写原槽的 `flow_bytes` 和速率桶。
这会影响两项依赖快表增量的行为。

- 若回退包由 natflow 直接转发并绕过 VLAN 接口，快表结算不会为它补记 VLAN
  收发量。核对连接总量时应另看 conntrack 计数。
- `natflow_fastnat_sample()` 按该方向的 `flow_bytes` 判断卸载门槛。回退包
  未计入该值，可能使本次采样错过 `NATFLOW_FF_TRY_OFFLOAD`。后台补账也不触发卸载。

<a id="ppe-reinject"></a>

#### PPE 回注边界

这里只处理 PPE 命中后交回 CPU 发往外部设备的包。硬件已完成该方向的转发改写，表项失效时丢弃，避免再次进入 NAT。只有地址族匹配、找到反向槽且驱动提供回调时，才请求删除失效的硬件流对。

MTK 接收端应开启 **RX VLAN stripping**，回注标签由 skb 元数据携带。关闭剥离时的帧内 VLAN 解析不在支持范围内。现有 802.1Q 保护分支仅避免重复补标签。

| 外部设备回注模式 | 索引来源 | 出口 VLAN |
| --- | --- | --- |
| 定义 `CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH` 且 `hwnat_wed_disabled=1` | 下发流表时将该方向的快表索引写入 VLAN TCI。回注先从 `skb->hash` 提取索引，结果为零时才从 `skb->vlan_tci` 提取 | 清除临时标签，外部设备出口无标签。有线端仍可使用业务 VLAN |
| 普通模式，包括 `hwnat_wed_disabled=0` | 从 `skb->hash` 提取索引 | 保留已有业务标签（含 VID 0），缺失时按出口表项补齐 |

取出索引后，`natflow_ppe_restore_vlan()` 先清除 TCI 中的回注 magic，避免 `vlan_all` 将标记识别为标签。标签是否已清除以 `skb_vlan_tag_present()` 为准。用独立字段记录标签状态的内核允许 TCI 低位保留旧值。

**PPPoE 回注**在查槽前确认会话头、PPP 协议字段和对应的最小 IP 头可读，只接受 IPv4 或 IPv6。按 skb 的实际可读范围访问，不额外校验 PPPoE 的 `length` 字段。直接发送保留封装，GSO 或 `FASTNAT_NO_ARP` 包先剥离 PPPoE 再进入通用出口。

**通用出口**仅在 GSO 分支选择用于判断分段能力的 VLAN 状态。软件转发取出口表项，PPE 回注取已恢复的 skb 标签，各分段沿用该结果。`natflow_fastnat_xmit_list()` 重建 PPPoE 时直接写入最终 EtherType，由 `natflow_pppoe_prepare_xmit()` 统一设置 `mac_len` 和网络头偏移。

### 12.3 建表阶段

在慢路径包中，如果满足条件，path 会建立双向 fastnat 节点：

1. conntrack 已 confirmed。
2. 未设置 `IPS_NATFLOW_FF_STOP`。
3. `nf->status` 未包含 `NF_FF_BUSY_USE`。
4. TCP 必须 established；UDP 可建表。
5. 双向 route 都已经 `OK` 且 magic 匹配。
6. 未触发 `delay_pkts`、PMTU、TTL、QoS、ifname group、用户认证等阻断条件。
7. 建表或重学在扫描前用 `test_and_set_bit_lock()` 尝试取得本桶忙位。优先选取同地址族且同 tuple 的槽，否则取首个无归属的空槽或过期槽。桶忙、匹配槽仍有归属或仅有的过期槽尚未结算时返回 `-EAGAIN`，调用方清除本方向的检查位，后续包可以重试。写入原始 tuple、NAT tuple 和预计算校验和差值。使用空槽、过期槽或路径版本改变时重置采样时间。同版本的有效匹配槽重学时保留采样时间。
8. 保存出口设备、入口 ifindex、路径 MTU、MAC、VLAN/PPPoE 和 bridge/noarp 标志。地址及端口保持时允许复用 L3 头。双向 MAC 可逆且封装一致时允许复用 L2 头。
9. 写入后检查连接存活、TCP 已建立状态和用户封禁状态。检查失败时按当前方向的 tuple 查找并使匹配槽过期，供后续重试。建表位在写入和策略复核完成后用 `clear_bit_unlock()` 释放，桶满返回 `-ENOSPC` 时也释放。
10. 尝试硬件 offload；失败则设置 fail bit，约 8 秒后重试。

路由快表在改写报文前将超过缓存路径 MTU 的非 GSO 包交回协议栈。桥接不做此限制，GSO 使用路径 MTU 派生 MSS。NETDEV_CHANGEMTU 在软件和硬件配置下均推进 path magic，触发路径重学。

IPv4 PMTU 检查只在 IPv4 PRE_ROUTING 中读取 `IPCB(skb)->flags` 的
`IPSKB_FRAG_PMTU`。NETDEV ingress 早于 `ip_rcv_core()`，其 `skb->cb`
可能仍是驱动、GRO 或 TC 的私有数据，不能按 IPv4 控制块解释；调用
`nf_conntrack_in_compat()` 也不会初始化 IPCB。ingress 保留已有的
`ip_is_fragment()`、MTU 和 GSO 检查。PMTU 调试日志使用同一经过协议族
和 hook 检查的布尔值输出 `FRAG=0/1`，不再次直接读取控制块。

hash 约束：

- IPv4/IPv6 使用各自 inline hash。
- hash 返回值是相邻探测窗口的 base slot；窗口宽度由 `NATFLOW_FASTNAT_TABLE_WAYS` 决定。
- MT7621 平台 `natflow_hash_skip()` 会跳过特定 bucket：`12,25,38,51,76,89,102` modulo 128。
- MT7987 SDK HNAT 使用 16384 项、4-way 表，沿用通用 MTK tuple mixer、
  `hash ^= hash >> 16` 和左移 2 的 bucket base 算法；SDK 分配失败时不得
  缩小表容量，各 PPE 必须与 natflow 使用相同容量。
- 回注 magic/hash mask 根据实际 `NATFLOW_FASTNAT_TABLE_SIZE` 选择：大于
  8192 项时为 `0xc000`/`0x3fff`，否则为 `0xe000`/`0x1fff`。这样旧 8K
  SDK 内核的明确配置仍保持 13-bit 索引，而 16K 的后半表不会被当作无效 magic。
- AN7563 SRAM-only 模式使用 512 项、4-way 表；tuple mixer 的 32-bit 结果按
  `bits 0..6, 7..13, 14..20, 21..27, 28..31` 异或折叠为 7 bit，再左移 2
  得到 bucket base。该模式不执行通用的 `hash ^= hash >> 16`，也不应用
  MT7621 保留 bucket 跳过规则。
- 发生冲突时最多使用有限备用 slot；不能动态扩容。
- `AUTH_BLOCK` 按 conntrack 的两个 tuple 分别查找，校验地址族、协议、地址、端口和路径版本后，直接使匹配槽过期。失效时同时写入上一版本的 path magic 和过期时间，以便后续仅刷新时间戳的保活仍能识别失效路径。
- TCP FIN/RST 的关闭处理在调用 conntrack 前保留找到的连接引用和入口信息，随后尝试撤销对应流的槽。关闭包直接回退 conntrack 时，允许遗留的软件槽自然老化。距该槽最后一次刷新超过 25 秒时，软件查表回退 conntrack，超过 30 秒后其他流可以复用该槽。后续流量或保活仍可能刷新时间戳。

<a id="offload"></a>

### 12.4 硬件 offload

Qualcomm PPE 使用单独的 `NATFLOW_HAVE_QCA_PPE` 分支。Kbuild 只在目标内核源码
存在 `include/linux/qca_ppe_natflow.h` 时设置 `NATFLOW_QCA_PPE_API_AVAILABLE`；
兼容头接受 API v1/v2，并检查 PPE 配置、PATH 和 ingress。`NATFLOW_HAVE_ANY_HW_OFFLOAD`
只用于共享 `hwnat` 控制，不使 Qualcomm 编译到旧的 MTK fake HWNAT ABI。

`natflow_async.h` 管理软件槽位的 owner、64 位发布代次、重试时间和请求生命周期，不扩大
`natflow_t`/conntrack extension。IPv4、IPv6 软件节点发布均在专用 spinlock 下
先撤销旧 owner 并推进槽位代次；普通逐包转发不取此锁。请求持有 conntrack，
复制双向 tuple、出口 Ethernet header 和两个入口设备；后端复制并引用设备后
返回排队成功，随后通过 CHECK/READY/STATS/RELEASE 回调驱动状态，RELEASE 恰好
一次释放 conntrack。回调在 BH 禁止和 RCU 下运行，PPE 不持 flow/vlan mutex。
验证涵盖软件 tuple、slot owner/代次、完整 path generation、25 秒软件超时、
dying/TCP 状态、busy/stop/token 和用户封禁。失败后相同槽位等待 8 秒再尝试。
共享层编译时选择 `natflow_qca.h` 或 `natflow_zte.h`。适配头持有各自的路径快照，
并负责后端准入、提交、排空和统计处理。QCA 通过校验后才调用共享 keepalive 补账。
NPPT 则先给所持有的连接和用户结算硬件增量，校验通过后才刷新软件槽位与超时。

只接受 init_net/default zone、同 PPE 有线路由 IPv4 TCP/UDP，不提交 bridge、
外部设备或软件限速流。API v2 通过新增 submit_encap 入口单独复制两方向的
802.1Q VID/proto、PPPoE SID 和 IP MTU，保留 v1 请求布局及提交符号。客户端
从 rroute 的物理设备、VLAN metadata 和完整 PPPoE header 取值，校验版本、code、
IPv4 PPP protocol 和有效 SID，拒绝 QinQ/S-tag；对 v1 内核保留无封装准入。
后端在任一 flow entry 创建前预持两个路径的 uplink/session 引用，防止入方向
先落入裸 VSI 后被反方向建立的 PPPoE uplink 清理。成对删除所有 flow entry 后
才释放预持引用；失败和重复调用清理都不泄漏会话资源。出口限制取物理帧上限
与路径 MTU 加封装头的较小值，并作为 egress L3 interface 的资源 key。
客户端每次回调复核 VID/SID、MAC、设备及 MTU。PPP/VLAN 设备事件在 PPE 锁下
立即清理已装 natflow 项，不在 RTNL 内等待回调；up/change 推进客户端 path
generation，排队请求仍需 CHECK/READY 验证。软件重学两方向均先清除 VLAN
metadata，避免 tagged 路径重学成 untagged 时沿用旧 VID。
地址/端口改写来自反向 conntrack
tuple 的反转，不把软件 hash 传作硬件槽位。每秒硬件轮询通过真实增量或最大 age
估计活动性；无活动轮询不续软件超时，20 秒无观察活动撤销双向项。计数由硬件
提供，age 不能代替实际流量。PPE 负责 bridge/VLAN 记账，natflow 的 keepalive_ex
跳过 netdev 记账，且 tuple 查询结果必须是 ticket 持有的 conntrack，才更新
conntrack/fakeuser。此路径与 native nft HW flowtable
互斥，由 PPE 共用表项及资源管理执行双向失败回滚、控制事件和驱动卸载清理。

QCA 控制写入共用 mutex，避免另一个 open 在同步排空期间恢复提交。
`hwnat=0`/`disabled=1` 发布停止标志、推进 path generation、synchronize_net
等待提交者退出，再在进程上下文调用按 owner 的同步 flush。模块退出在注销
hook/notifier 和同步 RCU 后 flush，再释放 QCA 槽位和 fastnat 表。没有配套
内核 API 时该分支完全不参与编译，现有后端保留如下语义。

ZTE NPPT 与 Qualcomm 共用异步客户端的软件槽位和代次校验。Kbuild 检测目标内核的
`include/linux/zte_nppt_natflow.h`，设置 `NATFLOW_ZTE_NPPT_API_AVAILABLE`。
`NATFLOW_HAVE_ZTE_NPPT` 检查 `CONFIG_ZTE_ZX279133_FNOFFLOAD`、
NPPT API v2、PATH 和 ingress。NPPT 规则由 natflow 提交。
natflow 初始化路径时用 `symbol_get()` 取得已加载的 NPPT API，检查版本和
submit、flush。接口不可用时回退到软件路径。取得后持有模块引用，直到注销
hook、同步 RCU 并排空硬件回调。部署硬件转发时先加载 `fnoffload`。

NPPT 准入限于 init_net 默认 zone 的双向 IPv4 TCP/UDP NAT。连接须为 ASSURED，
TCP 须已建立。要求当前认证配置的 `AUTH_OK`、conntrack 和 fakeuser 记账扩展。
有 QoS 规则集、用户 token 控制、helper、序号调整或连接停用标记时保持软件转发。
认证、用户、QoS 和 zone 控制设备先在 per-open 写 mutex 下拼出完整命令，再校验输入
并准备更新。有效变更在发布配置、清理 QoS 缓存或修改 fakeuser 之前停止提交并
同步排空硬件规则。半行、空白、被拒绝的命令、`print_zone`、未变的认证设置及未变的
QoS 快照跳过排空。QoS `clear` 仍按显式清队命令处理，zone `update_match` 仍按显式
刷新处理。zone 配置写 mutex 跨越规则校验与发布，排空期间不持有 zone 规则自旋锁。
`kickall` 每个批次独立排空，`EAGAIN` 续扫时重新排空批次间提交的规则。
单用户命令持有已查到的 fakeuser 引用等待排空，提交前再次检查存活状态。
排空失败时返回 `EIO`，保持旧策略和待重试的硬件回调。写解析器丢弃失败的完整行，
分段写的调用者重发完整命令。并发更新用计数器维持停止准入，应用后推进路径代次。
控制开关在停止新提交后也会向用户返回排空错误。模块退出使用断开模式，强制释放
指向 natflow 的回调，驱动继续重试删除。

每方向提交入口设备和五元组，以及出口 MAC、单层 802.1Q VID、PPPoE SID 和内层
MTU。反方向的入口设备即本方向出口，反方向的五元组反转后得到本方向的改写结果。
ZTE 后端把设备映射为实际端口，逐向生成 NAT、VLAN 和 PPPoE 动作，再依据端口及
微码能力准入。配套内核可把 WAN 型 DSA 端口接入无标签 IPoE 或 PPPoE 路径，按
内部传输 VID 生成规则。角色切换先撤掉使用旧角色的规则，写入失败时恢复原角色，
恢复失败则暂停该端口下表，直到角色重新配置成功。WAN 型 DSA 端口的线路用户 VLAN
继续走软件路径。默认只准入 LAN 型与 WAN 型端口之间的连接。配套驱动可通过
`lan_lan_offload=1` 实验准入两个不同 LAN 型端口间的无标签 IPv4 NAT。两个 WAN
型端口间的连接及需要同方向同时剥除和插入 PPPoE 的连接走软件路径。
PPPoE 支持物理 WAN 和直接挂在该端口的 macvlan。客户端通过 PPP 的
`ndo_fill_forward_path` 复核会话 SID、对端 MAC 和下层设备。macvlan 须处于运行
状态，其直接下层和当前 MAC 须分别匹配学到的物理出口和发包源 MAC。WAN 的
硬件接收 MAC 匹配表受槽位限制，PPPoE 叠加 VLAN 走软件路径。驱动为每方向
分配计数槽，混合端口组合先写 LAN 型入口规则，双向均成功后发出 READY。安装失败
回滚已编程规则，未确认失效的槽位保持隔离。
硬件轮询和删除回调携带 IP 字节及包数增量，按持有的 ct/fakeuser 引用记账。
匹配旧会话的逻辑 PPP 接口也补记收发，活动样本用于保活。硬件槽位由 NPPT 自行分配。

在 `NATFLOW_HAVE_HW_OFFLOAD=1` 时，path 会基于设备的 `ndo_flow_offload` 或外部设备 offload API 下发流：

- 支持原始/回复方向不同设备组合。
- 支持 VLAN、PPPoE、DSA、bridge、WED 标志。
- `hwnat` 总开关控制是否尝试。
- `hwnat_wed_disabled` 控制 WED 使用。MTK WED 平台将写入值布尔化，并在模式变化时推进 path magic，强制软件连接重学；已有硬件项在后续 keepalive 中因 generation 失配撤销，不保证控制命令返回时已同步清空。
- `CONFIG_HWNAT_EXTDEV_DISABLED` 会禁用部分外部设备路径。
- 硬件 offload keepalive 会回写流量并延长 conntrack timeout。

共享 keepalive 在持有查表取得的 conntrack 引用期间查询一次会话，供 PPP、
设备补账和用户封禁处理使用。

软件采样和硬件 keepalive 回写 VLAN 设备统计时，在 RCU 保护下通过
`__vlan_find_dev_deep_rcu()` 按底层设备、802.1Q/802.1ad 协议和 VID 查询
内核 VLAN 索引，不遍历网络命名空间的设备列表。查询结果必须仍以传入
设备为 `real_dev`，不得将 master 上的 VLAN 作为命中；没有对应 VLAN
设备时跳过该设备统计。相同底层设备和 VID 的不同 VLAN 协议分别记账。

#### 逻辑 PPP 接口补账

- `natflow_t` 在 `rroute[]` 之后、`app_id` 与 DPI 字段之前保存 `ppp[2]`，
  共 8 字节。每项为完整 32 位 ifindex，索引与 `rroute[]` 相同。编译期断言
  校验字段顺序和 DPI 字段的末尾位置。session getter 按当前结构大小校验
  扩展长度，拒绝长度不足的旧扩展。
- PRE 学习在 `natflow_session_learn()` 跳过 PPP 设备之前，记录入口到
  `ppp[!dir]`；IP POST_ROUTING 从 hook 的真实 `out` 记录到 `ppp[dir]`。
  仅接受 `init_net` 中 running/carrier 的 `ARPHRD_PPP` 设备。逻辑接口记录
  不改变转发设备、不保存裸 dev/socket 引用，也不按设备名或地址反查。
- IPv4/IPv6 keepalive 在 `account_netdev` 判断之前调用同一补账 helper，
  所以 QCA 仍跳过 bridge/VLAN 补账而保留 PPP 补账。只对含完整 PPPoE
  L2 头的 route 增量补记：当前包方向的出口增加 TX，反方向出口增加 RX。
  L3-only PPP 出口与 bridge 不补，避免重复原生 PPP 统计。采样/慢快路径
  当前包不在 fastnat 累计量中，IPv4/IPv6 输出在重建 L2 前逐段独立补账；
  原入口是已学习的逻辑 PPP 设备时跳过该侧 RX，避免重复原生接收计数。
- 学习和补账不取 PPP 锁，也不维护 PPP generation。补账在 RCU 下按保存的
  ifindex 查询 `init_net` 设备；查不到、类型不符、非 running/carrier 或
  `tstats` 缺失时直接跳过该项，不把连接降级到慢路径。找到设备后通过
  `get_cpu_ptr()` 固定当前 CPU，用 `u64_stats_sync` 累加，避免每 CPU 统计槽
  被迁移后的并发写者同时修改。旧 PPP 私有计数布局不做推断；缺少 `tstats`
  时不写 `dev->stats`。
- 映射不携带设备代次，PPP 设备事件不专门推进 path magic。ifindex 被新 PPP
  接口复用后，仍匹配该 ifindex 的旧映射会使用新接口；这是“找到就用、找不到
  就不统计”的明确取舍。一般 netdev unregister、QCA 设备事件及其他既有路径
  失效机制仍按原规则工作。
- 软件沿用现有 IP bytes，硬件沿用后端 bytes/packets，不猜测硬件封装开销。
  软件后台补账要求路径和设备仍有效，硬件撤流时未上报的增量无法补全。
  不修改 PPP 私有 last_xmit/last_recv。宿主回归入口为
  `python3 tests/test-ppp-accounting.py`；设备流量、并发与重拨仍须实机验证。

AN758x 的配套内核 ABI 通过 `NATFLOW_OFFLOAD_AIROHA_NPU` 开放同名无线开关：

- IPv4/IPv6 的双向硬件路径均携带 `FLOW_OFFLOAD_PATH_WED_DIS`；0 允许后端
  验证过的 NPU AP/GDM 组合，非零强制软件 extdev。
- `natflow_wlan_mode_lock` 串行控制写入和设备事件的状态同步。写入先布尔化
  并推进 path magic，再在 RCU 保护下向当前 `ppe_dev` 发送
  `FLOW_OFFLOAD_PATH_WLAN_CHANGE`；后端在返回前撤销已有无线硬件流，错误直接
  返回控制设备。失败时开关值和已推进的 generation 不回滚。
- 原生设备加入 PPE 缓存时，在释放 `ppe_dev_cache_lock` 后同步当前模式，
  避免模块重载或上次切换时没有可用原生接口而遗留后端状态。
- 配套 mt76 驱动负责 owner/peer 生命周期；该开关不改变 NPU/WDMA 出口或
  扩展其统计能力。未导出此 ABI 的内核保留原有行为。

MT7987 SDK HNAT 后端支持一个 Ethernet 端和一个软件 extdev 端组成的双向流：

- extdev 入方向由 natflow fast path 设置 `skb->mark/hash` magic，并通过 MTK
  QDMA TX 描述符把包重新注入 PPE0。非 DSA 且原包没有 VLAN metadata 时，描述符
  临时插入 VLAN 1 供 PPE parser 识别；它不是业务 VLAN，实际出口 VLAN 层数和 TCI
  仍由 FOE 项决定。该方向 FOE 使用 QDMA source port，由 PPE 完成 TTL、NAT、
  校验和和二层改写后发往 Ethernet。
- Ethernet 入方向直接进入对应 PPE；发往 extdev 的 FOE 使用 PDMA/CPU destination
  port，驱动在 `HIT_BIND_FORCE_TO_CPU` 时恢复 natflow hash，natflow 再把已经改写的
  skb 发送到 extdev。
- 当前只支持软件 extdev 重注入，不接管 WED 元数据路径，也不注册 extdev-to-extdev
  的全局 offload 后端；不支持的组合继续保留软件 fast path。

Airoha AN7563 使用与 MTK patch 相同的 fake HWNAT ABI，但由 Airoha PPE V2
后端实现双向 flow ownership 和 keepalive：

- 995 内核补丁在 `CONFIG_SOC_AIROHA_AN7563` 下导出
  `NATFLOW_OFFLOAD_AN7563_SRAM_HASH`，natflow 自动选择 512 项、4-way SRAM
  hash，无需包 Makefile 传入私有 `CONFIG_` 宏。
- 支持 IPv4 TCP/UDP HNAPT、无 NAT 的 IPv6 TCP/UDP 5-tuple route。
- 支持 Ethernet、单层 802.1Q、PPPoE、bridge 和 MTK DSA 用户口；不接受
  802.1ad、第二层 VLAN 或非 MTK DSA tag。
- AN7563 datapath 初始化时直接启用 SRAM-only、CPU-direct PPE；不依赖 NPU，
  SRAM Hash1 和 DRAM 表保持关闭。
- 当前配套 995 后端可选分配 QDMA ACNT0 统计项并回传增量；资源耗尽、未分配
  或读取失败时仍可 offload，此类 keepalive 只保活、没有有效 bytes/packets。
  因此不能仅靠模块 PPP 补账保证所有硬件流量都计入接口。
- AN7563 OpenWrt 包只定义 `CONFIG_HWNAT_EXTDEV_DISABLED`；在 WED 数据面未启用时，
  Wi-Fi 单边流保持软件 fast path，不误下发到 PPE。

硬件 offload 是可选增强；软件 fast path 必须在没有硬件能力时仍可工作。

<a id="auth"></a>

## 13. 用户认证算法

### 13.1 PRE_ROUTING

`natflow_user_pre_hook()`：

1. 只处理原始方向新连接相关包。
2. 判断入接口或 bridge physdev 是否为 LAN zone。
3. 跳过特殊源地址和已 bypass 流。
4. 根据 `auth_conf` 规则匹配：
   - `src_zone_id` 必须匹配。
   - 源 IP 必须命中 `sipgrp` ipset。
   - `auto` 类型直接进入 `AUTH_OK`。
   - `web` 类型默认 `AUTH_REQ`，若 IP/MAC 白名单命中则 `AUTH_VIP`。
5. 创建/更新 fakeuser，记录 MAC、规则、认证状态；普通活动 timestamp 最多每 32 秒刷新一次，`IP_CT_NEW` 新连接包距离上次刷新超过 2 秒也会刷新。
6. 触发 userinfo event。
7. 若开启 `https_redirect_en`，对 TCP 443 且未命中旁路名单的连接 DNAT 到本机地址和 `https_redirect_port`，并设置 bypass bit。

### 13.2 FORWARD

认证规则、数量、bypass 名称和 magic 组成不可变 `auth_conf`。只有 `clean`、`update_magic`、bypass 名称和 `auth id=` 命令在 `auth_conf_lock` 下复制、修改并用 `rcu_assign_pointer()` 发布，等待 grace period 后释放旧快照；失败不发布。`disabled`、redirect 地址、timeout、HTTPS/WeChat 开关和未知命令属于独立设置，在 `auth_scalar_lock` 下直接解析，不分配或发布 auth 快照，也不等待 auth 快照的 RCU 回收。Netfilter 自身的 RCU 读侧覆盖整个 hook，每次 hook 只取一次 auth 快照。seq 的 start/stop 按 `auth_conf_lock` → `auth_scalar_lock` 顺序同时持锁，next 不重复加锁；写端经 per-open input mutex 后只持两者之一，因此没有反向双锁路径。`clean` 清规则和 bypass 但保留 magic，`update_magic` 仍是显式命令；多条 reload 命令不是原子事务。

`natflow_user_forward_hook()`：

1. 若普通 ct 已有 `IPS_NATFLOW_CT_DROP`，丢弃。
2. 找到/创建 fakeuser，并关联到普通 ct 的 `master` 链；GRE 因 double free 风险被特殊跳过。
3. 初始化 `natflow_t`。
4. 首次匹配 QoS，设置 `qos_id` 和 `NF_FF_TOKEN_CTRL`。
5. 根据 fakeuser 认证状态处理：
   - `AUTH_REQ + WEB`：允许 DNS/DHCP/旁路名单；非 TCP 丢弃；HTTP GET/POST 生成 302；其他数据丢弃；裸 ACK 转 RST。检查 HTTP 前验证 IP/TCP 长度并拉取最多 5 字节 payload；无法准备时丢弃当前包。WeChat 特殊回复先验证并拉取完整 payload，至少有 31 字节才比较 URI，失败时保留后续包重试机会。生成 302 响应时，采用静态预格式化模板并使用 `skb_copy_expand` 进行 payload 注入，避免运行时大块内存动态分配。
   - `AUTH_REQ + AUTO`：转为 `AUTH_OK`。
   - `AUTH_OK`：可处理 WeChat 自动 portal 特例。
   - `AUTH_VIP` / `AUTH_BYPASS`：设置 bypass。
   - `AUTH_BLOCK`：设置 `IPS_NATFLOW_CT_DROP` 并丢弃。
6. 认证流程占用流时设置 `NF_FF_USER_USE`，阻止 fast path 提前接管。

### 13.3 POST_ROUTING

`natflow_user_post_hook()`：

1. 更新 fakeuser rx/tx 包数和字节数。
2. 更新速度窗口。
3. 执行用户级 token ctrl 或 QoS token ctrl。
4. 使用 `IPS_NATFLOW_SKIP_BRIDGE` 避免 bridge 与非 bridge hook 双计数。

<a id="qos"></a>

## 14. QoS 算法

规则数组、数量、classid mode、buffer_ms、generation 和规则速率组成不可变 `qos_conf`，写端在 `qos_conf_lock` 下复制/修改/发布，等待 RCU grace period 后回收旧配置。匹配在 Netfilter RCU 中使用单份快照；rx/tx token 入口显式持有 RCU 读锁。seq start/stop 用配置 mutex 保证当前迭代期间配置不变。写锁顺序是 per-open input mutex → 对应配置 mutex；数据面不取配置 mutex。

令牌桶的锁、余额和时间仍在独立固定数组中，不能随规则复制。组速率由当前快照作为参数传给 `natflow_token_ctrl()`，余额更新仍在 bucket spinlock 下完成。保持现有 `qos_id` 槽位索引语义，clear/re-add 不强制重新匹配已有连接，也不复位桶余额。规则最多 64 条；保留满容量时忽略追加并返回消费长度的既有行为。认证满 16 条时追加返回 `-ENOMEM`。

匹配方向：

- 先判断包与 fakeuser 的方向关系。
- 用户侧地址/端口与 `user/user_port` 匹配。
- 对端地址/端口与 `remote/remote_port` 匹配。
- IPv4/IPv6 的 IP/CIDR 规则只匹配同地址族，user 和 remote 分别校验；空字段通配和 ipset 字段不使用地址联合体的 family 限制。
- 协议字段为 tcp/udp/通配。

匹配类型：

- 精确 IP。
- CIDR。IPv4 mask 由 prefix 构造；IPv6 prefix 通过规范化地址比较。
- ipset 名称。
- 空字段通配。

token bucket：

- 以 payload 长度扣 token；TCP/UDP 会扣除 L3/L4 头。
- 每个 bucket 有 spinlock、tokens、tokens_per_jiffy、上次 jiffies。
- tokens 不足时根据 elapsed jiffies 补充，补充窗口有上限。
- 返回负值表示超过速率，包会被丢弃。

classid 模式下，`qos_id` 非零的流量写入方向标记后直接返回，由 tc 处理。没有组 ID 的包仍受用户限速约束。

缓存调度（`natflow_qos.c/.h`，Linux >=4.14，默认 `buffer_ms=100`）：

- `token_ctrl` 另有 `next_send` 和 `schedule_generation`。在组桶 → 用户桶的
  固定锁顺序下，预约时间取 `max(now, group_next, user_next)`；两个桶共同
  准入，预计等待超过 `buffer_ms` 时两者均不扣账。准入后分别增加按 payload
  和各自速率算出的序列化时间，不累计空闲 burst。rx/tx 独立，零速率和零
  payload 不预约，速率精度仍是 `bytes/HZ`。共享组没有公平排队保证。
- 每个可能 CPU 独立持有按绝对单调时间排序的红黑树、hrtimer 和 tasklet，
  同一 CPU 相同时间按入队顺序处理。队列只在所属 CPU 的 BH 禁用区操作，
  不使用全局或 per-CPU 队列自旋锁；此同步方案面向非 RT 内核。
  全局包数、内存各用一个 32 位 atomic_t，通过 cmpxchg 检查并预占额度，
  任一失败均不入队并回退已占额度；出队/清理按节点归还，不直接重置计数。
  全局上限仍为 4096 skb、8 MiB（skb truesize + 队列节点），不是按 CPU
  倍增，原子计数也不瞬时超限。内存分配使用 GFP_ATOMIC，
  队列满、分配失败或旧 generation 准入失败直接丢包。预约后若封包/入队
  失败不回滚其他 CPU 已观察的发送时间，可能暂时少发。
- 入队在 local_bh_disable 内通过 this_cpu_ptr 选定队列，所有启动/重置定时器
  的操作均在队列所属 CPU 上使用 HRTIMER_MODE_ABS_PINNED。hrtimer 只
  唤醒本 CPU 的 tasklet；tasklet 校验所属 CPU，每批最多处理 128 包，
  在 BH 禁用区恢复网络处理，余量通过本 CPU 定时器重新调度。若意外迁移到
  其他 CPU 则直接返回，不访问远程队列、不续发；正常下线先清队再迁移。
  保证范围是 Natflow 的 dev_queue_xmit / POST hook continuation，后续
  qdisc/驱动可自行调度；
  同流跨 CPU 入队分别排队，不保证跨 CPU 实际发送顺序。
  以 skb 为粒度，GSO/软件分段可能形成微突发；
  buffer_ms 限制的是预约等待，softirq 拥塞会增加实际驻留时间。
- 软件快路径把预约时间传到最终封包/分段出口，再移交队列。慢路径在 user
  POST_ROUTING 统计完成、恢复 PPPoE 后返回 NF_STOLEN；延迟后在当前 RCU
  hook 表中按函数身份重新找到原 hook，只执行其后的 hook，再按 nf_hook_slow
  返回值调用 okfn，保留 conntrack confirm 等后续处理，不重复 NAT 或统计。
  原 hook 已移除时丢包；不占用 Netfilter 的全局 NFQUEUE handler。
- 跨异步边界对 noref dst 执行 skb_dst_force；持有 skb dev、state in/out、
  bridge physin/physout、fake rtable 所属 bridge dev、socket 和 net 引用。
  bridge 元数据持有和释放不依赖是否保存慢路径 hook，软件快路径同样覆盖；
  fake rtable 依据 dst 的 DST_FAKE_RTABLE 标志识别，不限定 hook family。
  新内核 physin 查询使用保存的 state net，快路径使用 skb dev 所属 net。
  skb 自带 conntrack 引用；队列不保存 fakeuser/natflow 的借用指针。出队前
  及准入时检查所有持有设备的 running/present 状态，失败/清理统一释放引用。
- 独立 netdev notifier 在 NETDEV_GOING_DOWN / NETDEV_DOWN / NETDEV_UNREGISTER
  时递增 QoS 设备代次，不复用 PATH magic，也不维护共享设备引用上下文。
  保守地使全模块旧缓存失效，包括其他设备的缓存。同步 on_each_cpu IPI 只
  唤醒在线且未 stopping 队列的 tasklet，不访问树；停机 CPU 不重新调度已
  kill 的 tasklet。notifier 再通过 synchronize_net 等待已开始的入队/续发
  RCU 临界区，保证旧设备上下文不会越过该事件完成后再进入续发；已经转交
  qdisc/驱动的包不属于此保证。
  每个 CPU 的队列只含同一设备代次的包，准入要求入队开始时的全局代次、
  当前全局代次和本地代次相同。代次不匹配时不看原预约时间，tasklet 每批
  最多丢弃 128 包并通过本地 timer 继续清理；树空后才确认最新代次并恢复
  准入。CPU 上线先发布 online，再读全局代次，避免并发 IPI 漏过新队列。
  数据面仍无队列自旋锁，代价是设备切换时其他设备的缓存也可能丢弃。
- QoS 配置实际变化或显式 clear 时，控制面持 qos_conf_lock 串行 reset 和
  发布。在 cpus_read_lock 保护下更新最新 generation，并通过 work_on_cpu
  同步在各在线 CPU 更新其队列 generation、清理旧缓存；全部完成后才发布
  新 RCU 配置。已清队 CPU 拒绝旧快照在途预约；未清队 CPU 接收的旧包会
  在其清队任务返回前回收。离线 CPU 已在下线时清空，上线回调在 hotplug
  同步下取得最新 generation。桶在首次遇到新 generation 时重置预约时间。
  旧模式 token 余额不重置。set-token-ctrl 在桶锁下更新速率并重置该用户
  发生变化方向的预约时间，已缓存包保留原预约。
- 缓存初始化早于 user hook 注册；先注册 CPUHP_AP_ONLINE_DYN 回调，再注册
  netdev notifier；任一失败使 user 初始化失败并回收配置，后者失败还撤销
  CPUHP 回调，不注册 user hook。CPU 上线时开放
  本 CPU 入队；下线时先关闭入队，再 cancel hrtimer、kill tasklet、丢弃
  该 CPU 未发送的包并释放引用，先于内核的 timer/tasklet 迁移。
  配置清队不从控制 CPU 修改远程树或重新启动定时器；残留定时器可以空
  触发。退出在 path/user hook 停止后设置 stopping、注销 netdev notifier，
  同步 IPI 和 notifier grace period 不留下卸载后回调，再通过 cpuhp_remove_state
  在各在线 CPU 执行 teardown，停止 timer/tasklet 并清队，与 hotplug 同步，
  最后释放配置。
  Kbuild 检测目标内核 `include/net/netns/netfilter.h` 的 `hooks_ipv4` 数组，
  命中且调用方未在 `EXTRA_CFLAGS` 显式覆盖时为 `natflow_qos.o` 设置 `NATFLOW_NF_HOOKS_HAVE_FAMILY_ARRAYS=1`，
  覆盖 OpenWrt 4.14 的回移。未命中时沿用版本判断，4.14/4.15 读取二维
  hook 表，>=4.16 读取 family 数组。>=6.13 使用
  hrtimer_setup，更旧版本使用 hrtimer_init。<4.14 保留旧 policing。
- 控制读出 packets/memory 原子额度（包括入队过程中已预占但未挂树的额度）
  和 queued/released/dropped 累计计数；累计值按 CPU 更新，u64_stats_sync
  防止 32 位读撕裂，读取时汇总全部可能 CPU，包括已下线 CPU。字段分别
  采样，不保证是同一时刻的完整快照。released 是向后续处理移交次数；
  后续 hook 或设备仍可能丢包。dropped 只计缓存调度的准入/入队/清理丢包。
  原用户流量统计在预约准入时更新，不是
  网卡完成发送统计；异步入队失败等后续丢包可能已经计入用户流量。

<a id="l7"></a>

## 15. Shared L7、URL logger 和 host ACL 算法

### 15.1 hook 范围

固定注册：

- IPv4 `NF_INET_FORWARD`，priority `NF_IP_PRI_FILTER + 5`。
- IPv6 `NF_INET_FORWARD`，priority `NF_IP_PRI_FILTER + 5`。
- bridge `NF_INET_FORWARD`，priority `NF_IP_PRI_FILTER + 5`。
- `CONFIG_NATFLOW_DPI` 额外注册 IPv4/IPv6 `NF_INET_LOCAL_IN`，priority
  `NF_IP_PRI_FILTER + 5`；该入口只处理 conntrack original tuple 为
  TCP/UDP 目的端口 53 的 original query。

bridge 与 IPv4/IPv6 hook 共用 conntrack 的 `IPS_NATFLOW_SKIP_BRIDGE` 去重语义：非 bridge hook 首次观察连接时设置该位，随后同一包到达 bridge hook 时跳过 L7，避免 `br_netfilter` 下重复消费预算、重复推进 automaton 或重复统计。

`LOCAL_IN` 是 DNS-only producer，不是完整 shared L7 pipeline：它不运行 URL
logger、Host ACL、HTTP、TLS、QUIC 或非 DNS packet machine，也不注册 bridge
或 `LOCAL_OUT` 变体。入口以 conntrack original tuple 的目的端口选择 DNS，
所以 PREROUTING DNAT/REDIRECT 已把当前报文目的端口改为本机高端口时仍能
识别；事件继续携带 original tuple。URL consumer 对这类连接直接标记 done。
UDP 报文解析一次后终态；TCP 零 payload 包保持 pending，合法 query 终态为
DNS，FIN/RST 结束仍未完成的本机 query。TCP DNS 不做 stream reassembly。

### 15.2 解析流程

TCP producer 先验证 IP/TCP 声明长度和实际 skb 长度。HTTP/TLS host consumer
访问完整 payload 前必须 `pskb_may_pull()` 拉取完整范围，再处理可写性；
`skb_try_make_writable()` 本身不保证分片数据线性可读。完整拉取失败时保留已准备的
DPI 有界前缀，重新获取 packet view 指针后继续独立的 DPI packet consumer。

1. 若 URL、DPI domain 和 DPI packet consumer 都未激活，则直接 accept；`/proc/sys/urllogger_store/enable=1` 激活 URL/HostACL consumer，DPI `enable=1` 且识别库已注册时激活静态 host 与固定 protocol packet consumer，不要求存在规则。
2. 跳过已设置 `IPS_NATFLOW_CT_DROP` 的连接。
3. original 方向可进入 URL、DPI domain 和 DPI packet consumer；reply 方向只进入 DPI packet consumer。进入解析前统一调用 `natflow_session_in()` 确保存在 natflow session。若 confirmed、内存或布局限制导致无法创建 session，则 fail-open 跳过本次 L7 解析，避免在无 `nf->status` 可写时产生无状态 URL/DPI 结果。
4. 若 `IPS_NATFLOW_L7_HANDLED` 已设置，则作为 L7_SKIP hint 在入口处快速跳过所有 L7 解析。否则从 active consumer mask 中扣除 `NF_FF_L7_URL_DONE`、`NF_FF_L7_DPI_DOMAIN_DONE` 和 `NF_FF_L7_DPI_PACKET_DONE` 对应 consumer。URL 和 DPI 的终态互不影响。DPI domain 可先完成，DPI packet 进入终态时在连接锁内同时结束两项 DPI 检测。若 active consumer 已全部 done，则设置 L7_SKIP hint 并跳过所有 L7 解析。
5. 设置 `NF_FF_L7_USE` 暂停 fast path。
6. 解析 HTTP：
   - 方法只识别 `GET `、`POST `、`HEAD `。
   - URI 必须以 `/` 开头。
   - 逐行查找 `Host:` 头。遇到第一个空行（CRLF 或 LF）停止，正文中的同名文本不进入 URL、Host ACL 或 DPI 的主机名匹配。
   - 记录 host + URI。
   - 不识别 absolute-form URI、CONNECT、HTTP/2 cleartext 或其他 HTTP 方法。
   - 会剥离合法十进制 `:port`，但不支持 IPv6 literal Host，不做 IDNA/punycode 转换。
7. 解析 TLS SNI：
   - 在仍允许原始方向域名检测的 TCP 连接上解析 TLS ClientHello extension type 0，不限定目的端口 443。识别依赖可见的 ClientHello。启用 DPI 不回放旧包，使用 [`dpi_reason`](#dpi-unknown) 区分确认无 SNI 和未获得证据。
   - 使用 per-CPU SNI cache 拼接跨包数据。仅缓存纯 payload 数据而非原始 skb，以避免复杂的 ownership/destructor 问题和降低内存占用。
   - TLS cache key 包含地址族、源/目的地址及端口；IPv4 和 IPv6 不会因地址联合体前四字节相同而互相命中。
   - 单条追加数据小于 32KB。
   - cache 每 CPU 64 个节点，超时 4 秒。attach 新节点时会在遍历过程中主动清理过期节点（cache eviction），避免被过期节点耗尽。
   - TLS record 长度不足但已确认 handshake type 是 ClientHello 时，会继续在已收到字节中探测；若可确认 handshake type 不是 ClientHello，则返回非 ClientHello。
   - TCP SNI cache 只接受按 TCP sequence 连续追加的数据，不做乱序重组。
   - 不支持一个 TLS ClientHello handshake message 横跨多个 TLS record 的完整语义重组。
8. L7 dispatcher 在 UDP 报文通过长度检查后调用 `natflow_l7_prepare_quic()` 选择 QUIC v1 Initial 候选。
   - 原始目的端口 443 由 URL 和 DPI 域名消费者共享。原始目的端口 7844 仅在 DPI 域名检测仍待完成且识别库可用时进入解析。若 URL 同时待处理，先标记 URL 完成并从当前 view 移除 URL 位，避免向 URL 队列或 Host ACL 分发。应答方向仍只允许 DPI packet。其他 UDP 端口不进入 QUIC 解析。
   - 端口仅选择解析入口，SNI 继续查同一域名表。未命中时保留 DPI packet 的原始检测预算。新主模块输出的 UDP/7844 诊断要求使用支持该端口的统计及诊断工具。
   - 只识别 QUIC long header Initial，要求 fixed bit 置位，version 为 `0x00000001`，DCID 长度为 1..20。
   - 使用 QUIC v1 Initial salt 派生 client initial secret，并依赖内核 crypto 的 `hmac(sha256)`、`ecb(aes)` header protection 和 `gcm(aes)` payload 解密。
   - 解密 Initial payload 后解析 CRYPTO frame 中的 TLS ClientHello SNI。
   - 每 CPU 64 个 QUIC 缓存槽，保存后 4 秒超时，attach 和 detach 只访问当前 CPU。换核时可能找不到已存的分段，此时不能用域名未命中推断规则缺失。[隔离复测方法](tests/dpi/README.md#quic-cpu)。
   - QUIC cache key 包含地址族、源/目的地址及端口、版本和 DCID；attach 查重与 detach 查找都必须校验地址族。
   - `natflow_l7_quic_stream` 只把从偏移 0 开始的连续前缀 `[0, len)` 交给 TLS。另存最多 8 个有序、互不相交且不相邻的后段区间，末尾不超过 `len + 4096`。前缀为空时也允许缓存后段。区间和前缀共用一个按最高已收末尾扩展的缓冲区，总上限 32 KiB。区间间隙不可读。attach 成功时将缓冲区所有权交给缓存，detach 命中时交回解析器，失败和终态路径由当前持有方释放。
   - 先校验偏移与长度。总大小越界或已存重叠字节冲突时返回解析失败。跳过超窗后段和无法合并的第 9 个区间，不为它们扩容。其余后段合并相邻或重叠区间，补齐缺口时同步推进连续前缀。同一 Initial 内和跨 Initial 共用此逻辑。检测预算、缓存键及会话布局不变。
   - 只处理当前 UDP datagram 中解析出的第一个 QUIC packet，不遍历 coalesced datagram 中后续 packet。
   - packet number reconstruction 简化为把解保护后的截断 packet number 当完整 packet number 使用，适合常见首包，不覆盖所有 Initial 重传/高 packet number 场景。
   - QUIC frame parser 只跳过 PADDING、PING、ACK/ACK_ECN，并解析 CRYPTO；遇到其他 frame 会结束本次 SNI 探测。
   - 每个 CPU 的 `natflow_l7_quic_crypto_ctx` 保存 key/iv/header-protection key/mask/nonce 和 HKDF scratch，避免在 `CONFIG_VMAP_STACK` 内核上把栈地址传给 scatterlist/crypto API，同时降低包处理路径栈占用。
   - 初始化时为每个 CPU 创建 HMAC 实例后，按 `sizeof(struct shash_desc) + crypto_shash_descsize(ctx->hmac)` 一次性分配描述符，兼容缺少 `HASH_MAX_DESCSIZE` 的内核。每次计算摘要前设置 `desc->tfm`，计算后调用 `shash_desc_zero()` 清零。初始化失败和卸载时均先释放描述符，再释放 HMAC 实例。
   - 不解析 HTTP/3 `:authority` 或 path，不支持 ECH 内层真实 SNI。
   - QUIC crypto 初始化失败时，URL logger 仍可加载，但 QUIC hostname parser 被禁用。
9. 命中 host 后按 active consumer fan-out：URL consumer 执行 URL event 和 Host ACL，正常路径复用 URL record；若 URL record 分配失败，则退到最小 ACL view 尽量执行 ACL，但不会生成对应 `/dev/natflow_urllogger_queue` 记录；若 `/dev/natflow_urllogger_queue` 没有 reader，URL record 在 ACL/DPI 处理后直接丢弃。DPI host consumer 调用 domain classifier，写入 `app_id` 并输出 match event；DPI-only 时不创建 URL record、不执行 Host ACL。当前 HTTP/TLS/QUIC packet producer 已收敛到 `natflow_l7.c`，host fan-out 通过 `natflow_l7_host_view` 统一承载 source、host、URI 和 HTTP method，并交给 legacy URL consumer 的公共 helper 处理 URL record、Host ACL 和 DPI classify。
10. URL/Host ACL 独立设置 `NF_FF_L7_URL_DONE`。DPI domain 可以先单独完成，DPI packet 终态时在 `ct->lock` 下同时设置 `NF_FF_L7_DPI_PACKET_DONE` 和 `NF_FF_L7_DPI_DOMAIN_DONE`。仅当当前所有活跃消费者均完成时才清除 `NF_FF_L7_USE` 并设置 `IPS_NATFLOW_L7_HANDLED`。
11. URL logger 不会因为固定域名命中而自动添加任何全局 ipset；host ACL 只测试 `host_acl_rule<id>_ipv4/ipv6/mac` 这类用户态配置的过滤集合。

实现边界：

- `natflow_l7_copy_host_tolower()` 是 L7 共享 hostname normalize/validate 层；HTTP Host producer、TLS ClientHello/SNI producer、TCP TLS 跨包 SNI cache、QUIC UDP packet producer、Initial header、CRYPTO frame 拼接、SNI 搜索、AES/HKDF crypto context 和分片 cache 已迁移到 `natflow_l7` 生命周期，DNS query 第一问 QNAME 由 `natflow_l7_dns_parse()` 产出共享 feature；`natflow_l7_host_view` 是当前 URL/DPI host consumer 的中立输入 contract，承载 source、host、URI、HTTP method 和 `host_flags`。HTTP TCP producer 可以把 skb 中的原始 Host 指针连同 `NATFLOW_L7_HOST_ALLOW_PORT` 传给 consumer，consumer 必须在 URL record、ACL lookup 或 DPI raw classify 边界执行 normalize；已规范化的 URL record、ACL lookup 和 DNS QNAME 进入 DPI normalized classify 入口，避免沿整条 L7 调用链重复保留 253 字节 hostname 缓冲。具体 URL flags、DPI event source 以及 ACL reset/redirect/drop 回复策略仍由 legacy URL consumer 映射。QUIC crypto 初始化失败仍只禁用 QUIC hostname parser、不导致 URL logger 或 L7 初始化失败。ASCII 大写转小写，去除末尾 root dot；HTTP Host 允许并剥离合法十进制 `:port`；总长度限制为 1..253，单 label 限制为 1..63，只允许 `[a-z0-9.-]`，拒绝空 label、label 开头或结尾的 `-`、NUL、控制字符、空白、逗号、冒号等非 DNS hostname 字节。
- URL 记录创建前会先完成 hostname/URI 校验，并限制 `normalized_host + uri + NUL <= URLLOGGER_DATALEN`，避免按畸形输入长度做过大的 `GFP_ATOMIC` 分配。
- Host ACL 失败路径使用 `urllogger_acl_lookup` 栈上视图复用同一 hostname normalize 规则，不依赖 URL store record 分配成功；该大对象只允许在 URL record 分配失败的 `noinline` fallback 中创建，不能常驻正常 URL consumer 调用帧。
- L7/DPI 热路径栈预算按入口到 consumer 的整条内核调用链评估，不按单个函数帧孤立评估。新增 parser 或原生机器不应在父帧、parser 帧和 consumer 帧中重复保存同一 host/payload scratch；需要复用已规范化输入、per-CPU scratch 或异常路径 helper 来降低叠加峰值。
- TCP packet-only DPI 路径只用 `pskb_may_pull()` 准备有界前缀：App HTTP 输入最多 512 字节，通用原生协议 parser 只检查前 96 字节。普通 UDP 载荷在 121..299 字节时完整拉取，内建 CRC32 时也完整拉取 97..120 字节的载荷，其余最多 96 字节。DNS 候选使用独立上限。只有 URL 或 DPI domain host consumer 激活时才为既有 HTTP/TLS producer 请求完整 TCP payload 可写。
- 2026-07-18 使用 x86_64 GCC 9.4、完整 PATH+URLLOGGER+DPI 配置生成 `.su` 后，最大单函数帧为 360 字节；显式传递 narrowed consumer mask 并让 TCP/UDP producer 复用入口 packet view 后，模块内部最坏累计 L7 调用链由约 1936 字节降至约 1624 字节。该累计值不包含进入 hook 前的 Netfilter/conntrack 栈和外部内核函数内部栈。8 KiB 是完整 L7 功能的最低支持线程栈，不代表所有 8 KiB 目标已经完成运行时余量验证。
- TLS/QUIC SNI server_name type 0 的内容会按 DNS hostname 规则校验后使用；严格校验会拒绝包含 `_`、非 ASCII U-label、通配符、IPv6 literal 或其他非标准 DNS hostname 的输入。
- HTTP Host、TLS SNI、QUIC SNI 的识别是审计和粗粒度 ACL 能力，不是不可绕过的 WAF/域名防火墙边界。
- PPPoE bridge 场景下，shared L7 common path 临时剥离 PPPoE header 后构造 packet view，并在 consumer 返回后统一恢复 PPPoE header、`skb->protocol` 和 `network_header`；URL consumer 中等待更多 TLS/QUIC 数据、drop、reset、redirect 或错误路径都必须返回到该 L7 common path。

### 15.3 host ACL

匹配：

- host ACL 规则按 rule id 保存为追加式字符串表；控制面新增/清空会构造新 buffer 并用 RCU 发布，旧 buffer 在 grace period 后释放。
- `hostacl` 读写侧由 `acl_rule_lock` 串行化；URL consumer 在 shared L7 hook 的 RCU read-side 临界区内读取当前规则 buffer。
- 流量中的 host 会在 `urlinfo_copy_host_tolower()` 中转小写并校验；`hostacl_ctl` 写入的 `<host>` 规则则按原始输入保存，不做大小写转换，因此用户态应写入小写 DNS hostname。
- 先匹配完整 host，再逐级匹配点后的后缀。
- 每条规则前一个 marker 字节保存 action 和 rule id。
- 可结合 `host_acl_rule<id>_ipv4/ipv6/mac` 限制源 IP/MAC。

动作：

- `accept`/0：记录并放行。
- `drop`/1：设置 `IPS_NATFLOW_CT_DROP` 并 drop。
- `reset`/2：TCP 路径发送/改写 RST 并设置 drop 状态；UDP/QUIC 路径没有 RST 等价实现，按非 record 动作丢弃。
- `redirect`/3：若为 HTTP GET/POST 请求则返回 302 重定向到配置的 `redirect_url`（可通过 `redirect_url=...` 写入 /dev/hostacl_ctl）；对于 HTTPS 或 QUIC 则退化为 TCP Reset 或 Drop 丢弃。

<a id="dpi"></a>

### 15.4 DPI 静态应用分类与协议识别

#### 识别库的装载和卸载

- 主模块导出 GPL 符号 `natflow_dpi_register`、`natflow_dpi_unregister` 和 `natflow_l7_copy_host_tolower`。识别库依赖主模块。主模块不引用识别库的外部符号，不在每个包上增减模块引用。
- [接口](natflow_dpi_lib.h)的 `library_abi=1` 约束回调参数和结果布局，`state_version=1` 约束低 16 位状态的含义。版本不符返回 `-EPROTONOSUPPORT`，第二个库返回 `-EBUSY`。已发布的 machine ID、状态值和 discovery 位在相同状态版本内保持兼容。
- `provider_lock` 串行化装卸。注册校验所有回调、非零版本和有序目录。第一项为 DNS，应用 ID 和类别均非零，名称为 1 至 47 个大写 ASCII 字母、数字或下划线。主模块复制并合并新旧目录，最多 4096 个 ID，拒绝冲突或重复。先发布目录再发布回调，失败时两者保持原状。
- 收包侧在 RCU 读段中访问不可变回调及其目录。`pull_len` 和实际检查可以属于不同的库，检查始终服从实际线性区和 512 字节上限。只允许读取 `inspect_len` 字节。状态机使用逻辑端口、方向、传输协议、长度和局部状态，不能睡眠或留存指针。域名回调返回 ID，报文回调返回 ID、来源及状态，主模块从同一库复制类别、修订号，再提交结果或发出事件。
- 注销先撤回回调，再等待 `synchronize_rcu()` 才允许库退出。成功注册和注销各推进一次 `library_generation`，与 `library_version`、`catalog_revision` 和 v3 事件版本相互独立。`library_loaded` 表示当前可用性，`enable` 保留配置。缺库时新的包不进入 DPI。仍在等待的连接在下一个经过 L7 hook 的包上结束 DPI 等待，独立检查 URL/ACL 是否完成。未经过空窗的等待连接沿用兼容状态。无全表扫描，无重新武装。
- `/dev/natflow_dpi_catalog` 为 0400 的 misc 设备。每次打开用 kref 固定主模块中的一份不可变快照。旧快照等待 RCU 读者和最后一个 fd 释放。缺库时 `catalog_apps=0`，最近的 `catalog_revision` 和累计的 `catalog_entries` 保留。回滚后，历史记录和活跃连接仍可按原 ID 查名称与类别。卸载主模块才丢弃累计目录。
- 识别库不管理 Netfilter hook、连接、历史表和事件队列。主模块保留 L7/DNS 解析、DNS 端口及查询意图语义、包数和字节预算、终态提交。随库更新的内容包括静态域名、报文特征、候选分发及 RDP、SOCKS、WhatsApp、加密邮件状态机。[重载测试](tests/dpi/README.md#library-reload)在隔离环境下验证这些约束。

#### 随附识别库与控制接口

随附识别库版本 19 含 343 个应用和服务、26 个协议条目，对应目录修订号 17。

- `/dev/natflow_dpi_ctl` 使用 seq_file 输出状态，支持 `enable=0|1`、`enable`、`disable`、`events_clear`、[采样阈值](#dpi-unknown)和[历史命令](#dpi-history)。全部旧规则命令和其他未知命令返回 `-EINVAL`。状态通过 `seq_printf` 输出识别库、目录和计数器，避免单页截断。
- `events_clear` 保存当前 enable 状态，临时禁用 DPI producer 并执行 `synchronize_net()` 等待在途 Netfilter hook 退出，然后清空 `/dev/natflow_dpi_queue` 和全部 match、event、domain、packet、context、`proto_*` shadow counters，最后恢复原 enable 状态；固定 catalog revision 不变。复位窗口内的数据包不执行 DPI，命令返回后不会再出现复位前 producer 延迟写入的新事件或计数；持续流量仍可立即产生复位后的新值。
- 固定 protocol app ID 为 1..26，品牌应用使用分组稳定编号。修订号 4 加入 ChatGPT（`0x6001`，类别 15）。修订号 5 增加 28 个应用和 74 条域名规则，新增云服务（16）、软件分发（17）、协作（18）、支付（19）和搜索（20）。[应用 ID 对照表](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#app-catalog)列出所有分组。已发布 ID 不改号、不复用。
- `natflow_dpi_app_catalog` 的 369 项按公开 `app_id` 严格递增，前 26 项还须保持 `proto - 1` 索引。识别库初始化时校验两项约束，并用二分查找检查域名记录只引用 `proto=0` 的品牌应用。协议解析仍按内部协议号直接索引。
- 主模块合并目录时为当前库 `ops->apps` 和累计目录 `c->apps` 分别记录各组的起始下标。两组 `u16[16]` 随不可变目录一起发布，每份快照增加 64 字节。域名和报文识别只在当前库校验 ID，连接快照从累计目录查询类别。回滚时两张表中同一 ID 的位置可能不同。
- 当前固定 ID 在每组内从 1 连续编号。若 `app_id >> 12` 小于 16，按该组起点和低 12 位序号预测位置。只有下标在界内且完整 ID 相等时才返回，否则在对应表中二分查找。组号只用于定位，类别取自元数据。仍支持稀疏编号和完整的非零 32 位 ID，连接不保存索引或库指针。
- 识别库版本 2 为 `clients4.google.com` 和 `publicassets.cdn-apple.com` 增加精确匹配，分别复用 Google 和 Apple 通用服务的应用 ID。应用元数据、目录修订号 5、库 ABI 和连接状态版本不变。
- 静态域名状态机由 HTTP Host、TLS SNI 和 QUIC v1 Initial SNI 驱动。版本 3 新增 48 个应用、游戏类别（21）和 141 条域名规则。版本 4 新增 44 个应用和服务、137 条域名规则，复用既有类别及连接状态。`api.openai.com` 精确归入 OpenAI API（`0x6010`）。`docs.qq.com`、`weixin.qq.com`、`wx.qq.com`、`mp.weixin.qq.com` 和 `grok.x.com` 的精确项优先于原 QQ 或 X 父域，未单独登记的子域沿用父域分类。
- 版本 5 在原目录中补充 14 个精确主机名。OneDrive 个人文件端点和微信 HTTPDNS 端点各 1 个，Microsoft、Google、Apple 通用服务分别增加 6、5、1 个。沿用原应用 ID、类别、ABI 和状态版本，未扩大后缀范围。已结束识别的连接保留原结果。[端点依据及边界](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v5)。
- 版本 6 为 GitHub（`0x700d`）增加 [3 个精确主机名](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v6)。保留 Copilot 的独立分类、目录修订号 7、库 ABI 1 和连接状态版本 1。
- 版本 7 [新增 QQ SSO 和微信 MMTLS 单包特征](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#im-v7)，并增加 10 个微信精确主机名。保持目录修订号 7、库 ABI 1 和状态版本 1。QQ 业务帧与心跳使用来源 23，微信 MMTLS 使用通用来源 37，应用 ID 分别为 `0x2003` 和 `0x2002`。仅在原有 TCP 检测预算内核对结构，不记录标识符或报文内容。
- [版本 8](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v8) 增加 13 条精确规则，Google 相册 7 条、Google 通用服务 3 条、Cloudflare Tunnel 3 条。新增应用 ID `0x702d`（云服务）和 `0x702e`（VPN 与隧道），库 ABI 和连接状态版本保持 1。旧主模块只换库时不会增加 UDP/7844 入口。
- [版本 9](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v9) 按原有分组追加 48 个应用，保留前版全部 ID、名称和类别。新增 53 条精确规则和 62 条专用域后缀，包含 7 个既有应用的补充端点。HTTP Host、TLS/QUIC SNI 和 DNS 查询意图仍共用域名表，未增加检测入口、载荷探测、连接字段或运行时依赖。库 ABI 和状态版本保持 1。
- [版本 10](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v10) 增加 24 个应用和服务，补充 7 个已有应用，共新增 34 条精确规则和 31 条后缀规则。共享域上的 Apple 私有云计算、Cloudflare 网络错误报告、腾讯资源等端点只按完整主机名区分。原有 216 项的 ID、名称和类别保持不变，沿用原域名入口与检测预算。库 ABI 和状态版本均为 1。
- [版本 11](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v11) 增加 93 个应用和服务，为 27 个既有应用补充端点。新增 332 条精确规则和 153 条后缀规则。原 240 个 ID、名称和类别不变。微信支付的 `api.mch.weixin.qq.com` 和 `api2.mch.weixin.qq.com` 优先于 QQ 后缀，其他未单列的同域主机仍匹配 QQ。新增地图、支付、广告和统计服务只表示端点归属。库 ABI 和状态版本均为 1，检测入口、预算与连接布局不变。
- [版本 12](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v12) 增加格力智能家居（`0x7074`，类别 9）和四条精确主机名。原方向 TCP/1812 以完整短请求的命令和设备标识匹配，TCP/1882 只在原生 MQTT CONNECT 校验通过后尝试格力特征。两者共用事件来源 PAYLOAD（37），不保存设备标识，不读取认证字段。域名和报文路径独立，无跨流关联。
- 同版新增 13 条精确邮件域名规则。Foxmail（`0x201e`）、QQ 邮箱（`0x2014`）和腾讯企业邮箱（`0x2020`）按服务端点区分。TCP/995 的双向 TLS 证据只推断 POP3S（`0x201f`）。四项均为邮件类别 7。
- [版本 13](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v13) 为现有 vivo 服务和应用商店分别添加 24 条和 1 条精确主机名规则，保持目录修订号 12、ABI 1 和连接状态版本 1。
- [版本 14](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v14) 为 Google Cloud Storage（`0x7075`，类别 16）和腾达服务（`0x7076`，类别 1）各新增一个 ID，Apple 和 vivo 通用服务复用原 ID。四项均按完整主机名匹配。目录修订号为 13，库 ABI 和连接状态版本仍为 1。
- [版本 15](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v15) 将联想的四个精确项合并为两个后缀，为招商银行增加两个后缀，另补六个精确主机名。新增 Intel 通用服务、vivo 浏览器、OpenAI 软件下载和招商银行四个 ID。保留原有 339 项及其类别，库接口和状态版本仍为 1。
- [版本 16](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v16) 新增 Google 下载、企业微信、支付宝静态资源、华泰证券和 IMAPS 五个 ID。增加 `gvt1.com` 后缀和 13 条精确规则，含 Apple 服务与邮箱端点。旧目录的 343 个 ID 和类别保持不变，回滚 v15 后仍可解析 v16 留下的名称。
- [版本 17](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#apps-v17) 新增红果短剧、剪映、微信输入法、今日头条和番茄小说，使用新增的资讯阅读（22）及工具（23）类别和已有流媒体（11）类别。`0xa001` 起为资讯阅读应用，使用既有分组索引。新增 18 个精确主机和 6 个后缀，涵盖腾讯视频、QQ 音乐和微信的细分端点。保留全部 348 个旧 ID 及类别，ABI 和状态版本仍为 1。
- [版本 18](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#games-v18) 在游戏类别（21）追加 16 个 ID（`0x3020` 至 `0x302f`），保留前版 353 个 ID 和类别。新增 38 条精确主机名和 6 条后缀。共享服务只对已核实的主机细分，厂商域名继续按原有规则处理。
- [版本 19](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#wechat-v19) 复用微信（`0x2002`）和企业微信（`0x2022`），分别新增 42 和 1 个精确主机名。`CONFIG_CRC32=y` 时，对原方向、整包可见的微信 UDP 中继登记先核验外层标记、命令、业务类型和长度，再校验 CRC32。命中后以来源 37 提交微信。无内建 CRC32 时跳过该特征。检测包数、连接状态、目录修订和 ABI 保持不变。
- 模块初始化时检查 1331 条域名规则的顺序、重复项和应用引用。表内 785 条精确主机名在前，546 条标签边界后缀按长度降序排列。长度和边界检查通过后才比较字符串。`mask.icloud.com` 等三个专用代理主机名优先于 iCloud 后缀。ChatGPT 仅匹配 `chatgpt.com` 及其子域。共享域名如 `googleapis.com`、`msedge.net` 不整体归类。
- 识别库的 HTTP 分支只检查 TCP 原方向。可见数据至少容纳最短带 Host 请求，且开头为 3 到 8 个大写字母和一个空格时，才扫描请求行。单包最多检查 512 字节、32 个请求头，逐行校验至空行，只提取唯一的非空 `Host`（字段名大小写不敏感）和可见正文。Host 查表命中时优先提交。未命中时仅在 `POST /mmtls/…` 与可见的 MMTLS 恢复握手结构同时匹配时提交微信，未满足条件仍保留 HTTP 未命中来源。解析失败不产生 Host 未命中记录。这里不执行 TCP 重组、分块解码、解压或跨包正文拼接。
- 识别库注册前分别为精确项和后缀项建立 1024 桶的只读索引。精确项以完整主机名选桶，命中即返回。未命中时才用末两个标签查后缀桶。两类键都取首尾各 4 字节和长度计算 `hash_32`，不足 4 字节按长度选桶。哈希只筛候选，必须校验长度、标签边界和完整规则内容。后缀至少有两个标签，按规则表逆序头插，最长后缀优先。两类规则之间也禁止同名。两个 u16 桶头数组共 4096 字节。主机名最长 253 字节，长度字段收窄为 u8 后，规则内可容纳从 1 开始的 u16 链接下标，0 表示结束。查找不分配内存，不增加连接状态。
- nDPI payload App step 在任一方向接受钉钉 TCP、QQ/OICQ UDP、爱奇艺 UDP `PPStream`、Discord UDP、Spotify TCP/UDP 和 Zoom UDP；WhatsApp TCP 可以由同方向连续 payload 补全 8 字节前缀。App step 先于通用协议 parser 提交固定 App，所有循环和搜索有固定上限，不保存 payload/字符串/指针，不扩大 8 字节 conntrack context。
- FORWARD 和 DNS-only LOCAL_IN 按 conntrack original tuple 的 TCP/UDP 目的端口 53 选择候选。标准查询的第一问必须含完整 QNAME、QTYPE 和 QCLASS。压缩指针最多跳转 16 次并记录已访问偏移，拒绝环、越界、非法标签长度和展开后超长名称。结构通过后 `natflow_l7_dns_parse()` 返回 1，根域和含下划线等无法规范化为主机名的 QNAME 同样提供 DNS 协议证据。仅在设置 `NATFLOW_L7_FEATURE_HOST` 时查询静态域名表，命中只记录 `dns_app_intents`，连接仍归为 DNS。
- QUIC Initial producer 的 UDP/443 和 UDP/7844 候选，以及所有把端口作为逻辑服务/应用端点约束的 DPI 状态机，都消费 conntrack original tuple 的 client/server ports；双向证据使用同一对稳定端口，当前 packet `sport/dport` 不再传给 DNS、NTP、SNMP、RADIUS、TFTP、LDAP、CoAP、Spotify 或 Zoom 的端口判断。事件 ABI 原本就是 original tuple，不发生变化。
- 端口只选择有界解析候选和 payload pull budget，不直接写入 `app_id`；当前 TCP/UDP 53 用作 DNS 候选，TCP 22 和 UDP 51820 不再单独构成 SSH/WireGuard 分类证据。
- 有界 payload 原生机器在 original/reply 任一方向识别 SSH banner、WireGuard、STUN/TURN 和 BitTorrent TCP/UDP 子集；uTP 子集校验 version/type 和最多 4 段的有界 extension chain，并拒绝 connection ID 为 0 的 DATA packet，避免与 WireGuard type 1 重叠。DPI enabled 后全部固定机器可用，但每包只运行当前 L4、方向、discovery machine-class mask 和预算允许的 parser。IPv6 只处理固定 IPv6 header 后的 TCP/UDP，不解析 extension header；其他 `nexthdr` fail-open。
- B 级协议仍为 audit-only，并复用文本、数据库、二进制三个 discovery machine-class bit。新增 NTP、SNMP、RADIUS、LDAP 和 CoAP 以任一端点端口加结构/长度证据单包终态；TFTP RRQ/WRQ 需要端点 69，完整 OACK 可在动态 TID 的 related flow 中终态；NFS 按 RPC record、message type、program 和 version 识别，不限制端口。共享 BER length helper 拒绝 indefinite、超过 4 字节、非最短编码和越界。SOCKS 是第二台协议 claimed machine，只接受 original SOCKS4/5 negotiation 和对应 reply；RDP、SOCKS、WhatsApp claimed 后只运行所属 machine。强结构 network/NFS parser 先于 WireGuard/uTP，避免合法 RPC 和基础协议被弱 uTP 头抢先分类；通用原生 parser 仍受 96 字节、每方向 4 payload packet 的既有预算约束。
- DPI 默认 `disabled`。reply 包进入公共入口后，consumer mask 强制收窄为 `DPI_PACKET`；URL、Host ACL、HTTP/TLS/QUIC host 和 DNS QNAME domain 不消费 reply。DNS protocol reply 需要通过 response header、标准 opcode、question count 和支持有界 compression pointer 的第一问结构校验；端口本身不分类。
- `natflow_l7` 统一持有 shared hook 入口、`NATFLOW_L7_CONSUMER_URL/DPI_DOMAIN/DPI_PACKET` mask 和 packet dispatcher；active mask 按 `/proc/sys/urllogger_store/enable` 发布 URL consumer，DPI enable 且识别库已注册时一起发布静态 host 和固定 protocol packet consumer，不再要求存在 domain/proto rule。L7 入口先检查 `IPS_NATFLOW_L7_HANDLED` L7_SKIP hint，未命中时再统一调用 `natflow_session_in()`，然后使用 `natflow_t.status` 中的 `NF_FF_L7_URL_DONE`、`NF_FF_L7_DPI_DOMAIN_DONE` 和 `NF_FF_L7_DPI_PACKET_DONE` 分别记录终态。DPI packet 完成时也结束 DPI domain。若无法创建 session，则 fail-open 跳过解析，不产生无状态 URL/DPI terminal。`IPS_NATFLOW_L7_HANDLED` 只是从当前 active consumer 全部 done 派生出来的短路缓存，不替代 per-consumer done bit；运行时开启新的 URL/DPI consumer 不会自动重新武装已设置 L7_SKIP 的旧连接。
- 控制面切换 DPI 或 URL 时不扫描 conntrack。L7 入口看到 DPI 关闭或缺库时，对已有 `NF_FF_DPI_USE` 的连接调用 `natflow_dpi_packet_context_abort()`，随后按活跃消费者更新 L7_SKIP。URL/ACL 未完成时继续等待。清事件期间使用仅内部可见的 `NATFLOW_DPI_STATE_CLEARING`，暂停识别和上述清理，避免把计数复位当作管理员关闭。
- HTTP Host、TCP TLS SNI 和 QUIC v1 Initial SNI 解析出 host view 后进入 host consumer；HTTP host view 可携带原始 Host 和 `NATFLOW_L7_HOST_ALLOW_PORT`，URL record、ACL lookup 或 DPI raw classify 边界负责 normalize，已规范化的 URL/DNS host 走 DPI normalized classify 入口。`CONFIG_NATFLOW_URLLOGGER` 存在时通过 `natflow_urllogger_consume_host_view()` 同时保留 URL record、Host ACL 和 DPI host classify，URL record 分配失败时也会通过 `urllogger_acl_lookup` 的最小 host 视图调用 DPI；DPI-only 构建则由 L7 直接调用 `natflow_dpi_classify_host_flags()`。DNS QNAME 由 DPI packet consumer 调用共享 DNS parser 后进入同一 domain classifier。Host ACL 行为和 `/dev/natflow_urllogger_queue` 输出不因 DPI 改变。
- 静态 domain app 或固定 protocol 命中时，统一 commit helper 在 `ct->lock` 下对当前连接的 `natflow_t.app_id` 执行 `cmpxchg()`；仅第一个从 0 变为固定 app ID 的结果产生事件。app/context 提交和 packet machine 的 automaton、双向 packet/byte budget、owner clear、packet-done 写入共享同一 conntrack 临界区；`natflow_dpi_finish_locked()` 统一结束识别，清除 DPI owner 并设置两个 DPI done 位。晚到的并发域名查找不能在 packet 结束后提交新结果。L7 入口已经在解析前统一确保 natflow session。
- `NF_CONNTRACK` 无条件包含 conntrack accounting 实现和 `nf_conn_acct_find()`，没有独立的 `CONFIG_NF_CONNTRACK_ACCT` 编译符号；运行时 `net.netfilter.nf_conntrack_acct` 决定新连接是否挂 acct 扩展，OpenWrt 默认启用。acct 存在时，DPI packet consumer 在 `ct->lock` 下读取双向原子包计数：总数不超过 256 继续原状态机，第 257 包清除活跃 context、写 packet done，并增加 `context_cleared_acct_limit`。acct 不存在时不执行该兜底。TCP 零负载包也进入此生命周期检查，但不运行 payload parser、不消耗 payload budget。
- `/dev/natflow_dpi_queue` 输出固定头二进制事件，只允许一个 reader，第二个 reader 打开返回 `-EBUSY`；没有 reader 或 reader 未写入正数 `cache=N` 时 match event 直接丢弃，不分配、不缓存，也不增加 `events_lost`；reader 打开时 cache 默认为 0 并清空残留事件，正数 `cache=N` 最多缓存 N 条新事件，队列满、溢出或分配失败会丢弃新事件并增加 `events_lost`，`cache=0` 或关闭时清空未读事件。队列为空时 `read()` 返回 0，用户 buffer 小于固定头时返回 `-EINVAL`，buffer 足够时单次 `read()` 可返回多条完整固定头事件，`poll()` 在有事件时返回 readable。
- `/dev/natflow_dpi_ctl` status 中，`matches`/`matches_*` 统计全部 static-domain/fixed-protocol 终态，`events`/`events_*` 只统计成功入队，`events_suppressed` 统计 reader/cache 未启用导致的主动抑制，`events_lost` 统计分配失败或队列满。稳定采样时满足 `matches = events + events_suppressed + events_lost`；新 producer 在 match 与最终 queue outcome 之间可造成短暂不一致，但 `events_clear` 的 quiesce 边界保证复位前 producer 不会在命令返回后写入复位后的区间。
- `domain_lookups` 统计共享域名分类入口的查找次数。`domain_matches` 统计该入口的 HTTP/TLS/QUIC 静态域名命中，计数先于 `app_id` 提交。packet 路径的 HTTP Host 查表不更新这两个计数器。`dns_app_intents` 只统计进入域名分类并命中静态应用的 QNAME。连接设置 L7_SKIP 后的复用查询不再计数。
- `packet_inspect_original/reply` 每个实际进入有界 App/协议 parser 的 packet 最多增加一次，`packet_match_original/reply` 记录直接 App/协议证据方向；`context_armed`、各 `context_cleared_*` 和 `context_aborted` 记录 bounded context 累计转换，其中 `context_cleared_acct_limit` 专门记录上述包数兜底。`events_clear` 复位该字段。连接自然销毁不更新上述 context 计数，不能用累计 arm/clear 差值推导当前 active context。`proto_no_session` 和 `proto_app_exists` 解释固定 terminal commit 未产生新结果的原因；不存在 `proto_no_rule`。
- 固定事件头为 packed `struct natflow_dpi_event_hdr`，`version=3`，固定 78 字节，并由编译期约束防止结构长度漂移；包含 `header_len`、`record_len`、`reason`、`generation`、`app_id`、`category_id`、`rule_id`、`flags`、`timestamp`、original tuple 和 `evidence_dir`。事件 `generation` 取命中当时的目录修订号，随附库为 17。应用和类别取该库的静态目录，`rule_id=0`。`flags=1..36` 表示具体 feature/protocol/App payload source；25..36 依次为 NTP、SNMP、RADIUS、TFTP、LDAP、NFS、SOCKS、CoAP、WhatsApp、Discord、Spotify、Zoom。新增载荷识别可用通用来源 `flags=37`，应用由 `app_id` 区分。`evidence_dir=0/1` 分别表示命中证据来自 original/reply。
- `tools/natflow-dpi-event.h` 固化用户态工具共享的 v3/78 字节 event ABI；reader、queue smoke/pressure 和 corpus 工具验证事件与压力路径。traffic/corpus 工具的 TCP sequence 模式可构造双向顺序、反序、同时发送、重复证据、预算耗尽和 transport end；TCP ACK 模式用 repair queue sequence 构造合法的无 payload ACK。`evidence_dir=either` 只用于并发测试断言实际终态方向仍为 original/reply。`tools/natflow-dpi-ctl-smoke.sh` 验证静态控制命令、已删除规则命令、`context_cleared_acct_limit` 复位和 enable 恢复；`tools/build-matrix.sh` 对八种基础/URL/DPI/PATH/NO_DEBUG 组合逐项 clean build。这些工具是回归入口，不是常驻用户态控制面。
- `tests/dpi/run-corpus.sh` 是原生协议机器黑盒 corpus 入口：默认使用两个 IPv4 network namespace，`--ipv6` 使用两个 IPv6 `/64`，让 fixture 经过 root namespace 的 FORWARD hook并断言固定 catalog revision、app/category、`rule_id=0` 和 evidence direction。`--packet-limit` 临时启用并恢复 conntrack accounting，断言 UDP 同 flow 第 256/257 包边界、counter reset 和纯 TCP ACK 生命周期路径。测试修改 forwarding、iptables/ip6tables、DPI enable 和事件统计，只适用于隔离测试环境；不再有空 ruleset 前置条件。
- 当前不会执行 drop/reset/QoS，不覆盖认证、Host ACL 或 conntrack drop 结果；未命中、禁用、无 parser、无法创建 session 或事件队列丢失都 fail-open。

### 15.5 DPI 方向与终态

- 识别库按当前包的方向、可见长度和前缀跳过不可能命中的分支。跳过不改变连接的候选掩码、认领状态或检测预算规则。原生文本协议只在前 96 字节内查首个 CRLF。最短有效行是 6 字节的 `PASV\r\n`，仅 IMAP 标签可用小写字母或数字开头。SIP、RTSP 请求先核对首行末尾的版本，再检查方法和 URI。响应仍按状态行识别。对照[分发回归](tests/dpi/cases/dispatch.cases)。
- `PPStream` 和 BitTorrent DHT 的定长标记搜索只在可容纳完整标记的起点范围内进行。通常查找首字节，当前首字节相同时改查末字节，再从候选起点进行完整比较。失败只前移一个起点，保留重叠候选和最后一个合法位置。
- packet view 记录 conntrack direction 和当前报文的 `sport/dport`。两个方向的逻辑 client/server port 都由 `natflow_l7_packet_client_port()` 和 `natflow_l7_packet_server_port()` 读取 conntrack original tuple 的源端口和目的端口。DNAT 后 reply 的当前 `sport` 可能与逻辑服务端口不同。
- MQTT 仅解析 TCP 原方向单包 CONNECT。Remaining Length 最多四字节且不得越过报文载荷。协议名 `MQIsdp` 仅接受级别 3，检查 Client ID 长度在 1 到 23 字节之间且未超出该帧。`MQTT` 仅接受级别 4 或 5。通用协议命中沿用 MQTT（ID 13、来源 16），不增加跨包状态。
- [游戏载荷](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#games-v18)由应用分支识别，来源为 PAYLOAD（37）。单包特征只检查原方向且要求整段载荷可见。检查长度沿用原有上限，TCP 穿越火线检查尾字节前必须确认完整可读。端口取自 conntrack 原始目的端口。
- 英雄联盟手游的双向 UDP 特征使用未认领状态的 bit 8（`0x0100`）。请求命中只置位，低八位仍允许 STUN 等候选继续识别。仅在已有请求线索且回复长 359 字节、可读前缀匹配时确认。回复只读前四字节。认领机器时整字替换，bit 8 随即恢复为机器编号的一部分。v17 及以前的库用候选掩码过滤掉该线索，回滚后仍可识别其他协议。ABI、状态版本、连接空间及检测预算均保持不变。
- IMAPS 和 POP3S 复用 TEXT 类别的认领状态（machine 4、state 1）。逻辑服务端口为 TCP/993 或 TCP/995 时，原方向 ClientHello 通过检查且未命中具体应用才进入等待。预算内收到结构有效的回复方向 ServerHello 时，按 conntrack 原始目的端口提交 IMAPS（993，`app_id=8225`）或 POP3S（995，`app_id=8223`），来源为 PAYLOAD（37）。无需在连接中另存端口。两个 Hello 各自须从单包开头起占满首条 TLS 记录，且完整位于可见的前 512 字节。校验记录与握手长度、版本、会话 ID 长度、套件和压缩字段边界、扩展区总长和每个扩展的边界。允许后续记录，不重组分片、不解析加密内容，也不据此判定邮箱提供商或客户端。保留状态版本 1 和旧机器编号。
- 原生协议机器的方向约束直接编码在固定 dispatcher 分支中，不存在运行时或编译期 detector metadata。文本 TCP original 可识别 FTP/SMTP/POP3/IMAP/SIP/RTSP，reply 只识别 SIP/RTSP；UDP 文本只识别 SIP。数据库 original 只识别 RESP/PostgreSQL，reply 只识别 MySQL；二进制 original 识别 RDP/SMB/MQTT，reply 识别 RDP/SMB。
- DNS QNAME domain、URL logger、Host ACL、HTTP request Host、TLS ClientHello SNI 和 QUIC client Initial SNI 保持 original-only。reply 首期只进入 DPI packet consumer。DNS protocol、SSH、WireGuard、STUN/TURN 和 BitTorrent 原生协议机器允许任一方向的结构证据终态，但一个方向未命中不能关闭另一方向。
- 单包原生机器直接从 parser 结果返回 `PENDING` 或 `TERMINAL`；等待 reply、任一方向后续证据或跨包事实时使用 `natflow_t` 尾部 8 字节 context，并设置 `NF_FF_DPI_USE`。当前 RDP、SOCKS、WhatsApp 和加密邮件（IMAPS、POP3S） 持久认领 compact automaton machine/state。
- context 存续期间允许 `NF_FF_L7_USE | NF_FF_DPI_USE` 同时设置：L7 bit 保证 shared hook 继续提供 packet view，DPI bit 表示 context owner。arm/terminal 写入顺序不能产生两个 busy bit 都未设置而 context 仍活跃的 fast-path 窗口。
- `FORWARD` 的 DPI packet 每方向最多检查 4 个载荷包，等待窗口为双向合计 8 个载荷包。`dpi_packet_count[dir]` 记录该方向经过的载荷包，超过 4 后继续计入总数，此时不再解析或增加检查字节数。第 8 包先在仍有预算的方向尝试识别，未命中即清理上下文并增加 `context_cleared_budget`。命中、已有非零 `app_id`、排除已认领的机器、TCP FIN/RST 或 acct 双向总包数超过 256 可提前结束等待。无时间截止点。
- `natflow_dpi_consume_packet_view()` 持有 `ct->lock` 后复查 packet done、传输层状态、acct 和方向预算。仅当剩余候选包含 DNS 时才解析查询或应答并计入 `packet_inspect_*`。查询的域名分支只记录意图，不递归提交应用。`LOCAL_IN` 的 `natflow_dpi_consume_local_dns_query()` 单独处理本机查询，不走此方向预算。
- 关闭期间经过 L7 的下一包可结束 DPI 等待，记为 `aborted`。若关闭期间没有包经过，重新启用后可继续原有等待。已提交的分类和已设置的 L7_SKIP 保持不变。
- `app_id` 是唯一常驻分类结果。双向 packet/byte counter 和对齐 32 位 word 低半部的 16 位 discovery/claimed automaton 编码构成瞬态 context。缺少 acct 且双向载荷包合计不足 8 个时，未命中的 context 可保留至连接结束。命中、预算耗尽和第 257 包兜底等 packet 终态同时结束 DPI domain，后续 Host/SNI 不再补写分类。URL 和 Host ACL 仍按自己的完成条件处理，等待期间 `NF_FF_L7_USE` 仍可阻止快转发。

<a id="zone"></a>

## 16. Zone 设计

zone 元数据编码在 `net_device->name[IFNAMSIZ - 1]` 的隐藏字节：

- zone id 使用低位 mask。
- zone type 使用额外 bit。
- `INVALID_ZONE_ID = 127`。
- `MAX_ZONE_ID = 126`。

约束：

- 只有当可见设备名长度满足 `strlen(name) + 2 <= IFNAMSIZ` 时才能写隐藏字节，否则设置失败并视为 invalid。
- 修改 `dev->name[IFNAMSIZ - 1]` 是强假设：依赖内核设备名数组尾部未用于可见字符串。
- zone 规则列表不做同类型去重；后添加的同类型规则可能与前面规则接口匹配重叠，匹配函数按链表顺序应用。不同类型不能复用同一个 zone id。
- 设备 `NETDEV_UP` 时重新匹配当前设备。

<a id="vline"></a>

## 17. vline/relay 设计

vline/relay 是 path 模块的一部分，并且实际转发路径依赖 `CONFIG_NETFILTER_INGRESS`。

### 17.1 配置和运行状态

常量：

- `VLINE_FWD_MAX_NUM = 64`。
- `VLINE_FWD_MAP_CONFIG_NUM = 8`。

状态：

- `vline_fwd_map[ifindex] -> outdev` 是运行时 RCU 映射。
- 配置数组保存最多 8 条 `<src,dst,family>`。
- family 为 `ipv4`、`ipv6`、`all`，relay 通过 high bit 标记。

标志复用：

- `net_device->flags` 高位被复用为内部标志：
  - `IFF_PPPOE`
  - `IFF_IFNAME_GROUP`
  - `IFF_VLINE_L2_PORT`
  - `IFF_VLINE_FAMILY_IPV4`
  - `IFF_VLINE_FAMILY_IPV6`
  - `IFF_VLINE_IS_LAN`
  - `IFF_VLINE_RELAY`

### 17.2 配置限制

- endpoint 必须在 `init_net`。
- endpoint 可见接口名最多 15 字节。
- 命名 endpoint 不能已有 master upper dev。
- 如果任一命名 endpoint 是 `IFF_NOARP`，family 必须是 `ipv6`。
- src 不能是 `IFF_NOARP`。
- relay dst 不能是 `IFF_NOARP`。
- 运行映射以入口 `ifindex` 为 key，入口 ifindex 必须 `< 64`。
- 配置不是事务性的；中途失败可能留下部分映射或 flags。
- 没有重复配置和冲突检测。
- `NETDEV_CHANGEUPPER` 只触发有限更新。

### 17.3 IPv4 行为

过滤：

- 若存在 vline 过滤 ipset，会按目标 netport、目标 IP、源 IP、源 MAC 过滤。

relay：

- DHCP UDP dst 67 只有在 IPv4/UDP header 和 BOOTP flags 字段都位于 `iph->tot_len`/`skb->len` 范围内且可写时，才会把 flags 从 `0x0000` 改为 `0x8000` 并更新 checksum；短包或布局不完整时跳过改写。
- ARP relay 只处理 Ethernet/IPv4 ARP 且固定字段布局完整的包。
- ARP 会学习 sender fakeuser 和 vline LAN 侧。
- ARP reply 会用 fakeuser MAC 改写 target/dest。
- 广播/组播/ARP 通常 clone 一份发往 outdev，原包继续。
- 单播要求目标 fakeuser 存在且在对侧，否则不 relay。
- IPv4/IPv6 relay 查找目标 fakeuser 获得的独立引用，必须在转发和同侧回退路由两条分支中都释放。

plain vline：

- 广播/组播/ARP clone 到 outdev。
- 目标 MAC 是本地则回慢路径。
- 其他包标记 bridge/MTU、confirm skb、推二层头并发送。

### 17.4 IPv6 行为

过滤：

- 使用 `vline_filter6_*` ipset 和 `vline_filter_src_mac`。

relay：

- ND 包会学习源 IPv6/MAC 到 fakeuser。
- ND relay 在取得原包所有权（`NF_STOLEN`）或创建私有副本后，完整拉取/可写化失败必须释放当前 skb；返回原 verdict，确保副本路径中的原包仍由内核继续处理。
- ND option 中的 link-layer address 会改写为 outdev MAC，并重算 ICMPv6 checksum。
- ND option 长度以至少 32 位整数计算（线上的 8 位长度单位为 8 字节）；遍历按 IPv6 payload_len 的剩余字节数检查，排除 skb 尾部 padding，遇到零长度或截断选项停止，checksum 也只覆盖有效 payload。
- 单播要求目标 fakeuser 存在且在对侧。

plain vline：

- 支持 NOARP 到 Ethernet、Ethernet 到 NOARP 的特殊转换。
- Ethernet 到 NOARP 的 link-local NS 模拟回复先校验 NS 长度、code、hop-limit 和 EUI-64 target，再通过 tailroom 扩容及 skb_put/trim 构造 NA；同步 IPv6 payload_len、hop-limit、Target LL option 和软件 checksum。DAD（源地址 `::`）回复 all-nodes multicast，并清除 solicited 位。
- Link-local、ND、组播、非 ND ICMPv6 都有分支处理。
- 对 LAN 侧且目标属于 outdev 非 link-local prefix 的包会回路由路径。
- 非 ND ICMPv6 可触发 conntrack。

<a id="hooks"></a>

## 18. Netfilter hook 规格

user hooks：

| hook | family | priority |
| --- | --- | --- |
| PRE_ROUTING | IPv4/IPv6/bridge | `NF_IP_PRI_NAT_DST - 10 + 1` |
| FORWARD | IPv4/IPv6/bridge | `NF_IP_PRI_FILTER` |
| POST_ROUTING | IPv4/IPv6/bridge | `NF_IP_PRI_NAT_SRC + 10` |

path hooks：

| hook | family | priority |
| --- | --- | --- |
| POST_ROUTING | IPv4/IPv6/bridge | `NF_IP_PRI_LAST - 10 + 8` |
| PRE_ROUTING | IPv4/IPv6 | `NF_IP_PRI_CONNTRACK + 1` |
| PRE_ROUTING | bridge | `NF_IP_PRI_CONNTRACK + 1`，仅无 ingress 时 |
| NETDEV_INGRESS | per net_device | `9`，仅 `CONFIG_NETFILTER_INGRESS` |

shared L7 hooks：

| hook | family | priority |
| --- | --- | --- |
| FORWARD | IPv4/IPv6/bridge | `NF_IP_PRI_FILTER + 5` |
| LOCAL_IN | IPv4/IPv6，仅 `CONFIG_NATFLOW_DPI` DNS-only | `NF_IP_PRI_FILTER + 5` |

顺序含义：

- user PRE 在 DNAT 附近运行，用于认证 HTTPS 重定向。
- path NETDEV ingress 先查软件 fastnat 表，需要时调用 conntrack。IPv4/IPv6 path PRE 在 conntrack 后尝试基于会话加速。
- user FORWARD 在 filter 优先级做认证和 QoS 判断。
- shared L7 hook 在 filter 后 5 个优先级为 active URL/DPI consumer 解析和分发 packet/host view，并在 consumer 未终态时暂停 fast path。
- DNS-only LOCAL_IN 在相同优先级只解析发往本机的 original TCP/UDP 53 query；服务端口取 conntrack original tuple，支持 DNAT/REDIRECT 后当前目的端口不再是 53 的情况。
- user POST 做统计/限速，path POST 后置判断桥接或路由，并更新 MTU 和逻辑 PPP 出口。

<a id="notifiers"></a>

## 19. 设备 notifier 行为

zone notifier：

- `NETDEV_UP` 时刷新该设备 zone。

path notifier：

- `NETDEV_CHANGEMTU` 在启用 PATH 时推进全局路径版本，后续流量重新学习出口 MTU。该动作也影响其他设备的已有快表。

- `NETDEV_UP`：
  - 对合格设备排队执行 feature 更新；工作项在 notifier 返回后，按 ethtool
    feature-set 语义从 `wanted_features` 清除设备 `hw_features` 支持的
    GRO/GRO_FRAGLIST、GSO 和全部 TSO 变体，并调用 `netdev_update_features()`。
  - 对合格设备注册 ingress hook。
  - 尝试识别 PPPoE/PPE 设备。
  - 触发 vline ifup 更新。
- `NETDEV_CHANGE`：
  - 更新 PPPoE/PPE 标志和 cache。
- `NETDEV_CHANGEUPPER`：
  - 更新 vline 映射。
- `NETDEV_DOWN`：
  - 从 PPE cache 清理设备。
- `NETDEV_UNREGISTER`：
  - 在任何动态分配或异步排队之前同步 bump path magic，使旧 fastnat node 和 `natflow_t.rroute[].outdev` 立即失效。
  - 注销 ingress hook。
  - 停止相关硬件 offload。
  - 清除 vline map 对该设备的引用。
  - 正常路径持有设备引用，通过工作队列等待 `synchronize_net()` 后 `dev_put()`。
  - work 分配或排队失败时在 notifier 内执行 `synchronize_net()`；安全性不依赖临时分配成功。

不适合 ingress hook 的设备包括 loopback、bridge、ovs、bond、macvlan 等；rawip 有例外路径。

<a id="limits"></a>

## 20. 已知限制和风险

### 20.1 内存和 ABI 强假设

- conntrack ext 布局依赖 `krealloc()` shrink 行为，是明确的低层假设。
- zone 使用 `dev->name[IFNAMSIZ - 1]` 存储隐藏状态。
- vline/ifname group/PPPoE 使用 `net_device->flags` 高位存储私有状态，可能与未来内核或驱动私有 flags 冲突。
- 普通控制输入使用 per-open buffer 与 mutex；这不保证跨多条命令的配置事务，也不代表其他控制面共享状态均已实现并发安全。

### 20.2 解析和输入限制

- 普通控制命令最大 256 字节，DPI control 最大 512 字节，均包括结尾换行。
- auth 规则和 bypass ipset 名称使用固定长度缓冲并会截断到 `IPSET_MAXNAMELEN - 1`；当前不会越界写，但过长输入不会显式报错，用户态仍应校验长度。
- QoS set 名称最多 15 字节。
- vline endpoint 名最多 15 字节。
- zone 设备名最多 14 字节。
- IPv6 fast path 不解析扩展头。
- HTTP parser 只识别简单明文请求和 `Host:`。
- TLS SNI parser 只覆盖普通 ClientHello SNI extension，不保证支持所有 TLS 变体、ECH 或分片异常。
- hostname 统一入口会做严格 DNS hostname 校验；因此非标准但现实存在的 Host/SNI 值，例如 `foo_bar.example`、`[2001:db8::1]`、非 ASCII U-label，当前会被丢弃而不是记录或匹配 ACL。
- TLS ClientHello 跨多个 TLS record 的场景当前不能完整支持，恶意客户端可利用异常分片降低识别率。
- QUIC 只覆盖 UDP/443 和 UDP/7844 上常见的 v1 Initial CRYPTO/ClientHello SNI，7844 仅供 DPI 使用；不覆盖 QUIC v2、version negotiation、Retry 后复杂路径、coalesced datagram 后续 packet、稀疏 CRYPTO fragment、HTTP/3 `:authority` 或 ECH 内层域名。
- URL logger 输出版本化二进制事件，payload 是未 NUL 结尾的 `host + uri`；单次 `read()` 可能返回多条按 `record_len` 拼接的完整记录，用户态必须循环按 `record_len/header_len/host_len` 解析，并处理小 buffer 返回 `-EINVAL` 等限制。

### 20.3 行为限制

- URL logger 只有 `enable=1` 时才处理 host ACL。
- host ACL 的 redirect action 支持配置 `redirect_url` 并通过 HTTP 302 重定向。
- `natflow_conntrackinfo_ctl` 的 `kickall` 会清理 `init_net` 中除 fakeuser 和
  NATCAP peer 外的已确认 conntrack；未确认连接是否同时被标记 dying 取决于
  目标内核 cleanup API，命令不清理 expectation。
- `natflow_userinfo_ctl` 已支持 per-open residual buffer partial read；`natflow_userinfo_queue`、`natflow_urllogger_queue`、`natflow_dpi_queue` 对小 buffer 不返回 partial record，但可在一次 `read()` 中返回多条完整记录。
- vline 配置非事务、无冲突检测、运行 ifindex key 小于 64。
- fastnat 哈希表固定大小，冲突处理有限。
- `disabled` 默认值：path 默认为 1，user 默认为 1，URL store 默认为 0；模块加载后需要用户态显式开启相关能力。
- 用户认证默认跳转地址是 `10.10.10.10`，HTTPS redirect 端口默认 443 但开关默认关闭。
- QoS 速率小于 `HZ` 或未配置速率时 token 控制等价于放行。
- README 指出 4.10 之前内核若 ingress hook 缺少 `NF_STOLEN` 支持，需要补丁。

### 20.4 安全边界

- 除破坏性的 `natflow_conntrackinfo_ctl kickall` 显式检查 `init_net` 的
  `CAP_NET_ADMIN` 外，其他控制设备没有在代码内做能力检查，实际安全仍依赖
  设备节点权限和系统管理策略。
- 过长 auth rule/bypass ipset 名称会被截断，可能导致规则引用错误 ipset；部署时必须由用户态校验长度和精确名称。
- URL/host 解析不能作为强安全 WAF，只能作为流量审计/粗粒度访问控制。
- fast path 绕过大量慢路径检查，因此任何策略模块在未完成处理前必须设置对应 busy bit，例如 `NF_FF_USER_USE`、`NF_FF_L7_USE` 或 `NF_FF_DPI_USE`。

<a id="contracts"></a>

## 21. AI 可重建实现契约

若 AI 根据本文生成实现，必须满足以下 MUST/SHOULD 条款。

### 21.1 MUST：模块和接口

- MUST 生成一个 Linux 内核模块 `natflow`，而不是用户态代理。
- MUST 保留 `NATFLOW_VERSION`，默认当前版本为 `1.0.1`。
- MUST 提供本文列出的字符设备和命令。
- MUST 保留普通控制和队列 256 字节、DPI 控制 512 字节的含换行上限与短写语义。
- MUST 通过 netfilter hooks 接入 IPv4、IPv6 和 bridge 路径。
- MUST 通过 conntrack 扩展保存 `natflow_t`，并可从普通 conntrack 找回。
- MUST 使用 `NATCAP_MAGIC`/`nat_key_t` 兼容当前 NATCAP/NATflow 共享扩展布局。
- MUST 保留 fakeuser conntrack 模型，用户状态不得仅存在普通哈希表中。
- MUST 支持 ipset 名称测试，并保留“set 不存在时不同 wrapper 返回值不同”的语义。
- MUST 在策略模块占用连接时设置对应 busy bit，避免 fast path 提前转发。

### 21.2 MUST：fast path

- MUST 先通过慢路径学习双向 route，再建立 fastnat 节点。
- MUST 在 fast path 命中时校验 magic、tuple、协议、入口 ifindex 和超时。
- MUST 在 NAT 和 TTL 改写前对路由非 GSO 包检查缓存路径 MTU。超限时回退，桥接不套用该限制。
- MUST 保留每方向独立的失败重试资格、时间或字节阈值触发的采样，以及受限连接双向退出快表的行为。
- MUST 正确更新 IPv4 header checksum、TCP/UDP pseudo checksum、NAT 地址/端口、TTL/hop-limit。
- MUST 保留 UDP checksum 0 和 `CSUM_MANGLED_0` 的处理语义。
- MUST 支持 VLAN、PPPoE、桥转发和路由转发区分。
- MUST 将软件快表路径识别的 TCP FIN/RST 交给 conntrack。进入关闭处理时尝试撤销匹配节点，遗漏的节点允许自然老化。节点超时或触发软件采样时走依赖 conntrack 的路径。硬件 keepalive 按后端校验结果续期、补账或使节点失效。
- MUST 保留固定大小 fastnat 表和有限碰撞槽行为，除非明确重写数据结构并说明兼容差异。

### 21.3 MUST：认证和 QoS

- MUST 用 zone + ipset 匹配认证规则。
- MUST 支持 `auto` 和 `web` 两类认证。
- MUST 支持 HTTP 302、TCP RST、DNS/DHCP bypass、HTTPS DNAT 重定向。
- MUST 支持用户事件队列空读返回 0，并通过 `poll()` 等待可读。
- MUST 支持用户级 token ctrl 和 QoS 规则级 token ctrl。
- MUST 在 `tc_classid_mode` 开启且 `qos_id` 非零时写入方向标记并跳过本模块的令牌检查。

### 21.4 MUST：URL logger

- MUST 在 URL store 关闭时完全旁路。
- MUST 解析 HTTP GET/POST/HEAD 的 Host 和 URI。
- MUST 解析 TLS ClientHello SNI，并支持短时间跨包缓存。
- MUST 解析 UDP/443 上常见 QUIC v1 Initial 的 TLS ClientHello SNI。DPI 还对 UDP/7844 应用相同的解析逻辑。如果目标内核缺少所需 crypto 算法，必须明确降级为无 QUIC hostname 识别。
- MUST 合并时间窗口内重复 URL。默认忽略源端口，启用 `merge_by_sport` 后按记录的源端口区分，事件格式与老化时间不变。
- MUST 执行 host ACL 的 accept/drop 语义，并在 TCP 路径实现 reset/RST 语义。
- MUST 输出指定的版本化二进制 URL event 格式。
- MUST 保证等待更多 TLS/QUIC 数据时不会让 fast path 提前接管该连接，并在 PPPoE bridge 路径恢复 skb 状态后再返回。
- MUST 在 QUIC crypto 路径避免把栈缓冲直接传给 scatterlist/crypto API；当前实现使用 per-CPU ctx 中的 crypto scratch 缓冲以兼容 `CONFIG_VMAP_STACK` 并控制栈占用。
- MUST NOT 重新引入固定域名到全局 ipset 的隐式自动添加逻辑；所有 host 相关策略应通过 host ACL 和显式配置的 `host_acl_rule<id>_*` ipset 表达。

### 21.5 SHOULD：工程质量

- SHOULD 把会静默截断的用户输入改为显式长度校验，尤其 auth rule 和 bypass ipset 名称；若保持兼容，则必须保留当前截断语义。
- DONE `natflow_userinfo_ctl` 小 buffer read 已改为 per-open residual buffer partial read，与 `conntrackinfo_read()` 行为一致；三个 `natflow_*_queue` 已明确为 batch complete-record read，不做 partial record，除非先记录 ABI 变更决策。
- SHOULD 为 vline 配置提供事务/冲突检查，但若追求完全兼容，应保留当前非事务行为。
- SHOULD 避免继续复用 `net_device->flags` 高位和 `dev->name` 隐藏字节；若改动，必须提供兼容适配层。
- SHOULD 为 fastnat hash 冲突、URL parser、QoS CIDR、认证状态机、vline NOARP/ND 路径增加测试。
- SHOULD 评估是否需要支持非 DNS Host 值、IDNA U-label 转换或 IPv6 literal Host；这些都会改变现有行为或 ABI。

<a id="validation"></a>

## 22. 推荐验证清单

[测试指南](tests/README.md)列出宿主机检查、八组构建、DKMS 源码构建和隔离设备测试。下列项目用于选择覆盖范围，未自动运行的目标机检查需单独记录结果。

构建验证：

- `make EXTRA_CFLAGS="-DCONFIG_NATFLOW_PATH -DCONFIG_NATFLOW_URLLOGGER"`。
- `make -f Makefile.dkms src_install DKMS_DEST=<临时目录>` 后执行 `make -C <临时目录>`，验证打包源码能独立构建；不要求写入 `/usr/src` 或执行系统 DKMS 安装。
- 至少在目标内核上验证 `CONFIG_NF_NAT`、conntrack、ipset、bridge netfilter、ingress hook 能力。

接口验证：

- 验证普通控制与队列的 256 字节边界、DPI 控制的 512 字节边界、无换行写入、短写和错误后的完整重发。
- 分别核对配置回读、列表的同 fd 重读和队列的整条记录读取。
- 小 buffer 读取行为符合当前代码或明确变更。

数据面验证：

- IPv4 TCP/UDP NAT 双向流建立 fastnat。
- IPv6 TCP/UDP NAT66 或非 NAT flow。
- PPPoE、VLAN、bridge、route 转发。
- TCP FIN/RST 命中时撤销匹配的软件槽，漏清且停止刷新时按空闲时间老化。
- `update_magic` 后旧 fastnat 失效。
- URL logger 开启时首包/待解析流不会进入 fast path。

策略验证：

- zone 前缀规则和设备上下线。
- web auth HTTP 302、HTTPS DNAT、DNS/DHCP bypass、block/drop。
- QoS token 限速和 `tc_classid_mode`。
- host ACL accept/drop/reset，结合 ipset 过滤。
- vline/relay IPv4 ARP/DHCP 和 IPv6 ND/NOARP。
