# NATflow

Natflow is a Linux kernel module for IPv4/IPv6 forwarding, NAT, user authentication, QoS and traffic classification. It learns forwarding state from conntrack and can offload eligible flows on supported hardware.

Natflow 从 Linux 路由、桥接和 conntrack 学习双向转发信息。后续报文在入口命中软件快表且通过检查时，可直接完成 NAT、二层封装和发包。硬件卸载需要配套内核和驱动。

| 任务 | 从这里开始 |
| --- | --- |
| 编译、加载和启用 | [构建与安装](#build) · [快速启动](#start) · [硬件与驱动](#hardware) |
| 配置网络 | [主开关、接口组与 vline](#path) · [LAN/WAN 区域](#zone) · [连接快照和清表](#conntrack) |
| 管理用户 | [认证](#auth) · [状态与限速](#userinfo) · [用户事件和 OpenWrt hotplug](#userinfo-events) · [QoS](#qos) |
| 记录与分类 | [Host ACL](#hostacl) · [URL 和 SNI](#url) · [DPI](#dpi) · [X-WRT 应用识别](#dpi-xwrt) · [ipset 名称](#ipsets) |
| 对接和排错 | [读写协议](#control) · [接口索引](#interfaces) · [常见问题](#troubleshooting) |
| 开发和验收 | [实现规格](SYSTEM_DESIGN_SPEC.md) · [测试指南](tests/README.md) · [文档地图](docs/README.md) · [贡献入口](AGENTS.md) |

```mermaid
flowchart TD
    RX[入口报文] --> HW{硬件已接管}
    HW -->|是| TX[出口设备]
    HW -->|否| FF{软件快表命中且允许直发}
    FF -->|是| OUT[按需改写地址、端口和二层头]
    OUT --> TX
    FF -->|未命中、采样或回退| CT[连接跟踪和策略检查]
    CT -->|允许直接转发| OUT
    CT -->|需要协议栈| OS[原生路由、桥接或本机处理]
    CT -->|拒绝| DROP[丢弃]
    OS -.->|学习路径| FF
```

<a id="build"></a>

## 构建与安装

在仓库根目录运行以下命令。需要 C 编译器、GNU Make 和与目标内核匹配的已配置内核构建树。外部模块的依赖由目标内核提供，常用组合为软件转发、URL 记录和 Host ACL。

```sh
make EXTRA_CFLAGS="-DCONFIG_NATFLOW_PATH -DCONFIG_NATFLOW_URLLOGGER"
```

基础构建包含主控制、zone、用户、QoS 和 conntrack 接口。需要 DPI 时，在同一条命令中显式添加 `CONFIG_NATFLOW_DPI`。以下两种配置按需选择。

```sh
# 基础构建
make

# 同时启用 PATH、URLLOGGER 和 DPI
make EXTRA_CFLAGS="-DCONFIG_NATFLOW_PATH -DCONFIG_NATFLOW_URLLOGGER -DCONFIG_NATFLOW_DPI"
```

常用编译宏：

| 宏 | 作用 |
| --- | --- |
| `CONFIG_NATFLOW_PATH` | 启用 fast path、vline/relay、硬件 offload 相关控制。 |
| `CONFIG_NATFLOW_URLLOGGER` | 启用 URL logger、Host ACL 和 `/proc/sys/urllogger_store`。 |
| `CONFIG_NATFLOW_DPI` | 在主模块启用 DPI 控制、观测和结算接口，另生成识别库 `natflow_dpi_lib.ko`。默认关闭识别，加载库并写入 `enable=1` 后生效 |
| `NATFLOW_DPI_LIBRARY_VERSION` | 识别库发布版本，默认 19。可用 `EXTRA_CFLAGS=-DNATFLOW_DPI_LIBRARY_VERSION=42` 单独指定非零整数版本 |
| `NATFLOW_OFFLOAD_HWNAT_FAKE` + (`CONFIG_NET_MEDIATEK_SOC` 或 `CONFIG_NET_AIROHA`) | 使用内核补丁提供的 fake HWNAT ABI；Airoha 支持由 AN7563 PPE 驱动提供。 |
| `NATFLOW_OFFLOAD_MTK_HNAT_16K_4WAY` | 由 MT7987 SDK 的 995 内核补丁导出，选择 16384 项、4-way hash 和 14-bit 回注索引；无需包 Makefile 传入。 |
| `NATFLOW_OFFLOAD_MTK_HNAT_8K_4WAY` | 兼容旧 SDK 内核补丁，继续使用 8192 项、4-way hash 和 13-bit 回注索引。 |
| `CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH` | MTK 外部设备在禁用 WED 时用临时 VLAN 标签传递快表索引，会影响 bridge VLAN filter。 |
| `CONFIG_HWNAT_EXTDEV_DISABLED` | 禁用部分外部设备硬件 offload 分支。 |
| `NO_DEBUG=1` | 编译期关闭日志宏，可与 `EXTRA_CFLAGS` 同时使用。快表查询、改写和发包所在的 `natflow_fastnat.o` 使用 `-O2`，其余对象使用 `-Os`。 |

MT7987 的 16K 硬件转发需要内核 995 patch 与 natflow 一起更新并重新编译。
X-WRT 6.18 的 995 patch 和 natflow 均将 MT7987 纳入 16K、4-way 平台；
SDK 通过上表的内核宏明确表容量。内核 FOE 表、软件 hash、碰撞槽数和
回注标记必须一致，16K 使用 magic mask `0xc000`、hash mask `0x3fff`。

启用 `CONFIG_NATFLOW_URLLOGGER` 或 `CONFIG_NATFLOW_DPI` 时，目标内核的
`THREAD_SIZE` 必须至少为 8192 字节，否则构建会失败。L7、DPI 和 URL
consumer 数据面源文件同时把单函数栈帧限制为 512 字节；该限制不能替代对
入口到 consumer 的累计调用栈检查。

QUIC v1 SNI 解析依赖内核的 `hmac(sha256)`、`ecb(aes)` 和 `gcm(aes)`。
模块初始化时按算法实际需要的大小为每个 CPU 分配哈希描述符，Linux 4.15
等旧内核无需补定义 `HASH_MAX_DESCSIZE`。加密资源初始化失败时仅停用
QUIC 主机名解析。

示例：

```sh
make NO_DEBUG=1 EXTRA_CFLAGS="-DCONFIG_NATFLOW_PATH -DCONFIG_NATFLOW_URLLOGGER"
```

`tools/build-matrix.sh` 可验证八组编译配置，包含模拟禁用 `CONFIG_NETFILTER_INGRESS` 的调试构建。该脚本会清理构建目录。

为非当前运行内核构建时，主 `Makefile` 使用 `KERNELRELEASE` 选择内核目录：

```sh
make KERNELRELEASE=6.6.1 EXTRA_CFLAGS="-DCONFIG_NATFLOW_PATH -DCONFIG_NATFLOW_URLLOGGER"
```

从其他目录可用 `make -C /path/to/natflow` 构建，`make -j` 的并行设置会传给 Kbuild。

默认由 Kbuild 探测 ipset 分区锁和 Netfilter hook 数组。需要手动适配厂商内核时，
可在 `EXTRA_CFLAGS` 中分别指定 `NATFLOW_HAVE_IP_SET_REGION_LOCK` 和
`NATFLOW_NF_HOOKS_HAVE_FAMILY_ARRAYS`，取值为 `0` 或 `1`。
`-D宏名=值` 和 `-D 宏名=值` 均可，只有指定的宏会跳过探测。

DKMS 生成的 Makefile 默认启用 PATH 和 URLLOGGER。`src_install` 会复制源码并生成配置。下列安装与卸载命令按需分别运行，需要管理员权限。

```sh
make -f Makefile.dkms install
make -f Makefile.dkms uninstall
```

只验证 DKMS 源码打包及构建，可使用临时目录，无需安装模块：

```sh
natflow_dkms_test_dir=$(mktemp -d /tmp/natflow-dkms.XXXXXX)
make -f Makefile.dkms src_install DKMS_DEST="$natflow_dkms_test_dir"
make -C "$natflow_dkms_test_dir"
```

加载模块时内核日志会打印 `version=<NATFLOW_VERSION>` 和 major/minor。设备节点通常由内核 device/class 机制创建；如果系统没有自动创建设备节点，请根据 `dmesg` 中打印的 major/minor 手动处理。

启用 `CONFIG_NETFILTER_INGRESS` 时，path 设备 notifier 会在适用 netdev 的
`NETDEV_UP` 处理完成后，按 ethtool feature-set 语义关闭 GRO、GRO_FRAGLIST、
GSO 和全部 TSO 变体。更新只作用于设备 `hw_features` 中可配置的位，并由网络
核心和驱动应用；可使用 `ethtool -k <设备名>` 检查最终生效状态。

<details>
<summary>Linux 4.10 以前的 ingress 兼容补丁</summary>

旧内核若未正确处理 ingress hook 的 `NF_STOLEN`，请先核对目标树是否已经回移相关修复。以下差异供适配这类内核时参考。

```diff
diff --git a/include/linux/netfilter_ingress.h b/include/linux/netfilter_ingress.h
index 5fcd375ef175..b407128a35c0 100644
--- a/include/linux/netfilter_ingress.h
+++ b/include/linux/netfilter_ingress.h
@@ -17,11 +17,15 @@ static inline bool nf_hook_ingress_active(const struct sk_buff *skb)
 static inline int nf_hook_ingress(struct sk_buff *skb)
 {
        struct nf_hook_state state;
+       int ret;
 
        nf_hook_state_init(&state, &skb->dev->nf_hooks_ingress,
                           NF_NETDEV_INGRESS, INT_MIN, NFPROTO_NETDEV,
                           skb->dev, NULL, NULL, dev_net(skb->dev), NULL);
-       return nf_hook_slow(skb, &state);
+       ret = nf_hook_slow(skb, &state);
+       if (ret == 0)
+               return -1;
+       return ret;
 }
 
 static inline void nf_hook_ingress_init(struct net_device *dev)
diff --git a/net/netfilter/core.c b/net/netfilter/core.c
index f39276d1c2d7..905597547b08 100644
--- a/net/netfilter/core.c
+++ b/net/netfilter/core.c
@@ -320,6 +320,8 @@ next_hook:
                                goto next_hook;
                        kfree_skb(skb);
                }
+       } else if (verdict == NF_STOLEN) {
+               ret = 0;
        }
        rcu_read_unlock();
        return ret;
```

</details>

<a id="start"></a>

## 快速启动

先确认设备已有可用的路由、转发和防火墙配置。以下示例假设模块包含 PATH，LAN 接口为 `br-lan`，WAN 接口为 `pppoe-wan`。请替换为实际接口名。以下操作需要设备写权限，在已运行的系统上先读取现有配置。

```sh
# 已安装模块时加载。由固件自动加载的系统可跳过此步
modprobe natflow
cat /dev/natflow_ctl
cat /dev/natflow_zone_ctl

# 为已有接口设置区域并立即刷新匹配
echo 'lan_zone 1=br-lan' >/dev/natflow_zone_ctl
echo 'wan_zone 2=pppoe-wan' >/dev/natflow_zone_ctl
echo 'update_match' >/dev/natflow_zone_ctl

# 仅在主控制输出包含 hwnat 时，用下行选择纯软件转发
# echo 'hwnat=0' >/dev/natflow_ctl
echo 'disabled=0' >/dev/natflow_ctl
cat /dev/natflow_ctl
```

若只在本地编译了 `natflow.ko`，先加载目标内核依赖，再用 `insmod ./natflow.ko` 代替 `modprobe natflow`。检查主控制输出中独立的 `disabled=0` 配置行。它表示转发开关已打开，具体连接是否加速还取决于路径学习、策略和入口条件。

| 能力 | 模块初始化时 | 开启位置 |
| --- | --- | --- |
| 软件快速转发 | `disabled=1` | 向 `/dev/natflow_ctl` 写 `disabled=0` |
| 硬件卸载 | 编译了后端时 `hwnat=1`，仍受转发总开关限制 | [核实平台支持](#hardware)后向主控制写 `hwnat=1` |
| 用户认证 | `disabled=1` | 配好 [认证规则](#auth)后向 `/dev/natflow_user_ctl` 写 `disabled=0` |
| URL 记录与 Host ACL | `enable=0` | 向 `/proc/sys/urllogger_store/enable` 写 `1`。记录事件还需要 [reader](#url) |
| DPI 分类 | `enable=0` | 先加载 `natflow_dpi_lib.ko`，再向 `/dev/natflow_dpi_ctl` 写 `enable=1`。只观测分类计数时无需打开事件队列 |

**关闭快速转发**时向 `/dev/natflow_ctl` 写 `disabled=1`。该命令不清空 conntrack。两个 `disabled` 开关独立，固件启动脚本也可能覆盖初始值。

<a id="hardware"></a>

## 硬件卸载与驱动

构建 natflow 镜像时，通过构建配置排除 Netfilter flowoffload 模块。
natflow 固定使用 conntrack bit 15（内核的 `IPS_HW_OFFLOAD` 位）作为用户策略 bypass。
conntrack 因此也会把 bypass 软件流显示为 `HW_OFFLOAD`。在 SNAT 端口紧张时，
内核可能跳过本可回收的 TCP TIME_WAIT 端口。

<a id="qca"></a>

### Qualcomm PPE 控制面（配套内核 API v1/v2）

配套 qualcommax 内核提供 `linux/qca_ppe_natflow.h` 后，Kbuild 自动检测接口，
并在 PPE、`CONFIG_NATFLOW_PATH`、netfilter ingress 均启用时编译客户端。
支持 IPQ807x/IPQ60xx 同一 PPE 的两个原生有线端口间 IPv4 TCP/UDP 路由和
单侧 NAT。API v2 增加单层 802.1Q、PPPoE 和 VLAN 上拨号；API v1 内核仍只
接管无显式封装的连接，旧客户端也可继续使用 v1 提交接口。QinQ、802.1ad、
IPv6、纯桥接、conntrack zone、软件 token control 以及外部设备仍走软件路径。
此接口不改变 MTK/Airoha 的私有 netdev ABI。

PPE 使用有界异步队列处理双向连接，排队与真正 READY 分开，失败回滚两方向。
natflow 保留 conntrack 引用，验证双向软件槽位、各槽位发布代次、path generation
和当前策略；软件 hash 不等于 PPE 的硬件索引。驱动每秒轮询活动性和真实计数，
反馈 conntrack/fakeuser 统计及保活；bridge/VLAN 统计由 PPE 计入，避免重复。
仅 age 变化时只能估计活动性，不能补造 bytes/packets，实际计数能力需要实机核验。
VLAN/PPPoE 信息从实际收包学习，不保留 PPP socket 指针；每个方向带上独立
VID/SID 和 IP MTU。后端先准备双向入口分类及会话，再下发流，避免入方向先
建立时使用错误 VSI。硬件出口 MTU 同时受路径 IP MTU 和物理帧大小限制。
会话、MAC、VID 或 MTU 变化会使旧请求失效；PPP/VLAN 设备事件立即撤销现存
硬件项，待安装请求仍需通过客户端复核。重学时清除旧 VLAN 标记。

测试时通过 `/dev/natflow_ctl` 写入以换行结束的 `hwnat=1`、`disabled=0`。
`hwnat=0` 和 `disabled=1` 会先停止准入、
等待在途提交退出，再同步排空队列、表项及回调；模块卸载在释放软件表前执行同样清理。
改变软件路径代次、连接关闭、用户封禁或 token control 生效后，旧请求不再保活，
后端轮询会撤销硬件项。DKMS 源码包含异步客户端及两个后端的适配头。

设备启动、NAT 正确性、硬件统计和压力测试需在带配套内核与驱动的目标设备上验证。

<a id="zte"></a>

### ZTE ZX279133 NPPT（SR1010）

在 X-Wrt 的 ZTE 构建配置中分别选择 `kmod-natflow` 和
`kmod-zte-fnoffload`。NPPT 的硬件规则由 natflow 下发。
NPPT 客户端需要 `linux/zte_nppt_natflow.h` 的 v2 API、netfilter ingress
和 `CONFIG_NATFLOW_PATH`。natflow 加载时绑定已加载的 `fnoffload`，
后端缺席时走软件路径。手动加载时先加载 `fnoffload`，再加载 natflow，
并通过 `/dev/natflow_ctl` 设置 `disabled=0` 和 `hwnat=1`。

硬件转发覆盖已授权用户的有线 LAN ↔ WAN IPv4 TCP/UDP NAT。支持物理 WAN
直接拨 PPPoE，也可在直接挂载于物理 WAN 的 macvlan 上拨号，受 WAN 硬件接收 MAC
槽位限制。单层 802.1Q 支持添标签、剥标签和 VID 改写。PPPoE 叠加 VLAN、
QinQ、IPv6 和受 QoS 限速的路径由软件处理。两方向各用一个硬件计数槽，最多
512 条双向连接。包数和 IP 字节数会回填 conntrack 和用户统计，PPPoE 会话匹配时
也会补记逻辑 PPP 接口。更新用户策略或拨号重连会使旧硬件规则退出。
认证、用户、QoS 和 zone 的完整命令在校验通过后、应用变更前排空硬件规则。半行、空白、被拒绝的命令、`print_zone` 和数值未变的认证设置不会排空。硬件失效操作失败时，策略写入返回 `EIO`，旧策略继续生效，驱动重试删除。若一条命令分多次写入，遇到 `EIO` 后应重发完整命令。
`disabled=1` 或 `hwnat=0` 会停止新规则准入，并通过 `EIO` 报告未排空的规则。

在配套 X-Wrt 内核中，切换为 WAN 型的 RTL8372N 端口可作为第二 WAN，支持无标签
IPoE 和 PPPoE。端口角色由防火墙 WAN 区同步。第二 WAN 线路叠加用户 VLAN 时走软件路径。
natflow 对各端口组合使用同一套双向请求，由 ZTE 驱动根据实际端口和微码能力下表。
支持该能力的内核可在加载 `fnoffload` 时传入 `lan_lan_offload=1`，实验启用两
个 LAN 型端口间的无标签 IPv4 NAT。默认关闭，实机转发和统计仍待验证。两个 WAN
型端口间的连接由软件处理。

### MediaTek 与 Airoha

[X-Wrt](https://github.com/x-wrt/x-wrt) 配套内核通过私有接口支持硬件转发。表容量、回注索引和无线能力取决于目标内核的补丁与驱动。软件快表命中和硬件成功下发应分别观测。

| 平台或路径 | 适用条件 |
| --- | --- |
| MediaTek 有线 PPE | 包括 MT7621、MT7622、MT7981、MT7986 等配套平台。有线端口间流量可直接经 PPE 转发 |
| MediaTek 无线 | MT7622、MT7981、MT7986 等平台需配套 WED。普通外部设备路径包含 CPU，支持 WED 的路径可由 PPE 直接送往无线设备 |
| Airoha | AN7563 PPE 的 SRAM 哈希与 AN758x NPU 无线开关依赖不同的内核宏，见[构建规格](SYSTEM_DESIGN_SPEC.md#build) |

硬件控制和统计口径见[主控制设备](#path)。更多限制见[实现规格](SYSTEM_DESIGN_SPEC.md#offload)。

<a id="control"></a>

## 公共控制协议

### 命令如何生效

- 普通控制设备和队列每行最多 **256 字节**，`/dev/natflow_dpi_ctl` 最多 **512 字节**，都包含结尾的换行符。`echo` 默认加换行。达到上限仍没有换行时返回 `EINVAL`，丢弃该行。
- 每次 `open` 独立保存未完成的行，关闭时丢弃。`dup` 和 `fork` 共享同一份缓冲。一次 `write()` 至多执行一条命令，也可能只消费前导空白。正返回值表示已消费的字节数，继续写剩余部分。
- 命令执行报错后该行已丢弃。分批操作若返回 `EAGAIN`，在同一 fd 上重发完整命令。多条命令的重载由调用方串行，途中失败时前面的修改可能已生效。
- 普通控制设备可能忽略未知命令并返回已消费长度，写完请读回相关状态。DPI 控制设备和三个事件队列会对未知命令返回 `EINVAL`。队列只接受 `cache=N`，N 为十进制无符号整数。

### 读取时如何处理返回值

| 对象 | `read()` 返回 0 | 缓冲区和重试 |
| --- | --- | --- |
| 配置与状态 | 本次输出读完 | 重新打开可查看最新值。输出可能包含说明、计数等只读信息 |
| 用户和连接快照 | 本轮遍历完成 | 支持短读。返回 `EAGAIN` 时用同一个 fd 继续读。扫描期间连接仍可能变化 |
| 三个事件队列 | 暂无可读事件 | 保留 fd 并继续等待。一批可含多条完整记录，首条放不下时返回 `EINVAL` |

<a id="queues"></a>

### 如何持续读取事件

1. 每个队列各自只允许一个打开者，以 `O_RDWR` 打开。第二次打开会返回 `EBUSY`。打开时队列为空，默认不缓存。
2. 在同一个文件描述符上写入 `cache=N\n`，N 是要缓存的最大记录数。先开启缓存再产生测试流量。队列满时新事件会丢失。
3. 用 `poll()`、`select()` 或 `epoll` 等待可读，循环 `read()` 到返回 0 后继续等待。URL 队列需要[定时重查](#url)。按每条记录的 `version`、`header_len` 和 `record_len` 校验并解析整批数据。
4. 写入 `cache=0\n` 或关闭最后一个引用会清空未读事件并关闭缓存。因此单独用 `echo` 设置后再用 `cat` 打开无法持续采集。

| 队列 | 当前格式 | 读取程序 |
| --- | --- | --- |
| [用户事件](#userinfo-events) | v3，固定 102 字节 | [userinfo-reader.c](docs/examples/userinfo-reader.c) |
| [URL/SNI](#url) | v2，62 字节头加 host 和 URI | [urllogger-reader.c](docs/examples/urllogger-reader.c) |
| [DPI](#dpi) | v3，固定 78 字节 | [natflow-dpi-reader.c](tools/natflow-dpi-reader.c) |

<a id="interfaces"></a>

## 对外接口总览

| 接口 | 构建条件 | 用途 |
| --- | --- | --- |
| [`/dev/natflow_ctl`](#path) | 基础，转发命令依赖 PATH | 版本、日志、软件和硬件转发、接口组、vline/relay |
| [`/dev/natflow_zone_ctl`](#zone) | 基础 | LAN/WAN 区域配置和刷新 |
| [`/dev/natflow_user_ctl`](#auth) | 基础 | 认证规则、开关、portal 重定向和旁路名单 |
| [`/dev/natflow_userinfo_ctl`](#userinfo) | 基础 | 用户快照、认证状态、单用户限速、踢用户 |
| [`/dev/natflow_userinfo_queue`](#userinfo-events) | 基础 | 用户认证和来源变化事件 |
| [`/dev/natflow_qos_ctl`](#qos) | 基础 | 全局 QoS 规则、缓存延迟和 classid 模式 |
| [`/dev/natflow_conntrackinfo_ctl`](#conntrack) | 基础 | 连接快照、可选用户归属与 DPI 分类、连接清理 |
| [`/dev/hostacl_ctl`](#hostacl) | URLLOGGER | 主机访问规则和默认动作 |
| [`/dev/natflow_urllogger_queue`](#url) | URLLOGGER | URL、SNI 和 ACL 事件 |
| [`/proc/sys/urllogger_store/*`](#url) | URLLOGGER | URL 与 Host ACL 开关、合并窗口、队列条数 |
| [`/dev/natflow_dpi_ctl`](#dpi) | DPI | 分类开关、识别库状态、计数、事件清理、历史统计和[未知连接采样](#dpi-unknown) |
| [`/dev/natflow_dpi_catalog`](#dpi-library) | DPI | 只读应用目录，含当前主模块运行期间保留的旧 ID |
| [`/dev/natflow_dpi_history`](#dpi-history) | DPI，`history_available=1` | 按用户 IP 和应用累计已结算的连接数、包数和字节数 |
| [`/dev/natflow_dpi_unknown`](#dpi-unknown) | DPI，`unknown_available=1` | 最近摘链的大流量未知连接，采样默认关闭 |
| [`/dev/natflow_dpi_queue`](#dpi) | DPI | 应用和协议匹配事件 |

**同名命令的作用范围**

| 命令 | 写入设备 | 影响 |
| --- | --- | --- |
| `update_magic` | `/dev/natflow_ctl` | 作废已有转发路径，触发重新学习 |
| `update_magic` | `/dev/natflow_user_ctl` | 更新认证规则版本 |
| `kickall` | `/dev/natflow_userinfo_ctl` | 分批清理用户认证状态和统计 |
| `kickall` | `/dev/natflow_conntrackinfo_ctl` | 同步清理普通连接，影响现有 NAT 和转发 |

<a id="path"></a>

## `/dev/natflow_ctl`

读取：

```sh
cat /dev/natflow_ctl
```

常用命令：

| 命令 | 说明 |
| --- | --- |
| `debug=<num>` | 设置日志 bitmask：`1=error`、`2=warn`、`4=info`、`8=debug`、`16=fixme`、`32=debug_ratelimited`。 |
| `disabled=0/1` | 开启或关闭 fast path。模块加载后默认关闭。 |
| `hwnat=0/1` | 支持 HWNAT 的平台上开启或关闭硬件 offload。 |
| `hwnat_wed_disabled=0/1` | MTK WED 或配套 Airoha NPU 平台的无线硬件 offload 开关；0 允许各自支持的无线硬件路径，非零强制软件 extdev。 |
| `delay_pkts=<n>` | fastnat 建立前延迟若干包。 |
| `go_slowpath_if_no_qos=0/1` | 无 QoS 命中时是否走慢路径。 |
| `ifname_group_type=<n>` | 0 不过滤，1 仅允许双向路径都在组内的连接，2 排除双向路径都在组内的连接。 |
| `ifname_group_clear` | 清空接口组标记。 |
| `ifname_group_add=<ifname>` | 把接口加入接口组。 |
| `list_net_device` | 把当前 netdev 信息打印到内核日志。 |
| `update_magic` | 递增 path magic，使已有 fastnat 条目失效并重新学习。 |

Airoha NPU 的无线开关依赖内核导出 `NATFLOW_OFFLOAD_AIROHA_NPU` 和
`FLOW_OFFLOAD_PATH_WLAN_CHANGE`，并由配套 mt76 驱动维护无线生命周期。
写入值会布尔化，切换会推进 path magic；后端撤流失败时命令返回对应错误。
模块重载或原生接口启用后会重新同步开关状态。该开关不改变 NPU/WDMA
出口路径，也不补充该路径缺少的流量计数。

MTK WED 平台也将写入值布尔化并串行处理模式切换。仅在模式改变时推进
path magic，强制软件连接重学；旧硬件规则由后续 keepalive 撤销，不保证
控制命令返回时已同步清空。

普通无标签以太网的非 GSO 单包可在软件快表命中后直接重写 MAC 头并发送。
带 VLAN、需要添加 PPPoE 头或需要分段的报文仍由通用出口处理。两条软件路径都按添加链路层头前的长度记账，每个原始 skb 只记一次。

软件快表按方向累计流量，正反方向可以由不同 CPU 处理。每批计数由一个 CPU
负责，批次释放后其他 CPU 可以接手。批次内若同方向的包到达其他 CPU，
该包就走依赖 conntrack 的路径，不计入原批次。若该路径直接转发并绕过 VLAN 接口，
接口统计可能偏低。频繁换核还可能使快表累计的字节数达不到硬件卸载门槛。

持续流量约每 2 秒采样一次，单槽累计到 2 GiB 时提前采样。停发后，有待结算
流量的 CPU 会分批扫描快表。以上次采样或建表时间为起点，满 3 秒后扫到该槽
就尝试补账，恰好 8 秒仍可补账。超过 8 秒放弃该批流量。实际延迟受表大小和
调度影响，刚停发时读数可能偏低。

软件快表结算时按五元组临时查找连接。后台补账不会延长连接或用户的存活时间。
外部删除连接或连接提前超时后，查不到连接就丢弃未回写的增量。若旧快表项
仍有效或旧批次尚未结算就复用相同五元组，新连接可能沿用旧转发信息或收到
旧流量计数。需要查看连接累计量时，应在建连前启用
`net.netfilter.nf_conntrack_acct=1`。

硬件卸载要求双向快表项都有效。如果双向路由仍有效，单向流量触发卸载时
发现对端表项已老化或被替换，natflow 会尝试补建该方向，无需等待对端发包。

MTK PPE 回注到 CPU 时，接收端应已剥离 VLAN 头（RX VLAN stripping）。
启用 `CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH` 且 `hwnat_wed_disabled=1` 时，
外部设备方向的临时标签仅传递快表索引，natflow 清除后无标签发出。
该模式不支持外部设备出口携带业务 VLAN，有线端仍可使用业务 VLAN。
普通回注保留已有的业务标签，缺失时按出口表项补齐。

PPPoE 回注包缺少完整的会话头、PPP 协议字段或最小 IP 头时直接丢弃。
回注路径不额外校验 PPPoE 声明长度。
出口重建 PPPoE 后，流量分类器可以通过 skb 的网络头偏移读取会话头。

软件 fast path 和硬件 offload 的 keepalive 将 VLAN 接口流量按底层设备、
802.1Q/802.1ad 协议和 VID 匹配后回写；两种协议使用相同 VID 时分别记账。
仅匹配直接挂在该底层设备上的 VLAN 接口，接口不存在时跳过其统计。

启用 netfilter ingress 时，物理口对 PPPoE 慢路径报文执行连接跟踪，供桥接、
vline 透传和反向出口学习使用。本机拨号解封后，逻辑 PPP 口会再次跟踪。
入口判断与路径学习一致。设备须为 PPP 接口，并且带有 `IFF_PPPOE` 标志，
或在 IP 头前保留了 `PPP_IP` 或 `PPP_IPV6` 协议字段。

只有当前方向已学到 PPPoE 反向出口，且逻辑接口索引一致时，才从已确认连接
扣回 1 包和本包的 IP 字节数。纯桥接、vline 透传和快表直接发送不受影响。
此修正需要 conntrack 记账扩展，保留两次跟踪产生的协议状态和超时，不追溯
修正历史流量。验证请使用新连接。

多 WAN 可按连接分流。每条连接在 PPPoE 一侧的收发应使用同一逻辑接口，
且物理口应持续为该连接的入站慢路径报文记账。同一连接从 `ppp0` 发出、
从 `ppp1` 收回时可能多计。沿用原连接切换到其他 PPP 隧道且旧 PPPoE 路径
未失效时可能少计。学习信息缺失或并发清零也可能影响[计数精度](SYSTEM_DESIGN_SPEC.md#pppoe-收包与记账)。

启用 netfilter ingress 时，路由 PPPoE 的加速流量还会补记到实际逻辑 PPP
接口（如 `pppoe-wan`）的 RX/TX。接口由慢路径的 PPP 入口及 IP POST_ROUTING
出口学习，不按名字或 IP 地址猜测。补账时按已学到的 ifindex 重新查找当前
`init_net` PPP 接口；找不到、接口不可用或没有可写统计资源时只跳过该项，
不会阻塞软件或硬件 fast path。软件采样和后台补账都可更新有效的 PPP 接口，硬件按后端
keepalive 回写，Qualcomm 的 bridge/VLAN 统计开关不屏蔽这项 PPP 补账。仅补
绕过 PPP 层的流量，纯桥接 PPPoE 和仍经过逻辑 PPP 设备的转发不重复补记。
采样/慢快路径直接转发的当前包独立补账；若它已经过原生 PPP 接收，则跳过该
侧 RX，保留绕过 PPP 发送的 TX。

此功能不需要新增内核接口，但要求目标 PPP 驱动使用 `dev->tstats`（当前
6.18 支持）；旧内核将计数保存在 PPP 私有区、设备已失效或硬件未回传有效
计数时，无法补记对应增量。软件 bytes 为 IP 长度，硬件沿用后端回传的 bytes
口径，未确认硬件口径时无法统一剥除封装开销。路径失效或 PPP 重拨后，原接口
可能无法补账。硬件未上报的增量无法补齐。补账不更新 PPP 私有空闲时间。PPP 设备
映射不携带设备代次：同一 ifindex 被新 PPP 接口复用时，仍存活的连接可能把
后续补账记到该接口。范围为 `init_net`。连接扩展总长增加 8 字节；原有
rroute 偏移不变，PPP 字段位于 `app_id` 和 DPI 字段之前，`app_id` 与全部
DPI 字段整体后移，DPI 字段保持在结构末尾。模块升级后缺少新布局的旧连接
扩展会退出加速，待连接重建后使用新布局。

vline/relay：

```sh
echo 'vline_add=<src_ifname>,<dst_ifname>,<ipv4|ipv6|all>' >/dev/natflow_ctl
echo 'relay_add=<src_ifname>,<dst_ifname>,<ipv4|ipv6|all>' >/dev/natflow_ctl
echo 'vline_apply' >/dev/natflow_ctl
echo 'vline_clear' >/dev/natflow_ctl
```

使用限制：

- vline/relay 只在启用 `CONFIG_NETFILTER_INGRESS` 的 fast path 路径中生效。
- IPv6 plain vline 向 NOARP 设备转发时，可对 EUI-64 link-local 地址的合法 NS 模拟 NA 回复；普通请求回复请求方，DAD 请求回复 all-nodes multicast。
- 最多缓存 8 条配置。
- 接口名最长 15 个可见字符，不允许逗号。
- 两端设备必须在 `init_net` 中存在；桥场景应配置 bridge master，不要配置桥下挂端口。
- 实际 ingress 设备的 `ifindex` 必须小于 64。
- `family` 只能是 `ipv4`、`ipv6` 或 `all`。

### vline 使用案例：IPv6 虚拟桥接

参考 [X-WRT IPv6 虚拟桥接配置指南](https://github.com/x-wrt/x-wrt/wiki/IPv6-%E8%99%9A%E6%8B%9F%E6%A1%A5%E6%8E%A5%E9%85%8D%E7%BD%AE%E6%8C%87%E5%8D%97)，vline 可以用于 WAN 侧只能拿到 IPv6 /64、没有 IPv6-PD 的场景。典型情况包括 4G/5G 上网卡、光猫拨号后下挂路由器、二级路由等：WAN 设备本身有公网 IPv6，但 LAN 侧无法通过前缀委派给下游设备分配公网 IPv6。

示例拓扑：

```text
clients ---> br-lan (NATflow Router) usb0 ---> Internet
```

其中 `br-lan` 是 LAN bridge，`usb0` 是 WAN 侧网卡设备名。不同 4G/5G 模块或上联方式下，WAN 设备也可能叫 `eth1`、`wwan0` 等，应以系统实际 netdev 名称为准。

配置命令：

```sh
echo 'vline_clear' >/dev/natflow_ctl
echo 'vline_add=br-lan,usb0,ipv6' >/dev/natflow_ctl
echo 'vline_apply' >/dev/natflow_ctl
```

如果 WAN 设备是 `eth1`：

```sh
echo 'vline_clear' >/dev/natflow_ctl
echo 'vline_add=br-lan,eth1,ipv6' >/dev/natflow_ctl
echo 'vline_apply' >/dev/natflow_ctl
```

开机自动启用时，可把上述命令加入 `/etc/rc.local` 或系统等价的启动脚本。虚拟机环境或部分网卡驱动下，WAN 侧设备可能需要开启混杂模式后才能正常转发。

安全注意事项：

- 启用 IPv6 虚拟桥接后，下游设备的 IPv6 流量可能绕过路由器原有 IPv6 防火墙策略；部署前应确认上游、防火墙和终端侧的安全边界。
- `vline_add=br-lan,<wan-dev>,ipv6` 只处理 IPv6 虚拟桥接；IPv4 仍应按原 NAT/路由路径处理。
- `vline_apply` 前两端设备必须已存在；WAN 设备名变化时需要重新下发配置。

<a id="zone"></a>

## `/dev/natflow_zone_ctl`

读取：

```sh
cat /dev/natflow_zone_ctl
```

以下命令按需选用。`clean` 会清空区域配置。

```sh
echo 'lan_zone <id>=<if_name>' >/dev/natflow_zone_ctl
echo 'wan_zone <id>=<if_name>' >/dev/natflow_zone_ctl
echo 'update_match' >/dev/natflow_zone_ctl
echo 'print_zone' >/dev/natflow_zone_ctl
echo 'clean' >/dev/natflow_zone_ctl
```

说明：

- zone id 有效范围是 `0..126`。
- 同一个 zone id 只能属于一种类型；如果某个 id 已经用于 `lan_zone`，不能再用于 `wan_zone`，反之亦然。
- `<if_name>` 支持用 `+` 做前缀匹配，例如 `eth+`。
- `update_match` 会刷新当前所有 netdev 的 zone 标记。
- 当前实现中 `clean` 只清规则；为了让已有设备的缓存标记失效，清理后应执行一次 `update_match`。

<a id="auth"></a>

## `/dev/natflow_user_ctl`

读取：

```sh
cat /dev/natflow_user_ctl
```

命令：

| 命令 | 说明 |
| --- | --- |
| `disabled=0/1` | 开启或关闭用户认证/控制路径。 |
| `clean` | 清空 auth 规则和 bypass 名称。 |
| `update_magic` | 递增认证规则代际，使用户重新匹配规则。 |
| `dst_bypasslist_name=<ipset>` | 设置目的地址 bypass ipset；空值清除。 |
| `src_bypasslist_name=<ipset>` | 设置源地址 bypass ipset；空值清除。 |
| `auth id=<id>,szone=<zone>,type=<type>,sipgrp=<ipset>[,ipwhite=<ipset>][,macwhite=<ipset>]` | 添加认证规则。`type` 取 `web` 或 `auto`。 |
| `redirect_ip=<a.b.c.d>` | 设置 portal/redirect 目的 IPv4。 |
| `redirect_ip6=<ipv6_addr>` | 设置 portal/redirect 目的 IPv6。如果未设置（默认为 `::`），IPv6 重定向请求将回滚使用 `redirect_ip` 提供的 IPv4 地址作为目标。 |
| `no_flow_timeout=<seconds>` | 设置无流量用户超时。 |
| `https_redirect_en=0/1` | 开启或关闭 HTTPS redirect。 |
| `https_redirect_port=<port>` | 设置 HTTPS redirect 端口，合法范围 `0..65535`。 |
| `auth_open_weixin_reply=0/1` | 控制微信相关自动 portal 回复逻辑；仅检查长度完整、可读的 HTTP 请求，短 payload 不触发特殊回复。 |

认证规则限制：

- 最多 16 条 auth 规则。
- 认证规则、bypass 名单名称和 magic 按命令发布为只读快照，并发清空/追加不会读到半条规则；`clean`/追加不会自动更新 magic，仍由 `update_magic` 显式触发。
- `id` 是业务规则 ID；`szone` 匹配 `/dev/natflow_zone_ctl` 中的 LAN zone id。
- `type=auto` 命中后直接进入通过状态；`type=web` 命中后进入待认证状态。
- `sipgrp`、`ipwhite`、`macwhite` 都是 ipset 名称。

认证状态值：

| 名称 | 值 |
| --- | --- |
| `AUTH_NONE` | 0 |
| `AUTH_OK` | 1 |
| `AUTH_BYPASS` | 2 |
| `AUTH_REQ` | 3 |
| `AUTH_NOAUTH` | 4 |
| `AUTH_VIP` | 5 |
| `AUTH_BLOCK` | 6 |
| `AUTH_UNKNOWN` | 15 |

已加速连接在保活时发现用户进入 `AUTH_BLOCK`，会按该连接两个方向的地址族、协议、地址和端口查找快表，并使匹配项过期。

认证类型值：

| 名称 | 值 |
| --- | --- |
| `AUTH_TYPE_UNKNOWN` | 0 |
| `AUTH_TYPE_AUTO` | 1 |
| `AUTH_TYPE_WEB` | 2 |

<a id="userinfo"></a>

## `/dev/natflow_userinfo_ctl`

读取当前用户：

```sh
cat /dev/natflow_userinfo_ctl
```

输出格式：

```text
ip_or_ipv6,mac,auth_type,auth_status,rule_id,idle_time,rx_pkts:rx_bytes,tx_pkts:tx_bytes,rx_speed_pkts:rx_speed_bytes,tx_speed_pkts:tx_speed_bytes,ifname
```

按需选择单条命令。只处理一个用户时使用 `kick <ip_or_ipv6>`，`kickall` 会影响全部用户。

```sh
echo 'kickall' >/dev/natflow_userinfo_ctl
echo 'kick <ip_or_ipv6>' >/dev/natflow_userinfo_ctl
echo 'set-status <ip_or_ipv6> <status>' >/dev/natflow_userinfo_ctl
echo 'set-token-ctrl <ip_or_ipv6> <rxbytes> <txbytes>' >/dev/natflow_userinfo_ctl
```

说明：

- `idle_time` 是该 fakeuser 内部活动时间戳 `timestamp` 至今经过的秒数。来源学习沿用普通包 32 秒、新连接包 2 秒的节流；流量及加速回调的单纯保活使用更长的 64 秒间隔，`no_flow_timeout` 小于 128 秒时改为半个超时（最少一个 jiffy）。两者共用原有时间戳，不增加用户字段；较长的保活间隔为来源学习留下检查窗口，但不保证每次都有符合条件的报文进入学习流程。仅有保活回调时，页面最后活跃时间的更新粒度也相应变粗。
- 已建立的 IPv4/IPv6 长连接在慢路径 POST_ROUTING、软件快路径处理流量或收到有效的 `offload_keepalive` 回调时，会给关联的存活 fakeuser 续期，包括已设置 `USER_BYPASS` 的连接。有效的加速保活回调即使包数和字节数增量都为零，也会续期；既没有流量也没有保活回调时仍正常老化。已老化或正在销毁的用户不会由该逻辑重建，仍由新连接按原有流程创建。
- `ifname` 由 user 模块维护并依赖 path。普通 TCP/UDP 单播从当前连接 path 缓存中与包方向相反的 `rroute[!dir].outdev` 同步设备名：用户主动连接使用 original 方向，外网主动进入并已在 post hook 关联用户的连接使用 LAN 应答的 reply 方向；reply 分支仅在 fakeuser 地址与当前 reply 源地址一致时刷新已有用户来源，避免 LAN-to-LAN/hairpin 应答污染原用户，且不执行认证和重定向。字段为空时每个用户侧包都会先尝试补齐 ifname，不受普通活动 32 秒、新连接 2 秒节流限制。用户来源刷新在设备为 Ethernet 且 skb 已设置 MAC header 时记录真实源 MAC；`tun`、`ppp` 等 L3-only 入口没有可用 Ethernet 头时生成确定性的本地管理单播伪 MAC 并写入 `fud->macaddr`：IPv4 使用 `02:00:<IPv4 四字节>`，IPv6 使用地址四个 32 位分量的 xor 和固定 seed 的 jhash 派生 6 字节。对于 path 不建立 route 的广播、组播和 ICMP/ICMPv6，启用的 path 保持原有校验和早退顺序，仅在调用 user 专用入口前由局部包装器独立验证 IPv4 长度/checksum 或 IPv6 长度；入口接受 LAN zone 设备或其 bridge slave，使用同一真实/伪 MAC 规则校验已有 fakeuser，用户不存在时不创建，已有非零用户 MAC 不匹配时不更新 ifname，ifname 变化时发布 userinfo 事件。ARP 不经过该 IP 入口。path 未启用、未启用 NETDEV ingress 或没有可用入口信息时该字段可以为空。
- `kickall` 分批清理所有用户的认证状态和统计。遇到 `EAGAIN`，在同一个 fd 重发完整命令以继续扫描。列表读取与 `kickall` 各有自己的扫描进度。一次扫描完成后，下次同类操作从表头开始。
- `kick`、`set-status`、`set-token-ctrl` 找不到用户时返回 `-ENOENT`。
- `set-token-ctrl` 单位是 Bytes/s；rx 或 tx 非 0 时启用该用户 token control，两者都为 0 时关闭。
- 已加速的连接在下次有效保活时检查新增限速并退出双向快表。软件持续流量通常每 2 秒采样，单槽累计 2 GiB 时提前结算。取消用户限速后，仍命中 QoS 规则的连接继续执行规则，其余连接可重新建表。

<a id="userinfo-events"></a>

## `/dev/natflow_userinfo_queue`

认证状态或用户来源变化时可收到用户事件。按[事件读取流程](#queues)打开队列，读缓冲建议使用 102 字节的整数倍。要获取完整用户列表，请读[用户快照](#userinfo)。

固定头为：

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
	__u8 ifname[16];
} __packed;
```

字段说明：

- `version=3`，`header_len=record_len=102`。
- 除地址字节数组外，整数按内核本机端序输出；用户态 reader 与内核运行在同一机器时直接按结构体读取即可。
- `family` 是 `AF_INET` 或 `AF_INET6`；IPv4 地址放在 `ip[0..3]`，IPv6 地址使用完整 16 字节。
- `idle_time` 是该 fakeuser 内部活动时间戳至今经过的秒数。
- `ifname` 是以 NUL 结尾的用户侧三层入口设备名，更新规则与文本接口一致。
- 计数字段与 `/dev/natflow_userinfo_ctl` 文本输出一致；速度字段以 2 秒为一个窗口。为等待快表回写，读数取当前窗口之前的第二个窗口，该窗口没有流量时为 0。字节速率按 64 位累计值计算，超过 32 位输出上限时显示 4294967295 B/s，累计字节数不受该上限影响。

### OpenWrt userinfo hotplug 分发

以下约定来自 OpenWrt 配套软件包，相关用户态程序由软件包提供。`natflow-auth` 安装并启动 `natflow-userinfo-eventd`。它是
`/dev/natflow_userinfo_queue` 的唯一 reader：先用 `O_RDWR` 打开队列并设置
`cache=256`，再同步调用 `/sbin/hotplug-call userinfo`。其他功能应安装
`/etc/hotplug.d/userinfo/` 消费脚本，不得直接打开队列。

事件动作：

| `ACTION` | 触发时机 | consumer 约定 |
| --- | --- | --- |
| `start` | eventd 已打开队列并启用缓存 | 对当前在线用户做一次全量状态协调。 |
| `reload` | `natflow` UCI 变更或兼容 init reload | 重新读取配置并全量协调，不重启队列 reader。 |
| `update` | 收到一条 v3 内核事件 | 只处理 `IPADDR` 对应用户。 |
| `stop` | procd 已停止 eventd 并关闭队列 | 清理 consumer 持有的运行时状态。 |

#### consumer 环境变量

以下变量是 natflow 对 `/etc/hotplug.d/userinfo/` consumer 保证的接口。所有值
均以环境字符串传递。`start`、`reload`、`stop` 是不带用户信息的生命周期事件，
只设置 `ACTION` 和 `USERINFO_VERSION`；consumer 不得在这些动作中读取或沿用上次
`update` 的用户字段。

| 变量 | 可用动作 | 格式与语义 |
| --- | --- | --- |
| `ACTION` | 全部 | `start`、`reload`、`update` 或 `stop`。 |
| `USERINFO_VERSION` | 全部 | 当前固定为十进制字符串 `3`；consumer 应先检查其支持的版本。 |
| `FAMILY` | `update` | `ipv4` 或 `ipv6`。 |
| `IPADDR` | `update` | 用户 IPv4/IPv6 文本地址。consumer 应按地址解析，不应依赖 IPv6 压缩形式或字母大小写。 |
| `MACADDR` | `update` | 大写、冒号分隔的 6 字节 MAC，例如 `00:11:22:AA:BB:FF`。 |
| `IFNAME` | `update` | 用户侧三层入口接口名；尚未学习到接口时可以为空字符串。 |
| `DEVICE` | `update` | 与 `IFNAME` 完全相同，供沿用 OpenWrt hotplug 命名习惯的 consumer 使用。 |
| `AUTH_TYPE` | `update` | 十进制认证类型，取值见前文“认证类型值”。 |
| `AUTH_STATUS` | `update` | 十进制认证状态，取值见前文“认证状态值”。 |
| `AUTH_RULE_ID` | `update` | 十进制业务认证规则 ID；未关联规则时可以是 `255`（`INVALID_AUTH_RULE_ID`）。 |
| `IDLE_TIME` | `update` | 十进制非负整数，单位为秒，语义与 `/dev/natflow_userinfo_ctl` 相同。 |
| `RX_PACKETS` | `update` | 十进制累计用户下载包数。 |
| `RX_BYTES` | `update` | 十进制累计用户下载字节数。 |
| `TX_PACKETS` | `update` | 十进制累计用户上传包数。 |
| `TX_BYTES` | `update` | 十进制累计用户上传字节数。 |
| `RX_SPEED_PACKETS` | `update` | 十进制当前用户下载包速率，单位为 packets/s。 |
| `RX_SPEED_BYTES` | `update` | 十进制当前用户下载字节速率，单位为 Bytes/s。 |
| `TX_SPEED_PACKETS` | `update` | 十进制当前用户上传包速率，单位为 packets/s。 |
| `TX_SPEED_BYTES` | `update` | 十进制当前用户上传字节速率，单位为 Bytes/s。 |

累计计数来自 64 位内核字段，可能超过 Lua number 的精确整数范围。只需转发、
记录或比较大整数的 consumer 应保留原始十进制字符串，不要无条件调用
`tonumber()`。速度字段使用与文本输出相同的 2 秒采样窗口。

`/sbin/hotplug-call userinfo` 还会按 OpenWrt 热插拔框架设置以下通用环境：

| 变量 | 当前值与约束 |
| --- | --- |
| `HOTPLUG_TYPE` | 固定为 `userinfo`。 |
| `PATH` | 目标系统的标准可执行文件搜索路径。 |
| `LOGNAME`、`USER` | 固定为 `root`。 |
| `DEVICENAME` | 由 `DEVPATH` 派生；natflow userinfo 事件不提供 `DEVPATH`，因此不得用它代替 `IFNAME` 或 `DEVICE`。 |

除上述字段外，不应依赖 eventd 父进程的环境；eventd 使用自定义环境执行
`hotplug-call`。尤其不要假设 `HOME`、`PWD` 或其他服务环境变量存在。

#### consumer 执行约定

- `hotplug-call` 按文件名顺序在独立子 Shell 中 source 目录内的普通文件；脚本
  不要求 executable bit，但必须是可被 `/bin/sh` source 的内容。
- eventd 等待一次 `hotplug-call` 及其中全部 consumer 返回后才处理下一条
  `update`，因此同一 eventd 内的更新保持队列顺序。consumer 应有明确超时，
  不应在 hotplug 调用内常驻或执行无界阻塞操作。
- `reload` 由 procd/兼容 init 在 eventd 之外触发，可能与正在处理的 `update`
  并发。会修改共享运行时状态或执行跨多条控制命令的配置更新时，consumer 必须自行
  使用文件锁等机制串行全量与增量处理。
- 单个 consumer 非零退出不会阻止 `hotplug-call` 继续执行后续脚本；OpenWrt
  脚本也不汇总各 consumer 的退出状态，因此中间脚本失败不一定会传回 eventd。
  只有整个 `hotplug-call` 最终返回非零时 eventd 才记录 warning，随后仍继续读取
  和分发事件。需要强一致性的 consumer 应自行记录失败，并在下次 `reload` 时做
  全量协调。
- consumer 不得直接打开 `/dev/natflow_userinfo_queue`，否则会与 eventd 的唯一
  reader 契约冲突。

最小 consumer 示例：

```sh
#!/bin/sh

PROG=/usr/libexec/example-userinfo-consumer

[ -x "$PROG" ] || exit 0
[ "$USERINFO_VERSION" = "3" ] || exit 0

case "$ACTION" in
	start|reload)
		exec "$PROG" apply-all
		;;
	update)
		[ -n "$IPADDR" ] || exit 0
		exec "$PROG" apply "$FAMILY" "$IPADDR" "$MACADDR" "$IFNAME"
		;;
	stop)
		exec "$PROG" cleanup
		;;
esac

exit 0
```

simple QoS consumer 位于
`/etc/hotplug.d/userinfo/10-natflow-simple-qos`。它在 `start/reload` 时读取
一次 UCI 规则并扫描 `/dev/natflow_userinfo_ctl` 全量应用，在 `update` 时只
重算单个用户，在 `stop` 时清除当前在线用户的 token control。全量和增量
执行通过 `/var/lock/natflow-simple-qos.lock` 串行；用户未命中任何启用规则时
显式写入 `set-token-ctrl <ip> 0 0`，避免配置删除后残留旧限速。保留的
`/etc/init.d/natflow-simple-qos reload` 仅用于兼容现有 LuCI `ucitrack`，实际
全量协调仍通过 userinfo hotplug 执行。

`qos_simple` 可选 `mac` 字段用于按设备 MAC 匹配：

```uci
config qos_simple 'aabbccddeeff'
        option mac 'aa:bb:cc:dd:ee:ff'
        option user ''
        option rx_rate '131072'
        option tx_rate '65536'
        option disabled '0'
```

存在 `mac` 时，userinfo 事件的 MAC 必须匹配；如果同时存在 `user`，MAC 和 IP/CIDR
条件都必须匹配。没有 `mac` 的旧规则保持按 IP 的兼容行为。

[用户事件读取示例](docs/examples/userinfo-reader.c)在同一个文件描述符上设置 `cache=256`、等待可读并分批解析记录。编译后在有设备读写权限的终端运行。

```sh
cc -std=c11 -O2 -Wall -Wextra -Werror -o userinfo-reader docs/examples/userinfo-reader.c
./userinfo-reader
```

<a id="qos"></a>

## `/dev/natflow_qos_ctl`

读取：

```sh
cat /dev/natflow_qos_ctl
```

以下是独立命令。`clear` 清空组规则，`tc_classid_mode=1` 把命中组的包交给外部 tc 限速。

```sh
echo 'clear' >/dev/natflow_qos_ctl
echo 'tc_classid_mode=1' >/dev/natflow_qos_ctl
echo 'buffer_ms=100' >/dev/natflow_qos_ctl
echo 'add user=<user>,user_port=<user_port>,remote=<remote>,remote_port=<remote_port>,proto=<tcp|udp|>,rxbytes=<Bytes>,txbytes=<Bytes>' >/dev/natflow_qos_ctl
```

字段：

- `user`、`remote` 支持 IPv4、IPv4 CIDR、IPv6、IPv6 CIDR 或 ipset 名称。
- IP/CIDR 条件只匹配同地址族；例如 IPv6 `::/0` 不匹配 IPv4 流量。空字段仍表示通配。
- `user_port`、`remote_port` 支持端口号或 ipset 端口集合名；空字段表示任意。
- `proto` 支持 `tcp`、`udp` 或空字段。
- `rxbytes`、`txbytes` 单位是 Bytes/s。
- 最多 64 条规则。
- 规则、数量、classid mode 和速率按命令发布为只读快照；并发读写不访问半更新规则。`clear` 不复位令牌桶余额，已有连接仍使用原 `qos_id` 槽位；规则重载不是跨命令事务。

Linux 4.14 及以后默认启用 `buffer_ms=100`：规则级和 `set-token-ctrl`
用户级限速会按 payload 速率安排发送时间，短时突发先缓存，再定时放行。
`buffer_ms` 是预计排队时延上限，范围为 `1..1000` ms；写入 `0` 恢复原来的
令牌不足即丢包模式。更旧内核保留原模式，设置非零值返回 `EOPNOTSUPP`。
`tc_classid_mode=1` 命中的规则仍只设置 mark，交给外部 tc 排队。

构建时会检查目标内核的 `netns_nf.hooks_ipv4` 字段。已回移分协议族 hook
数组的 OpenWrt 4.14 可直接构建，原版 4.14 和 4.15 继续使用二维 hook 表。

缓存同时覆盖 IPv4/IPv6 的软件快路径及慢路径，包括 bridge/PPPoE；全模块
最多缓存 4096 个 skb，总内存预算 8 MiB（`skb->truesize` 加队列节点）。
超过预计时延、包数或内存上限以及分配失败时丢包。共享规则按统一发送时间
调度，不提供用户间的公平排队；同组慢用户可能增加其他用户的等待时间。
调度以 skb 为单位，GSO 包及其拆分出的分段仍可能成批发出，实际时延和
平滑程度受 softirq 调度与网卡影响。速率继续使用 `bytes/HZ` 精度；非零但
小于 `HZ` 的速率仍等效于不限速。

读取控制设备可查看 `buffer_ms`、`buffer_supported`、当前 `packets/memory`
及累计 `queued/released/dropped`。`released` 表示已交给发送路径或后续 hook，
不代表网卡成功发送；`dropped` 只统计缓存调度丢包。QoS 配置实际变化或
执行 `clear` 会丢弃尚在队列中的旧包并重置预约发送时间；不会重置旧模式
的 token 余额。用户级速率更新影响后续预约，已经缓存的包按原预约处理。
每个 CPU 独立排队，定时器固定在入队 CPU，缓存包在该 CPU 的 tasklet 中
继续快路径发送或慢路径 hook 处理。CPU 下线时丢弃其尚未发送的缓存并释放
引用，重新上线后可以继续入队。此约束覆盖 Natflow 的出队续发；后续 qdisc
或驱动仍可能调度到其他 CPU。同一条流若从多个 CPU 入队，会分别排队，
不保证跨 CPU 的实际发送顺序。模块卸载会停止所有 CPU 的定时器、出队并
释放缓存。

设备关闭前、关闭后或注销时，会使全模块已有 QoS 缓存失效，包括其他设备上的
缓存；旧包在各自入队 CPU 上分批丢弃，不等待原定发送时间。对应 CPU 清完
旧包前暂时拒绝新缓存。设备重新打开或迁入其他 network namespace 后也不会
续发这些旧包。已进入 Natflow 续发处理的包会在设备事件返回前完成；已经交给
后续 qdisc/驱动的包由其自身处理。快、慢路径均持有 bridge 元数据引用涉及的
设备，避免缓存期间底层物理设备或 fake rtable 所属 bridge 先被释放。

队列使用非 RT 内核的本地 BH 同步，全局包数和内存通过原子额度限制。
`packets/memory` 包括入队过程中已预占的额度，累计统计按 CPU 汇总；各字段
分别采样，不保证属于同一时刻。配置更新同步等待各在线 CPU 清理旧缓存
后才发布新配置。

示例：

```sh
echo 'add user=192.168.1.0/24,user_port=,remote=,remote_port=,proto=tcp,rxbytes=1310720,txbytes=655360' >/dev/natflow_qos_ctl
echo 'add user=2001:db8::/64,user_port=,remote=2001:4860:4860::8888,remote_port=443,proto=tcp,rxbytes=1310720,txbytes=655360' >/dev/natflow_qos_ctl
```

`tc_classid_mode=1` 且 `qos_id` 非零时，当前包跳过组和用户的令牌检查，直接设置 `skb->mark`，可配合 `tc filter fw` 使用。下载标记为 `2 × qos_id − 1`，上传为 `2 × qos_id`。例如第一条规则的下载标记为 1、上传为 2。只配置用户限速、未命中组规则的连接仍走用户限速。

<a id="hostacl"></a>

## `/dev/hostacl_ctl`

读取：

```sh
cat /dev/hostacl_ctl
```

按需选择命令。`clear` 会清空规则。`acl_action_default` 使用动作名称，`add acl` 中的 `<act>` 使用下表的数字。

```sh
echo 'clear' >/dev/hostacl_ctl
echo 'acl_action_default=accept' >/dev/hostacl_ctl
echo 'redirect_url=http://192.0.2.1/blocked.html' >/dev/hostacl_ctl
echo 'add acl=<id>,<act>,<host>' >/dev/hostacl_ctl
```

动作：

| `act` | 名称 | 行为 |
| --- | --- | --- |
| 0 | `accept` / record | 记录并放行。 |
| 1 | `drop` | 丢弃。 |
| 2 | `reset` | 对 TCP 尝试 reset。 |
| 3 | `redirect` | HTTP 请求（GET/POST）返回 302 重定向；HTTPS/QUIC 则退化为 TCP reset 或丢弃。 |

认证或 Host ACL 将原包转换为 TCP RST 时，会同步调整报文长度和校验和状态，
支持 PPPoE 封装；若无法准备可写报文或完成裁剪，则丢弃当前包。

说明：

- ACL 槽位范围是 `0..31`。
- 同一槽位可追加多个 host。
- 可选 ipset 过滤集合名：`host_acl_rule<id>_ipv4`、`host_acl_rule<id>_ipv6`、`host_acl_rule<id>_mac`。
- 筛选源地址时，当前地址族的 IP 集合和 MAC 集合任一命中即可继续匹配 host。两种集合均不存在时只匹配 host。
- Host ACL 依赖 URL logger 解析，排障时先开启 `/proc/sys/urllogger_store/enable`。
- URL logger、Host ACL 和 DPI 共用的 HTTP 解析器只在请求头中查找 `Host`。第一个空行之后的正文不提供主机名。
- Host ACL 使用解析出的最小 host 视图执行；即使 URL store 记录分配失败，也会尽量执行 ACL 动作，但不会生成对应 `/dev/natflow_urllogger_queue` 记录。

<a id="url"></a>

## URL logger

sysctl：

| 路径 | 默认值 | 说明 |
| --- | --- | --- |
| `/proc/sys/urllogger_store/enable` | 0 | 是否启用 URL logger/Host ACL 处理。 |
| `/proc/sys/urllogger_store/count` | 0 | 当前已缓存待读 URL 记录数，只读。 |
| `/proc/sys/urllogger_store/timestamp_freq` | 10 | 相同 URL 合并窗口，也是读出前的最小老化秒数。 |
| `/proc/sys/urllogger_store/merge_by_sport` | 0 | 默认合并时忽略源端口。非零时还要求记录的源端口相同。 |
| `/proc/sys/urllogger_store/tuple_type` | 0 | 记录 tuple 方向：0=`dir0-src dir0-dst`，1=`dir0-src dir1-src`，2=`dir1-dst dir1-src`。 |

开启流程：

```sh
# 1. 先启动并保持本节末尾的 urllogger-reader
# 2. 再启用 URL logger/Host ACL
echo 1 >/proc/sys/urllogger_store/enable
```

按[事件读取流程](#queues)采集。URL 在 `timestamp_freq` 窗口内合并，达到最小老化时间后才能读出。单纯时间到期不会主动唤醒等待中的线程。低流量时，使用无限期 `poll()` 可能一直等不到最后一条记录。示例每秒重新检查一次可读性。

一次读取可返回多条变长记录。逐条按 `record_len` 前进，不能用固定头大小做步长。

固定头为：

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

- `version=2`，`header_len=62`，`record_len` 是固定头加 payload 的总长度。
- 除地址字节数组外，整数按内核本机端序输出；用户态 reader 与内核运行在同一机器时直接按结构体读取即可。
- `family` 是 `AF_INET` 或 `AF_INET6`；IPv4 地址放在 `sip[0..3]`、`dip[0..3]`，IPv6 地址使用完整 16 字节。
- `timestamp` 是基于系统 uptime 的秒数，不是 Unix epoch。
- `method`：0=`NONE`，1=`GET`，2=`POST`，3=`HEAD`；非 HTTP 通常为 0。
- `source`：1=`HTTP`，2=`TLS/HTTPS SNI`，3=`QUIC`。
- `acl_idx=64` 表示未命中 ACL。
- `acl_action`：0=`record/accept`，1=`drop`，2=`reset`，3=`redirect`。
- payload 紧跟固定头，长度为 `record_len - header_len`，内容是 `host + uri`，不带结尾 `NUL`；`host_len` 给出 host 部分长度，剩余部分是 HTTP URI。TLS/QUIC 记录通常只有 host，没有 URI。

[URL 事件读取示例](docs/examples/urllogger-reader.c)在同一个文件描述符上设置 `cache=256`、等待可读并分批解析记录。编译后在有设备读写权限的终端运行。

```sh
cc -std=c11 -O2 -Wall -Wextra -Werror -o urllogger-reader docs/examples/urllogger-reader.c
./urllogger-reader
```

示例按字节转义 host 和 URI 中的控制字符、非 ASCII 字节和反斜杠。接入结构化日志时还应按目标格式编码。

<a id="dpi"></a>

## DPI 应用与协议分类

要查一条现有连接识别出了什么应用，可直接读取[带 DPI 字段的连接快照](#conntrack)。要订阅后续命中事件，使用 `/dev/natflow_dpi_queue`。

需要编译 `CONFIG_NATFLOW_DPI`。当前 DPI 默认关闭，支持 343 个固定应用和服务、DNS QNAME 查询意图统计和 26 个编译期固定原生协议状态机。当 `enable=1` 且 `library_loaded=1` 时，主模块把域名和有界报文交给识别库，不需要配置规则。HTTP Host、TLS SNI 或 QUIC v1 Initial SNI 命中静态域名时可以提交应用。钉钉、QQ、微信、爱奇艺、WhatsApp、Discord、Spotify、Zoom 和格力智能家居也支持载荷特征识别。部分[热门游戏](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#games-v18)可通过对局或登录报文识别。TCP/993 和 TCP/995 上的双向 TLS 握手可分别用于推断 IMAPS 和 POP3S 服务。连接只保留首个提交成功的 `app_id`，事件同时携带对应的 `category_id`。

`/proc/sys/urllogger_store/enable=0` 仍只表示 URL logger 事件和 Host ACL 不执行。URL、DPI domain 和 DPI packet 的 L7 终态分别记录在 `natflow_t.status` 中。DPI domain 未命中时，DPI packet 仍可继续识别。DPI packet 命中或结束等待时，DPI domain 也随之结束。若 URL Logger 已启用，URL 和 Host ACL 仍可继续等待正向 Host/SNI。所有活跃消费者完成后，L7 清除 `NF_FF_L7_USE` 并设置 `IPS_NATFLOW_L7_HANDLED`，后续包跳过 L7。快转发仍需满足其他准入条件。

完整 L7 pipeline 继续只运行在 IPv4/IPv6/bridge `FORWARD`。DPI 另有
IPv4/IPv6 `LOCAL_IN` DNS-only 入口，用于发往本机 dnsmasq/unbound 的
original-direction TCP/UDP DNS query；它不运行 URL logger、Host ACL、HTTP、
TLS、QUIC 或其他协议机器。QUIC 候选端口和其他依赖逻辑端口的 DPI 状态机统一使用
conntrack original tuple 的 client/server port，因此 DNAT/REDIRECT 把当前
报文目的端口从 53 改到本机其他端口后仍可识别，事件也继续输出 original
tuple。TCP SYN、ACK 等零 payload 包不会提前终态，LOCAL_OUT 应答当前不
进入该入口。

写入 `enable=0` 不扫描连接表。关闭期间，等待识别的连接在下一包经过 L7 时结束 DPI 等待，显示为 `dpi_state=unknown`、`dpi_end=aborted`。已有 `app_id` 保留。URL Logger 和 Host ACL 仍可独立等待，全部完成后才解除 L7 对快转发的限制。重新启用 DPI 不会重启已结束的识别。单独执行 `events_clear` 不终止等待。

原生协议识别需要等待后续报文时，连接会设置 `NF_FF_DPI_USE`。`app_id` 是唯一分类结果。等待期间的状态和并发约束见[固定 DPI 状态机设计](DPI_HARDCODED_STATE_MACHINE_DESIGN.md)。

- `FORWARD` 中 DPI packet 只在连接最早的 8 个带载荷包内等待，每个方向最多检查 4 包。一侧用完 4 包后，该侧后续载荷仍占用连接的等待预算。第 8 包仍可在有余额的方向命中，未命中则结束等待。没有按秒计的识别超时。
- 转发 DNS 的请求和应答也遵守方向预算。一个方向用完后，该方向停止协议解析和检查计数，另一方向仍可提供 DNS 证据。本机 DNS 使用单独的 `LOCAL_IN` 处理流程。
- `net.netfilter.nf_conntrack_acct` 控制新连接是否分配 accounting 扩展。有该扩展且 DPI packet 仍在处理时，双向总包数超过 256 会结束 packet 等待。第 256 包仍可等待，第 257 包触发兜底。若 URL 和 Host ACL 仍需正向数据，快转发会继续等待。空载荷包不消耗 8 包预算。缺少扩展且载荷包不足时，未命中的连接仍可能等到连接结束。

reply 方向只进入 DPI packet consumer；URL logger、Host ACL、HTTP/TLS/QUIC host 和 DNS QNAME domain 仍只处理 original。DNS reply 必须通过 response header 和第一问结构校验，其他原生协议机器也必须匹配 payload 证据，端口不会直接产生分类。

TLS 和 QUIC 的跨包解析缓存按 CPU 保存，按地址族、连接地址和端口区分，QUIC 还区分版本和 DCID。如果获取 SNI 需要拼接多个包，而这些包由不同 CPU 处理，解析器可能无法取得前一段，域名规则也就没有机会匹配。

QUIC v1 Initial 中的 CRYPTO 帧可以乱序到达。例如先收到偏移 1200 开始的后段，随后收到前 1200 字节，解析器会把两段合并后再查找 SNI。相同机制也适用于一个 Initial 内的多帧。DPI、URL 记录和 Host ACL 共用解析结果。缺口一直存在时，只解析从偏移 0 开始的连续数据。

每个 CPU 有 64 个 QUIC 缓存槽，保存后 4 秒超时。每条流最多暂存 8 个互不相连的后段，末尾距连续前缀不超过 4 KiB，整条 CRYPTO 数据上限仍为 32 KiB。超过乱序窗口或区间数限制时跳过该后段。重传的重叠字节必须一致，冲突时停止本次域名解析。

TCP 只有 DPI packet consumer 时，为 App HTTP 输入最多 pull 512 字节；通用原生协议 parser 仍只检查其中前 96 字节。TCP SYN/ACK/keepalive 等零负载包只进入 app/transport/conntrack 包数的轻量生命周期检查，不运行 payload parser，也不增加 `packet_inspect_*`。普通 UDP 默认最多读取 96 字节。为识别爱奇艺 `PPStream`，121 至 299 字节的 UDP 载荷会完整读取。内核内建 CRC32 时，微信通话登记校验还需完整读取 97 至 120 字节的载荷。DNS 候选沿用独立上限。URL 或 DPI domain host consumer 激活时，HTTP/TLS producer 会先将完整 payload 拉取为线性数据；失败时跳过本包 host 解析，DPI packet consumer 仍可使用已准备的有界前缀。

当前 DPI 仍是 audit-only：不执行 drop/reset/QoS，不覆盖 Host ACL、认证或 conntrack drop 结果；未命中、禁用、无对应 parser 或无法创建 natflow session 时 fail-open。L7 shared hook 在解析前会统一调用 `natflow_session_in()` 确保 URL/DPI 共享同一个 `natflow_t.status` 终态存储；若 confirmed、内存或布局限制导致 session 不存在，则跳过本次 L7 解析，不输出无状态 DPI match event，也不写入 `app_id`。protocol-only 命中要求 `app_id=0`，用于避免每包重复事件。

<a id="dpi-library"></a>

### 单独更新识别库

**从旧版首次迁移时需要同时升级主模块、识别库和采集工具。** 之后更新域名、报文特征或兼容的状态机，可以只发布 `natflow_dpi_lib.ko`。`natflow.ko` 持有连接结果、统计、队列和历史表，换库保留这些数据和 DPI 开关。旧版单模块没有识别库注册入口。

本地首次加载时，先按[构建说明](#build)启用 DPI 并加载内核依赖。使用同一轮构建的两个文件。

```sh
insmod ./natflow.ko
insmod ./natflow_dpi_lib.ko
grep -E '^(enable|library_|state_version|catalog_)' /dev/natflow_dpi_ctl
head /dev/natflow_dpi_catalog
```

保留目标主模块的 `Module.symvers`。以后单独构建识别库时使用与该主模块匹配的内核构建树、架构和工具链。在原构建目录可省略 `NATFLOW_CORE_SYMVERS`。

```sh
make dpi-lib NATFLOW_CORE_SYMVERS=/path/to/core/Module.symvers
modinfo .dpi-lib/natflow_dpi_lib.ko
```

输出位于 `.dpi-lib/`，主模块和原符号表保持不变。启用 `CONFIG_MODULE_STRIPPED` 的 X-WRT 内核可能省略 `modinfo` 的版本和描述字段。加载随附 v19 库后，应在 `/dev/natflow_dpi_ctl` 看到 `library_version=19`、`catalog_revision=17` 和 `catalog_apps=369`。

**从 v8 至 v18 升级到 v19 的内核识别规则只需更换匹配目标内核的 `natflow_dpi_lib.ko`。** 库接口和连接状态版本均为 1。更换后用新建连接检查分类，已结束检测的连接保留原结果。要在快照中看到 [Telegram 地址段提示](#dpi-hint)，还需更新用户态工具 `natflow-dpi-usage`。

域名匹配索引随 `natflow_dpi_lib.ko` 更新。应用 ID 到类别的查询索引由 `natflow.ko` 在识别库注册时构建。旧主模块可继续使用兼容的识别库，启用这项类别查询优化需要更新主模块。

**从 v8 之前的版本升级时请区分识别库和主模块。** 只换库就能在原有 HTTP、TLS、UDP/443 和 DNS 查询入口使用新域名。要在 UDP/7844 上识别 QUIC，需同时更新 `natflow.ko`。请先更新路由器上的 `natflow-dpi-usage` 和管理端的 `natflow-dpi-unknown.py`。旧版 `natflow-dpi-usage --raw` 如果只接受 UDP/443 的 `dpi_quic`，遇到带该字段的 UDP/7844 未知连接就会报 `Protocol error`，导致整次导出失败。升级后用新建连接验证。

目标内核需支持卸载模块。准备好上一个可用的库，并按目标系统的模块签名要求处理新文件。X-WRT 使用[配套服务](#dpi-xwrt)。其他系统可按下面的顺序替换运行中的库，示例假设当前目录保留旧库。

```sh
rmmod natflow_dpi_lib && {
    insmod ./.dpi-lib/natflow_dpi_lib.ko || insmod ./natflow_dpi_lib.ko
}
grep -E '^(enable|library_|state_version|catalog_)' /dev/natflow_dpi_ctl
```

手动加载只影响本次运行。确认 `library_loaded=1` 且版本正确后再更新开机加载的文件。换库有短暂空窗，期间不做新识别。已经命中的连接保持原结果。正在等待的连接若在空窗期来包，会结束 DPI 等待，已有 URL 或 Host ACL 工作继续执行。没有在空窗期来包的连接可按兼容状态继续。已结束识别或已进入快转发的连接不会被重新扫描。

| 控制口字段 | 解释 |
| --- | --- |
| `enable`、`library_loaded` | 配置开关和当前是否有识别库。两者都为 1 才会分类 |
| `library_version` | 当前库的发布版本，缺库时为 0 |
| `library_abi`、`state_version` | 主模块要求的回调接口和连接状态编码版本。任一不匹配会拒绝注册 |
| `library_generation` | 当前主模块每次成功注册或注销库都加 1。失败的注册不会改变它 |
| `catalog_revision`、`catalog_apps` | 最近成功加载的目录修订号和当前库条目数。缺库时条目数为 0 |
| `catalog_entries` | 当前主模块保留的 ID 总数。回滚后可多于当前库的条目数 |

`/dev/natflow_dpi_catalog` 每次打开固定一份只读快照，每行形如 `app_id=4097 category_id=11 name=YOUTUBE`。主模块保留旧 ID 的名称和类别以解释连接和历史，最多 4096 项。已有 ID 不能改名、换类别或复用。首次加载库前目录为空。卸载主模块才释放目录。

### 启用和观测

```sh
echo 'enable=1' >/dev/natflow_dpi_ctl
cat /dev/natflow_dpi_ctl
```

| 写入 `/dev/natflow_dpi_ctl` | 作用 |
| --- | --- |
| `enable=1` 或 `enable` | 启用内置分类器 |
| `enable=0` 或 `disable` | 停止后续分类 |
| `events_clear` | 清空排队事件和分类计数，恢复原开关状态。保留连接结算计数 `ct_final_*` |
| `history_enable=1` 或 `history_enable=0` | 启用或暂停[用户应用历史统计](#dpi-history)，默认暂停 |
| `history_capacity=N` | 设置最多保存的不同记录数，默认 4096 |
| `history_clear` | 清空历史记录和溢出统计，保留分类统计和全局结算计数 |

### 结果和统计

- `events_clear` 会临时暂停 DPI producer、等待在途 Netfilter hook 退出，再清空 `/dev/natflow_dpi_queue` 中已排队事件并把全部 match、event、domain、packet、context 和 `proto_*` shadow counters 归零，最后恢复原 enable 状态；固定 catalog revision 不变。复位窗口内经过的包不做 DPI，命令返回后旧 producer 不会再写入新统计，但持续流量可能立即产生新的计数和事件。
- `rules_begin`、`domain ...`、`proto ...`、`rules_commit`、`rules_abort` 和 `rules_clear` 已全部删除，写入返回 `-EINVAL`。
- Host/SNI 会转小写、去掉末尾点，并校验 DNS label；HTTP Host 中的端口由 URL logger normalize 时剥离。静态 matcher 固定使用 exact 优先、suffix 长度降序和 label-boundary 语义。
- `kind=suffix` 同时匹配完全相同的 host 和带点边界的子域名，例如规则 `example.net` 可匹配 `example.net` 与 `www.example.net`。
- 固定 protocol app ID 为：DNS=1、SSH=2、WireGuard=3、STUN=4、TURN=5、BitTorrent=6、FTP=7、SMTP=8、POP3=9、IMAP=10、SIP=11、RTSP=12、MQTT=13、RESP=14、MySQL=15、PostgreSQL=16、RDP=17、SMB=18、NTP=19、SNMP=20、RADIUS=21、TFTP=22、LDAP=23、NFS=24、SOCKS=25、CoAP=26。已发布 ID 不改号或复用。
- 目录修订号为 17，共 369 项。原有应用和类别编号保持不变。完整的[应用 ID 表](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#app-catalog)列出了各组编号。支持动态目录的 `natflow-dpi-usage` 换库后可直接读取新名称。仅有内置表的旧工具遇到新 ID 仍能输出数值，`app_name` 为 `null`。
- 修订号 4 加入 ChatGPT（`0x6001`，人工智能类别 15），只接受 `chatgpt.com` 及其子域。识别库 v4 将 `api.openai.com` 单列为 OpenAI API（`0x6010`）。查询 `chatgpt.com` 时，命中的 QNAME 只增加 `dns_app_intents`，连接仍归为 DNS。
- 修订号 5 加入 28 个应用和服务，涵盖 Apple 推送、iCloud、Google Play、Windows 更新、Teams、Outlook、DeepSeek、Gemini、支付宝、百度搜索等。新增类别为云服务（16）、软件分发（17）、协作（18）、支付（19）和搜索（20）。例如，`natflow-dpi-usage --app 0x7007 --json` 可查看已归入 Windows 更新的流量。
- 识别库版本 2 增加两个精确主机名。`clients4.google.com` 计入 Google 通用服务，`publicassets.cdn-apple.com` 计入 Apple 通用服务。只归属所访问的服务端点，不能据此推断发起请求的具体客户端。应用 ID 和目录修订号不变。
- 识别库版本 3 对应目录修订号 6，新增 48 个应用、141 条域名规则和游戏类别（21）。例如，`natflow-dpi-usage --app 0x1007 --json` 查看哔哩哔哩，`--app 0x3001` 查看 Steam。游戏平台按服务端点归类，无法据此确定玩家正在运行哪款游戏。
- 识别库版本 4 对应目录修订号 7，新增 44 个应用和服务、137 条域名规则。新增应用包括芒果 TV、米哈游、美团、千问、OneDrive、腾讯文档、Docker Hub 和 X-WRT 服务等。`natflow-dpi-usage --app 0x6010 --json` 可单独查看 OpenAI API 的流量。迅雷、IDM 等只统计访问已登记服务端点的连接，无法凭域名识别这些工具从第三方下载的文件流量。
- `docs.qq.com` 归入腾讯文档，`weixin.qq.com`、`wx.qq.com`、`mp.weixin.qq.com` 归入微信，`grok.x.com` 归入 Grok。五个主机均为精确匹配，例如 `child.docs.qq.com` 仍归入 QQ。
- 识别库版本 5 沿用目录修订号 7，增加 14 个精确主机名。`my.microsoftpersonalcontent.com` 计入 OneDrive（`0x7018`），`dns.weixin.qq.com.cn` 计入微信。微软诊断、Google 账号及浏览器服务、Apple 证书状态查询等端点分别计入各厂商的通用服务。命中表示访问了相应服务，无法据此判断发起请求的客户端。普通 DNS 查询仍计入 DNS。
- 识别库版本 6 将 `avatars.githubusercontent.com`、`viewscreen.githubusercontent.com` 和 `collector.github.com` 精确归入 GitHub（`0x700d`）。`copilot-proxy.githubusercontent.com` 仍归入 GitHub Copilot（`0x6008`）。未登记的 `githubusercontent.com` 子域保持未命中。
- 识别库版本 7 增加 [QQ 和微信 TCP 特征](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#im-v7)。QQ 可凭 SSO 业务帧或心跳命中，微信可凭 MMTLS 握手、数据记录或带有相应握手的 HTTP 短连接命中。无需配置服务器 IP。单独的端口、心跳字符串或 URL 路径都不足以分类。
- 微信新增 10 个精确主机名，包括 `szextshort.weixin.qq.com` 和 `cube.weixinbridge.com`。例如前者从 QQ 改归微信，`other.weixin.qq.com` 仍按父域归入 QQ。
- [识别库版本 8](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v8) 新增 Google 相册（`GOOGLE_PHOTOS`，`0x702d`）和 Cloudflare Tunnel（`CLOUDFLARE_TUNNEL`，`0x702e`）。`photos.googleapis.com` 等 7 个专用端点归入相册。`ap2.googleusercontent.com`、`www.gstatic.com` 和 `optimizationguide-pa.googleapis.com` 归入 Google 通用服务。
- Cloudflare Tunnel 精确匹配 `quic.cftunnel.com`、`h2.cftunnel.com` 和 `cftunnel.com`。UDP/7844 只触发 DPI 检查 QUIC v1 Initial 中可见的 SNI。端口和 IP 不能单独确定应用。TCP/7844 复用原有 TLS 解析。UDP/7844 不生成 URL 日志，也不执行 Host ACL。
- [识别库版本 9](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v9) 参考 nDPI 增加 48 个应用和服务，包含 AnyDesk、TeamViewer、Tailscale、Syncthing、Windows 推送、小米服务、GeForce NOW、DuckDuckGo 等。Proton 邮件、网盘和 VPN 分别计数。访问远程桌面或隧道服务的域名只能说明连接访问了该服务，无法确认会话已经建立。
- GitHub Actions（`0x7039`）和 GitHub Packages（`0x703a`）独立统计。下载发布附件的 `release-assets.githubusercontent.com` 归入 GitHub，`updates.cdn-apple.com` 归入 Apple 软件更新。
- [识别库版本 10](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v10) 新增 24 个应用和服务，覆盖滴滴、腾讯通用服务、联想、Intel 驱动助手、Ubuntu 联网检测、Siri 与听写、Apple 私有云计算、Dota 2、GoToMeeting、Waze 等。另为 Google、Microsoft、搜狗、iCloud、Twitch、LINE 和 Claude 补充域名。
- 腾讯通用资源和遥测端点归入 `TENCENT_SERVICES`，无法区分访问它们的 QQ、微信或其他客户端。`a.nel.cloudflare.com` 归入网络错误报告（`CLOUDFLARE_NEL`），与 Apple 私有云计算（`APPLE_PCC`）、WARP 和 Tunnel 分开统计。
- [识别库版本 11](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v11) 新增 93 个应用和服务，补充 27 个既有应用。包括高德、百度地图、微信支付、银联、12306、大众点评、得物、酷狗、喜马拉雅、小宇宙、汽水音乐、豆瓣、虎扑等。Zoom 新增 `zoom.com` 和 `www.zoom.com`。
- [识别库版本 19](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#wechat-v19) 为微信新增 42 个精确主机名，覆盖朋友圈媒体、视频号等服务。`wwfile.work.weixin.qq.com` 归入企业微信。内核配置 `CONFIG_CRC32=y` 时，还可识别微信通话的 UDP 中继登记。用 `natflow-dpi-usage --app 0x2002 --json` 查看微信，`0x2022` 查看企业微信。统计按服务归类，无法据此区分通话、浏览或上传等操作。
- [识别库版本 18](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#games-v18) 新增 16 款游戏（`0x3020` 至 `0x302f`，类别 21）。用 `natflow-dpi-usage --app 0x3023 --json` 查看原神。王者荣耀、原神、英雄联盟手游、穿越火线、QQ 飞车和欢乐斗地主有报文特征。网易通用握手计入网易游戏，无法细分到具体游戏。
- 和平精英、三角洲行动、星穹铁道等 10 款当前依赖专属域名，访问官网也可能命中。仅连接对局 IP 或复用共享服务时，无法据此识别具体游戏。和平精英和 PUBG Mobile 分开统计。
- [识别库版本 17](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#apps-v17) 新增今日头条、番茄小说、红果短剧、剪映和微信输入法，增加资讯阅读（22）和工具（23）两个类别。用 `natflow-dpi-usage --app 0xa001 --json` 查看今日头条。
- 腾讯视频、QQ 音乐和微信视频号的部分服务原来会命中 `qq.com`，现在分别计入腾讯视频、QQ 音乐和微信。域名命中说明连接访问了应用服务，网页、内嵌组件和原生客户端都可能使用这些服务。共享接口仍有识别盲区。
- [识别库版本 16](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v16) 将 `gvt1.com` 及其子域归为 Google 下载（`0x707a`）。仅凭下载主机无法区分 Google Play、Chrome 等具体客户端。`cl4-cn.apple.com` 归入 Apple 服务。
- 企业微信（`0x2022`）、华泰证券及涨乐财富通（`0x8008`）只匹配登记的主机名。支付宝静态资源（`0x707b`）单独计入基础设施。加载图片等资源不计入支付宝应用流量。
- [识别库版本 15](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v15) 将 `lenovomm.cn`、`lenovomm.com` 及其子域归入联想服务（`0x7044`），将 `cmbchina.com`、`cmbimg.com` 及其子域归入招商银行（`0x8007`）。用 `natflow-dpi-usage --app 0x8007 --json` 查看银行服务流量。访问资源域名无法证明发生了交易。
- Intel 通用服务（`0x7077`）、vivo 浏览器服务（`0x7078`）和 OpenAI 软件下载（`0x7079`）按完整主机名独立统计。Intel 驱动助手、vivo 应用商店、OpenAI API 和 ChatGPT 保留原有分类。
- [识别库版本 14](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v14) 将 `storage.googleapis.com` 单列为 Google Cloud Storage（`GOOGLE_CLOUD_STORAGE`，`0x7075`），将 `ai-remote.tenda.com.cn` 归入腾达服务（`TENDA_SERVICES`，`0x7076`）。Apple 和 vivo 通用服务各补一条精确规则。可用 `natflow-dpi-usage --app 0x7075 --json` 核对云存储流量。服务名称无法确定发起请求的具体客户端。
- [识别库版本 13](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v13) 为 vivo 增加 25 个精确主机名。`smartsms.vivo.com.cn`、`vnote.vivo.com.cn` 等 24 个归入 vivo 服务（`VIVO_SERVICES`，`0x7049`），`appstoreort-stsdk.vivo.com.cn` 归入 vivo 应用商店（`VIVO_APP_STORE`，`0x704a`）。两个分类只表示访问了相应服务，无法判断前台应用。未登记的同级域名和子域不自动匹配。
- [识别库版本 12](DPI_HARDCODED_STATE_MACHINE_DESIGN.md#service-v12) 支持 MQTT 3.1、3.1.1 和 5.0 的 CONNECT。格力智能家居（`GREE_SMART_HOME`，`0x7074`，物联网）可由精确域名、TCP/1812 的发现请求或 TCP/1882 上符合格力特征的 MQTT 3.1 CONNECT 命中。用 `natflow-dpi-usage --app 0x7074 --json` 查看。普通 MQTT 仍归入协议 13。单独的 DNS 查询只计访问意图，不能凭端口判断厂商或设备型号。
- Foxmail（`FOXMAIL`，`0x201e`）仅匹配已登记的官网和服务主机名，例如 `datacollect.foxmail.com.cn`。QQ 邮箱沿用 `QQ_MAIL`，腾讯企业邮箱独立为 `TENCENT_EXMAIL`（`0x2020`）。邮箱服务名称不能确定使用了哪个收信客户端。
- `imap.qq.com`、`imap.exmail.qq.com` 和 `imap.mail.me.com` 分别计入 QQ 邮箱、腾讯企业邮箱和 iCloud 邮件。未命中具体应用时，识别库要求在同一连接上依次看到原方向 ClientHello 和回复方向 ServerHello。两者都通过记录和扩展边界检查后，TCP/993 计入 `IMAPS`（`0x2021`），TCP/995 计入 `POP3S`（`0x201f`）。
- 这两项均为加密收信服务推断。其他使用相同端口的 TLS 服务也可能命中。只有单向握手的未知连接仍可获得[用户态提示](#dpi-hint)，不会仅凭端口计入应用排行。用 `natflow-dpi-usage --app 0x2021 --json` 查看已归入 IMAPS 的流量。
- 用 `natflow-dpi-usage --app 0x4005 --json` 查看京东。原 `JD` 编号覆盖已登记的商城、客户端接口和图片资源。京东物流、支付、金融分别使用 `JD_LOGISTICS`、`JD_PAY`、`JD_FINANCE`。京东云和未登记的京东子域保持未知。
- 多款手机应用会访问同一 SDK。AppsFlyer、Adjust、Vungle、Firebase 等按服务独立统计。命中地图、支付或统计服务只能说明连接访问了该端点，无法确定调用方或交易结果。
- 静态域名表有 785 条精确规则和 546 条后缀规则。精确命中的 `mask.icloud.com` 归入 iCloud 专用代理，`p12-contacts.icloud.com` 归入 iCloud。`v.qq.com` 和 Meta 具体子域先于 `qq.com`、`facebook.com` 父域。共享服务只登记完整主机名，例如 `play.googleapis.com` 归为 Google Play，未登记的 `googleapis.com` 主机不会因此命中。
- `y.qq.com` 和 `mail.qq.com` 分别优先归入 QQ 音乐和 QQ 邮箱，`pan.baidu.com` 归入百度网盘。`github.io` 和 `gitlab.io` 上的用户站点保持未命中。
- `GOOGLE_AI_CODE`（`0x6009`）汇总 Google AI 编程服务的共用端点。Apple 软件更新和 iCloud 邮件单独计数。Google 公共 DNS、Cloudflare DNS 只表明访问了对应服务，无法从域名区分网页浏览和加密查询。
- 应用名表示连接访问的服务。浏览器、系统组件和多个客户端都可能访问同一个服务。Apple 推送等共享连接的流量只归入推送服务，无法据此判断是哪款客户端发起了通知。
- 识别库只从 TCP 原方向的 HTTP 请求读取 Host。单包最多检查 512 字节、32 个请求头，要求头部完整且只有一个 `Host`，字段名大小写不敏感。优先采用 Host 命中的应用。未命中时，微信短连接还会检查 POST 路径和正文开头的 MMTLS 记录。其他协议仍可使用回包识别。这里不做 TCP 流重组、分块解码、解压或跨包正文拼接。
- FORWARD 和本机 LOCAL_IN 都按连接原始目的端口 TCP/UDP 53 选择 DNS 候选，支持 DNAT/REDIRECT。标准查询通过报头和第一问结构校验后即可识别为 DNS，包括根域和 `_sip._tcp.example.com` 等服务查询。仅当查询名符合主机名规则时才查应用域名表，命中只增加 `dns_app_intents`。压缩指针最多跳转 16 次，拒绝环、越界和展开后超长名称。转发应答只提供协议证据，本机应答不挂 LOCAL_OUT。
- 端口只用于选择有界解析候选和 payload pull budget，不直接写入 `app_id`；当前只有 TCP/UDP 53 会触发 DNS 候选解析，TCP 22 和 UDP 51820 不再作为 SSH/WireGuard 的独立分类证据。
- 有界 payload 机器：TCP 任一方向的 SSH banner 识别 `SSH-<version>-` identification string；WireGuard、STUN/TURN 和 BitTorrent 机器也在任一方向匹配直接 payload 证据。uTP 会校验 version/type、最多 4 段的有界 extension chain；为避免与 WireGuard type 1 重叠，DATA packet 的 connection ID 为 0 时不分类。DPI 启用后执行全部内置机器，但每包仍只运行当前 L4、方向和 discovery machine-class mask 允许且预算未耗尽的 parser。
- B 级原生协议机器仍为 audit-only：除原有文本、数据库和 Microsoft 协议外，NTP、SNMP、RADIUS、LDAP 和 CoAP 使用任一端点端口加结构/长度证据；TFTP RRQ/WRQ 需要端点 69，严格 OACK 支持动态 TID；NFS 使用 RPC record/program/version，不限制端口。强结构 network/NFS parser 先于 WireGuard/uTP，避免合法 RPC 或基础协议被较弱的 uTP 头抢先分类。BER length 拒绝 indefinite、超过 4 字节、非最短编码和越界。SOCKS4/5 必须先看到 original negotiation，再由 reply 的固定应答终态，claimed 后只运行 SOCKS machine。RDP 仍要求 original request 与 reply confirm 两个事实汇合。新增协议复用现有 TEXT/BINARY machine class，不扩大 context。
- nDPI payload App 机器在任一方向识别：钉钉 TCP 固定前缀、QQ/OICQ UDP、爱奇艺 UDP `PPStream`、Discord UDP magic、Spotify TCP/双端 57621 UDP、Zoom 任一端点 8801..8810 的 UDP SFU 前缀；WhatsApp TCP 的新前缀可在同一方向的既有 4 包预算内连续匹配，首段至少需要 2 个匹配字节才认领 machine，旧前缀单包终态。它们不新增 detector 表，也不扩大 `natflow_t` 的 8 字节 context。
- `cat /dev/natflow_dpi_ctl` 中，`matches`/`matches_*` 统计全部分类终态，不依赖 queue reader；`events`/`events_*` 只统计成功入队，`events_suppressed` 表示没有 reader 或 `cache=0`，`events_lost` 表示分配失败或队列已满。稳定采样区间内应满足 `matches = events + events_suppressed + events_lost`；新的并发 producer 在 match 计数和最终入队结果之间仍允许短暂不一致，`events_clear` 返回后不会混入复位前 producer 的延迟结果。
- `domain_lookups` 统计共享域名分类入口的查找。`domain_matches` 在尝试提交应用前计数，即使该连接已有其他 `app_id` 也可能增加。DPI packet 内的 HTTP Host 查表不经过这两个计数器。
- `dns_app_intents` 统计参与域名分类且命中静态应用域名的 QNAME。DNS 连接完成分类后，复用该连接的后续查询不会逐条计数。`packet_inspect_original/reply` 按进入 App/协议解析的包计数，每包最多增加一次。`packet_match_original/reply` 记录直接 App/协议证据方向。
- `context_armed` 和各 `context_cleared_*` 记录 bounded context 的累计状态转换。`context_cleared_acct_limit` 表示 acct 双向包数首次超过 256 时清除了活跃 context，`events_clear` 会把它复位。`context_aborted` 表示 L7 强制终态清理。连接自然销毁时不更新这些计数，因此不能相减推导当前活跃 context 数。`proto_no_session` 和 `proto_app_exists` 解释原生协议机器未产生新分类结果的原因。固定映射不存在 `proto_no_rule`。

可运行 `tools/natflow-dpi-ctl-smoke.sh` 验证 enable、catalog、`events_clear`、[连接结算状态](#ct-final)、未知命令以及全部已删除规则命令。脚本会清空事件和分类统计并临时切换 enable，退出时恢复原 enable 状态。

按[事件读取流程](#queues)先开启 `/dev/natflow_dpi_queue` 的缓存，再启用 DPI 或产生测试流量。未开启缓存时的匹配只增加匹配和抑制计数，不会补发。v3 记录包含固定分类结果、连接原始方向的地址和端口，以及实际证据方向。

固定头为：

```c
struct natflow_dpi_event_hdr {
	__u16 version;
	__u16 header_len;
	__u16 record_len;
	__u16 family;
	__u64 timestamp;
	__u8 l4proto;
	__u8 tuple_dir;
	__u8 evidence_dir;
	__u8 reserved;
	__u16 reason;
	__u16 sport;
	__u16 dport;
	__u8 sip[16];
	__u8 dip[16];
	__u32 generation;
	__u32 app_id;
	__u32 category_id;
	__u32 rule_id;
	__u32 flags;
} __packed;
```

当前 match event 字段含义：

- `version=3`，`header_len=record_len=sizeof(struct natflow_dpi_event_hdr)=78`。
- `reason=6` 表示 rule matched。
- `generation` 为目录修订号，当前为 12。事件格式仍为 v3。
- 所有事件的 `app_id` 和 `category_id` 来自静态 metadata，`rule_id=0`。
- `category_id=0` 预留。
- `flags` 当前记录事件来源：1..24 保持原有 HTTP、TLS、QUIC、DNS 至 iQIYI 编号；25=`NTP`，26=`SNMP`，27=`RADIUS`，28=`TFTP`，29=`LDAP`，30=`NFS`，31=`SOCKS`，32=`CoAP`，33=`WhatsApp`，34=`Discord`，35=`Spotify`，36=`Zoom`。QQ 的 TCP 和 UDP 特征都使用 23。微信 MMTLS 和通话中继登记、格力报文、POP3S 和 IMAPS 双向握手均使用 37=`payload`，分别由 `app_id` 8194、28788、8223 和 8225 区分。游戏报文也使用 37，英雄联盟手游的双向握手在回复方向确认。域名命中仍使用 HTTP、TLS 或 QUIC 来源。
- `timestamp` 是基于系统 uptime 的秒数，不是 Unix epoch，与 URL logger 事件语义一致。
- `family` 是 original tuple 的 L3 family，当前为 `AF_INET` 或 `AF_INET6`；`l4proto` 是 original tuple 的 L4 protocol；`tuple_dir=0` 表示 tuple 固定取 `IP_CT_DIR_ORIGINAL`。
- `evidence_dir=0/1` 分别表示命中证据来自 `IP_CT_DIR_ORIGINAL/IP_CT_DIR_REPLY`；domain host event 固定为 original，protocol-only event 记录实际命中 packet 的方向。`reserved` 当前必须忽略。
- `sport` 和 `dport` 是 original tuple 的源/目的端口，按主机字节序输出；非端口型协议为 0。
- `sip` 和 `dip` 是 original tuple 的源/目的地址字节数组；IPv4 使用前 4 字节，IPv6 使用完整 16 字节。

C 读者样例：

仓库提供可直接编译的维护版本 `tools/natflow-dpi-reader.c`，支持指定设备、cache 上限和读取条数：

```sh
cc -std=c11 -O2 -Wall -Wextra -Werror \
	-o natflow-dpi-reader tools/natflow-dpi-reader.c
./natflow-dpi-reader -c 256
```

`tools/natflow-dpi-queue-smoke.c` 用于真机 ABI 冒烟。默认模式不等待流量，验证单 reader、不可 seek、小 buffer、空队列 poll/read、未知命令、cache 开关和关闭后重开清理；`-w` 模式还要求在超时前收到至少一条匹配事件并严格校验当前 v3 固定头：

```sh
cc -std=c11 -O2 -Wall -Wextra -Werror \
	-o natflow-dpi-queue-smoke tools/natflow-dpi-queue-smoke.c
./natflow-dpi-queue-smoke
./natflow-dpi-queue-smoke -c 256 -w 10000
```

queue smoke 打开设备时会按 ABI 清空残留事件并独占 reader；不要与生产 reader 同时运行。`-w` 模式运行前应启用 DPI，并在等待窗口内生成内置分类器可识别的流量。

[DPI 测试说明](tests/dpi/README.md)包含双栈语料、直连和 REDIRECT 到本机的 DNS、包数边界、队列压力与并发读取的运行方法。网络测试会修改转发、防火墙和 DPI 状态并清空历史计数，请在隔离环境运行。仅检查样本格式可用 `tests/dpi/run-corpus.sh --check tests/dpi/cases/*.cases`。

事件解析请直接参考 [DPI reader](tools/natflow-dpi-reader.c) 和 [共享事件头](tools/natflow-dpi-event.h)。工具与内核头变动时应一起检查布局和字节序。

<a id="ct-final"></a>

### 连接摘链时的流量统计

要查看参与过 DPI 的连接在结束时累计了多少上行和下行流量，读取全局结算计数。

```sh
grep '^ct_final' /dev/natflow_dpi_ctl
```

X-WRT 在 `target/linux/generic/` 下的 `hack-6.18/` 和 `hack-7.3/` 提供
`999-Z-0400-netfilter-conntrack-unlink-callback.patch`。使用补丁后的内核头文件
编译带 `CONFIG_NATFLOW_DPI` 的模块，并在相应内核上加载。结算需要 `nf_ct_unlink_api` v1。
未打补丁或只提供旧 `nf_ct_final_api` 的内核仍可构建和使用 natflow，转发、DPI 分类、
事件和连接快照均可独立工作。用户态继续读取 `ct_final` 和 `ct_final_*`。

| `ct_final` | 含义 |
| --- | --- |
| `unsupported` | 构建时缺少接口，或运行时找不到兼容的接口 |
| `busy` | 唯一的回调已被占用，本次加载跳过结算 |
| `ready` | 回调已注册，下面的计数才会出现 |

开启[用户识别](#auth)和 DPI，先设 `net.netfilter.nf_conntrack_acct=1` 再建立新连接。
仅处理默认网络命名空间中有 DPI 状态的 TCP/UDP 业务连接。用户地址匹配哪个方向的
源地址，哪个方向就算上传。例如外部发起的 DNAT 连接，内网用户的回包算上传。

| 计数 | 含义 |
| --- | --- |
| `ct_final_matched`、`ct_final_unknown`、`ct_final_pending` | 成功结算的连接数，依次为已识别、检测结束未命中、摘链时仍在检测 |
| `ct_final_upload_packets`、`ct_final_upload_bytes` | 以上三类连接的上传包数和字节数 |
| `ct_final_download_packets`、`ct_final_download_bytes` | 以上三类连接的下载包数和字节数 |
| `ct_final_no_user`、`ct_final_bad_direction`、`ct_final_no_acct` | 跳过的连接数，按顺序只记首个原因。依次为缺少关联用户、用户地址未唯一匹配一侧、缺少计数扩展 |

内核从 conntrack 哈希表移除连接的两个方向后，natflow 立即读取双向计数并结算一次，
包括识别前已经记入该连接的流量。其他引用无需先释放。回调采样后才计入的在途包和
软硬件回写量不再补录，已被外部清零的流量无法恢复。`untracked` 不参与结算。

连接超时与内核摘链之间可能相隔一段时间。普通[连接快照](#conntrack)会跳过已超时的连接。历史开启时，新版[汇总工具](#dpi-aggregate)会把已超时但仍挂在哈希表上的业务连接计入待结算流量。内核摘链后由历史表接续。

关闭 DPI 后，已有分类状态的连接仍可结算。`events_clear` 和单独重载识别库均保留这些统计，重新加载 `natflow.ko` 后
从零累计。各字段独立读取，并发结算时可能短暂不一致。

<a id="dpi-history"></a>

### 按用户 IP 和应用查询历史流量

历史表只统计**启用期间摘链**的连接。查看长连接当前的流量，请用[连接快照](#conntrack)。
要统计每个用户或全网的应用流量，可在[用户态合并两张表](#dpi-aggregate)。
先按[连接结算说明](#ct-final)配置用户识别、DPI 和 accounting，再确认设备可用。

```sh
grep -E '^(ct_final=|history_)' /dev/natflow_dpi_ctl
```

当 `ct_final=ready` 且 `history_available=1` 时可以启用。历史命令要求初始网络命名空间的
`CAP_NET_ADMIN`。缺少内核接口、回调被占用或历史设备注册失败时，`history_available=0`，
历史命令返回 `EOPNOTSUPP`，不影响其他功能。

```sh
echo history_enable=1 >/dev/natflow_dpi_ctl
cat /dev/natflow_dpi_history
```

每行是一种地址族、用户 IP、应用 ID 和分类状态的累计值。例如同一地址的 512 条 STUN 连接合并为一行。

```text
ip=198.18.0.2 app_id=4 state=matched connections=512 upload_bytes=2482176 download_bytes=1744896 upload_packets=51712 download_packets=36352
```

- 同一个 IP 被不同设备复用时，流量也会合并。IPv4 和 IPv6 分开。`app_id=0` 的 `unknown` 与 `pending` 分开。`untracked` 和结算时跳过的连接不入表。
- 按摘链回调采样时的计数累计。启用或清空之前已建立、之后才摘链的连接可能带入此前的流量。暂停期间完成摘链结算的连接在恢复后不会补录。
- 只读设备支持多读者和短读。读取不清除数据。并发写入时各行可能取自不同时间。扫描期间换表可能返回 `ESTALE`，此时丢弃本轮结果并重新打开设备读取。
- `events_clear`、关闭 DPI、清除用户或读取历史均不会删除已有记录。历史仅保存在内存中，卸载模块或重启后丢失。

**暂停、清空和调整容量**

`history_enable=0` 暂停累计，原表仍可查询。再次启用可继续累加。启用期间写 `history_clear` 会换成空表并继续统计，短暂需要两份表的内存。分配失败返回 `ENOMEM`，原表保留。暂停期间清空会释放表内存。

容量允许 64 到 32768 之间的 2 的幂。每条记录 64 字节，默认 4096 条记录约占 256 KiB，另需桶索引和锁。首次启用时分配。已分配时修改容量返回 `EBUSY`。下例**会删除已有历史**，仅在需要调整容量时执行。

```sh
echo history_enable=0 >/dev/natflow_dpi_ctl
echo history_clear >/dev/natflow_dpi_ctl
echo history_capacity=8192 >/dev/natflow_dpi_ctl
echo history_enable=1 >/dev/natflow_dpi_ctl
```

**核对统计**

| `/dev/natflow_dpi_ctl` 字段 | 含义 |
| --- | --- |
| `history_enable`、`history_allocated` | 是否正在累计、是否保留已分配的表 |
| `history_capacity`、`history_entries` | 记录上限、已占用记录数 |
| `history_generation` | 首次分配和每次清空时递增，暂停和恢复同一张表时不变 |
| `history_insert_failed` | 记录池或单条冲突链已满，无法新增明细的连接次数。重复失败也计数 |
| `history_chain_full` | 上述失败中因同一桶已有 16 条不同记录而失败的次数 |
| `history_overflow_upload_packets`、`history_overflow_upload_bytes` | 未进入明细的上传包数和字节数 |
| `history_overflow_download_packets`、`history_overflow_download_bytes` | 未进入明细的下载包数和字节数 |

表满后继续更新已有记录，不主动淘汰。连续启用且未清空时，等流量静止再比较同一区间的增量。各方向的明细合计加溢出量应等于相应的 `ct_final_*` 增量。

<a id="conntrack"></a>

## `/dev/natflow_conntrackinfo_ctl`

读取：

```sh
cat /dev/natflow_conntrackinfo_ctl
```

该接口按批输出 L3/L4 协议、地址端口、timeout、计数和状态标记。支持短读，零长度读取不推进游标。大表扫描若返回 `EAGAIN`，采集程序应在同一 fd 上继续读取，普通 `cat` 可能提前退出。读到 EOF 后再次读取会从表头开始。

连接列表、[用户列表](#userinfo)和用户 `kickall` 都按桶扫描，只处理已确认的连接。扫描期间若调整 conntrack 桶数，条目可能漏扫或重复。需要核对全量记录时，请在桶数和连接集合稳定后重新读取。

### 查询连接的用户、应用和双向流量

编译了 `CONFIG_NATFLOW_DPI` 时，可以用同一个读写 fd 开启扩展输出。下面的命令适合查看小表。

```sh
(
    exec 3<>/dev/natflow_conntrackinfo_ctl
    printf 'dpi=1\n' >&3 && cat <&3
)
```

每条连接只输出一行。正反向共用一个分类结果。开启扩展输出后，在 `use=` 前增加以下五个基础字段。仅 `unknown` 行还会在 `user_ip` 前显示 [`dpi_end`、`dpi_miss` 和 `dpi_reason`](#dpi-unknown)，部分 UDP/443 和 UDP/7844 连接还会显示 [`dpi_quic`](#dpi-quic)。下面是一条通过 DNAT 访问内网服务器的 STUN 连接。

```text
user_ip=198.18.0.2 upload_dir=1 app_id=4 category_id=4 dpi_state=matched
```

`user_ip` 是此连接关联的内网用户 IPv4 或 IPv6 地址，与[历史表](#dpi-history)的 `ip` 对应。无用户归属时显示 `user_ip=- upload_dir=-`，仍可查看分类。连接具备 accounting 时，行内依次出现正向和反向两组 `packets=… bytes=…`。按 `upload_dir` 解释这两组累计值。

| `upload_dir` | 第一组（原始方向） | 第二组（应答方向） | 常见情况 |
| --- | --- | --- | --- |
| `0` | 上传 | 下载 | 内网用户主动访问外网 |
| `1` | 下载 | 上传 | 外网通过 DNAT 访问内网服务器 |
| `-` | 方向未确定 | 方向未确定 | 没有关联用户，或用户地址无法唯一匹配某一方向的源地址 |

上例中，若第一组为 101 包、4,048 字节，第二组为 71 包、2,840 字节，则用户 `198.18.0.2` 对应用 4 上传 2,840 字节、下载 4,048 字节。缺少计数时，请在建连前[开启 accounting](#ct-final)。缺失的计数与零流量含义不同。

应用和类别 ID 均为十进制，例如应用目录中 YouTube 的 `0x1001` 显示为 `4097`。

| `dpi_state` | 含义 | `app_id` / `category_id` |
| --- | --- | --- |
| `matched` | 已提交第一个识别结果 | 应用或协议 ID / 目录中的类别 ID |
| `pending` | 连接仍保留 DPI 识别上下文 | 0 / 0 |
| `unknown` | DPI 已结束，未识别出应用 | 0 / 0 |
| `untracked` | 没有可见的 DPI 状态，例如尚未开始检测或没有 Natflow 会话 | 0 / 0 |

`dpi=1` 只选择当前打开实例的显示格式，不会开启[全局 DPI 识别](#dpi)或消费事件。清空事件或关闭识别后，存活连接上已提交的结果仍可查到。快照反映逐条读取时的状态，快转发的包数和字节数可能延迟回写。

`dpi=usage` 是流量统计专用格式。在 `dpi=1` 基础上额外返回已超时、仍在跟踪表中的 TCP/UDP 业务连接，并在这些行标记 `expired=1`。扫描不触发回收、续期或结算。`timeout` 按秒向下取整，有效连接的值也可能为 0，不能用它推断是否过期。

独立打开的 fd 默认保持原格式。读到 EOF 后可继续使用同一格式，或写入 `dpi=0` 恢复默认格式。扫描途中切换格式返回 `EBUSY`，无效的 `dpi=` 值返回 `EINVAL`。未编译 DPI 时，`dpi=1` 返回 `EOPNOTSUPP`。

<a id="dpi-xwrt"></a>

### X-WRT 应用识别

使用分包版本时，`kmod-natflow-dpi-lib` 安装识别库和 `/etc/init.d/natflow-dpi-lib`。服务在开机时加载并缓存可用库。升级对应设备的识别库包后执行以下命令。

```sh
/etc/init.d/natflow-dpi-lib reload
grep -E '^(enable|library_|catalog_)' /dev/natflow_dpi_ctl
```

服务只替换识别库。加载失败时会尝试从 `/var/run/natflow-dpi-lib/` 恢复上一份库并返回失败。**回滚只恢复内存中的库**，重启前要重新安装上一个可用的软件包。若运行中的库由外部手工加载且没有缓存，服务会拒绝卸载。`/etc/init.d/natflow-dpi reload` 仍用于应用配置。

配套 X-WRT 软件包中，`natflow-auth` 提供 UCI 配置、用户和区域识别及 `/etc/init.d/natflow-dpi`。`natflow-dpi-usage` 独立提供采集命令。安装配套 `luci-app-natflow-users` 后可在 **网络 → 应用识别** 配置和查看数据。保存并应用后按需刷新。每次刷新只取一份[原始数据](#dpi-raw)，切换用户、应用、协议和页码都在浏览器内完成。

从 `luci-app-natflow-users 1.0.2-r14` 起，在“活动用户”或“用户访问”中点击设备的“应用流量与连接”，可直接查看该 MAC 下所有 IPv4 和 IPv6 地址的应用排行、上下行流量和当前连接。选择应用可进一步查看该设备访问此应用的流量和连接。连接明细保留实际用户 IP，可按设备名、MAC、IP 或端口搜索。

从 `1.0.2-r15` 起，手机上可直接切换“应用排行”“用户排行”和“连接”。想查看某台设备访问了哪些应用，先在用户排行点设备，再点应用即可查看对应连接。也可以先点应用，查看哪些设备在使用它。点整条连接可查看双向地址、包数和超时等详情。搜索 `TCP`、`UDP` 等协议或翻页只影响连接列表，排行和流量概览仍按所选设备和应用汇总。

从 `1.0.2-r16` 起，桌面版点击流量概览中的“当前连接”可跳到连接列表，翻页后回到列表开头。点击排行项或用键盘的回车键、空格键可选中或取消筛选。应用排行显示所选设备的所有应用，用户排行显示使用所选应用的所有用户。标题括号内为该排行的总项数。非零占比不足 0.1% 时显示为 `<0.1%`。

页面按当前用户表中的 IP 与 MAC 对应关系汇总。内核历史仍按 IP 记录，IP 换用后可能包含原设备的流量。没有对应 MAC 或同时对应多个 MAC 的 IP 单独列出。无法读取用户表时，页面按 IP 展示。没有用户归属的连接仍可在“未关联用户”下查看。

页面在连接的协议列和详情中标出[用户态提示](#dpi-hint)，如 `TCP · POP3S（推断）`。可以搜索 `pop3s` 或 `telegram`。只有提示的连接仍归入未识别组。识别库已经提交应用 ID 的连接按应用名称参与排行。

首次使用时，确认 LAN/WAN 区域和用户识别正常，并在建立新连接前检查 `net.netfilter.nf_conntrack_acct=1`。DPI 和历史累计默认关闭。也可以通过命令行启用。

```sh
uci -q get natflow.dpi >/dev/null || uci set natflow.dpi=dpi
uci set natflow.dpi.enabled='1'
uci set natflow.dpi.history_enabled='1'
uci set natflow.dpi.history_capacity='4096'
uci commit natflow
/etc/init.d/natflow-dpi reload
natflow-dpi-usage --apps
```

- 无摘链支持时仍可查询当前连接，应用排行仅含当前可归属的流量。缺少用户、方向或计数的连接仍可在明细中查看。
- 页面上的已识别流量占比按字节计算。分子是 `matched` 的上传与下载之和，分母是历史和当前可归属流量中 `matched`、`unknown`、`pending` 三组的字节总和。该比例只反映参与统计的流量。
- 排查 `untracked` 时，先区分本机、广播、组播和转发流量。识别开启前已完成 L7 处理的旧连接可以继续显示为未跟踪。用新五元组验证能否正常识别，无需清表。
- 使用 UCI 关闭识别或历史累计会暂停历史写入，已有历史仍可查。普通重载和服务重启不会清表。历史只存在内存中，设备重启后丢失。
- 在配套新版 LuCI 的“识别设置”中填写“未知连接采样阈值（字节）”，或按下文设置 [UCI 采样阈值](#dpi-unknown)。该功能独立于历史累计，默认关闭。
- `history_capacity` 可选 64 至 32768 之间的 2 的幂。表已分配时保留现有容量，新值在设备重启或[手动释放表](#dpi-history)后重新启用时生效。

<a id="dpi-aggregate"></a>

### 在用户态汇总用户和应用流量

使用 [natflow-dpi-usage](tools/natflow-dpi-usage.c) 可在一次采集中得到每个用户的应用流量和全网应用排行。工具只依赖 libc，需要读取 DPI 控制、应用目录和历史设备（如可用），并以读写方式打开连接设备选择 `dpi=1`。工具不会启用 DPI、清空历史或消费事件队列。

```sh
cc -std=c11 -O2 tools/natflow-dpi-usage.c -o /tmp/natflow-dpi-usage
/tmp/natflow-dpi-usage --apps
/tmp/natflow-dpi-usage --user 192.168.1.100
/tmp/natflow-dpi-usage --app 4097 --top 20
/tmp/natflow-dpi-usage --json
/tmp/natflow-dpi-usage --raw >snapshot.json
```

| 选项 | 结果 |
| --- | --- |
| 无参数或 `--apps` | 按应用和状态汇总。文本输出默认显示此表 |
| `--user IP` | 查看一个 IPv4 或 IPv6 地址使用的应用 |
| `--app ID` | 查看一个应用的用户排行。ID 可用十进制或 `0x` 前缀，`--app 0` 分别显示待识别和未识别 |
| `--top N` | 每张表按上传与下载字节之和降序，只显示前 N 行。先完成汇总，再截取排行 |
| `--json` | 一次返回 `meta`、`user_apps` 和 `apps`。与 `--apps` 合用时省略 `user_apps` |
| `--raw` | 一次返回 `meta`、`history` 和 `connections`，供[前端在同一份数据上生成排行和连接明细](#dpi-raw) |

`--user` 和 `--app` 可组合，筛选同时作用于两张结果表。文本模式指定任一筛选条件后默认显示用户应用表，显式 `--apps` 只显示筛选范围内的应用合计。文本首行为列名，以制表符分隔，诊断信息写入标准错误。读取失败返回 1，参数错误返回 2。

**`--json` 汇总结果**

`user_apps` 中一行表示一个用户的一个应用及其分类状态。`apps` 按应用和状态合计所有选中的用户，字段相同，省略 `ip`。示例中同一个用户有一条已结束的 STUN 连接和一条存活的 DNAT 连接。

```json
{
  "ip": "198.18.0.2",
  "app_id": 4,
  "app_name": "STUN",
  "state": "matched",
  "history": {"connections":"1","upload_bytes":"4048","download_bytes":"2840","upload_packets":"101","download_packets":"71"},
  "live": {"connections":"1","upload_bytes":"2840","download_bytes":"4048","upload_packets":"71","download_packets":"101"},
  "total": {"connections":"2","upload_bytes":"6888","download_bytes":"6888","upload_packets":"172","download_packets":"172"}
}
```

- `history` 表示历史累计，`live` 表示未超时连接。存在待结算数据时另有 `settling`，计数结构相同。`total` 汇总三部分，缺少 `settling` 时按零处理。文本输出保持原列，字节数与包数包含待结算量，`LIVE_CONN` 和 `HISTORY_CONN` 不含待结算条数。64 位计数使用十进制字符串。`app_id` 为数字，应用 ID 为 0 或找不到名称时，`app_name` 为 `null`。
- `meta.history_mode` 为 `active` 时历史正在累计，`paused` 表示包含暂停前保留的数据，`disabled` 表示历史表未分配，`unavailable` 表示内核没有提供历史查询。后两种模式只合计当前连接。`meta` 也包含 DPI 的 `enable`、`catalog_revision` 和[历史表状态及溢出量](#dpi-history)。历史代次、插入失败次数、冲突链满次数和溢出计数均为十进制字符串。溢出量单列，无法分摊给具体用户或应用。
- `meta.history_rows` 和 `meta.live_rows` 分别为历史行数和未超时连接数。存在已超时行时，`meta.expired_rows` 单列其数量。`meta.skipped` 按 `untracked`、`no_user`、`no_direction`、`no_acct` 的优先级记录跳过的当前连接，每条最多计一次。这些值均在筛选前统计。`user_app_groups` 和 `app_groups` 是筛选后、截取前的分组数，位于 `meta` 中。

**采集规则**

每次刷新只需读取两张表。无摘链补丁的内核仍支持连接明细，此时只能汇总当前可见的连接。

1. 先读完 `/dev/natflow_dpi_history`，按地址族、`ip`、`app_id`、`state` 建表。遇到 `ESTALE` 丢弃本轮结果并重新读取。
2. 历史正在累计时用 `dpi=usage`，其余情况用 `dpi=1`，全量读一次连接表。旧主模块拒绝新命令并返回 `EINVAL` 时，在同一 fd 上回退到 `dpi=1`。用 `user_ip` 对应 `ip`，`dpi_state` 对应 `state`，按 `upload_dir` 将双向包数和字节数加到相同分组。为与历史口径一致，跳过 `untracked`、方向为 `-` 或缺少计数的连接。保留 `app_id=0` 的 `pending` 和 `unknown` 两组。
3. 按用户查看各应用，或按应用和状态合计所有用户。每轮从空表重算，避免将上轮累计值再次相加。

新版内核上，每轮额外读取一次小型应用目录，历史表和连接表各读至多一次。JSON 的 `meta` 同时包含识别库和目录字段。旧内核没有 `library_generation` 时，工具沿用内置名称。工具在采集前后复核历史代次、历史启用状态、识别库代次和目录修订号。遇到 `ESTALE` 或这些字段变化时丢弃本轮并重新采集，最多尝试 3 轮。两张表并非同一时刻的快照。读过历史桶后、扫描到对应连接前发生摘链，本轮仍可能漏计，下次刷新可恢复。旧主模块回退时，超时到摘链期间仍可能少算。历史暂停、表满或快转发计数未及时回写也会影响结果。IP 被复用时历史会合并。该方式适合流量概览。

大表可使用[读取工具](tools/natflow-conntrack-dump.c)，它会在同一 fd 上处理短读和 `EAGAIN`，读到首次 EOF 即结束。加 `--bench N` 可[测量完整读取耗时](tests/README.md#conntrack-export)。

```sh
cc -O2 -o /tmp/natflow-conntrack-dump tools/natflow-conntrack-dump.c
/tmp/natflow-conntrack-dump --dpi
```

<a id="dpi-raw"></a>

### 一次采集生成多个前端视图

每次刷新，后端只执行一次 `natflow-dpi-usage --raw`，将标准输出作为一个 JSON 响应返回。前端解析一次，保留同一个 `view`，切换排行、筛选、排序、翻页都在本地完成。下次刷新用新结果替换旧结果。

```js
import { createUsageViews } from './docs/examples/dpi-usage.mjs';

const view = createUsageViews(await response.json());
const globalRank = view.apps;                         // 全网应用排行
const ip = '198.18.0.2';
const userRank = view.userApps.get(ip) ?? [];         // 该用户的应用排行
const all = view.connections;                        // 全部连接
const userRows = view.selectConnections({ ip });     // 该用户的连接
const rows = view.selectConnections({ ip, app_id: 4, protocol: 17 });
const firstPage = rows.slice(0, 20);
```

| 数组或对象 | 内容 |
| --- | --- |
| `history` | 已结束连接的历史累计。每行含 `ip`、`app_id`、`app_name`、`state`、`connections` 及上传下载的字节数和包数。历史不可用或未分配时为空数组 |
| `connections` | 每行是一条当前连接，含 `user_ip`、`app_id`、`app_name`、`category_id`、`dpi_state`、`upload_dir`、`family`（4 或 6）、`protocol`（IP 协议号）、`timeout`（剩余秒数）、`transport_state`（如 TCP 状态）、`assured`、`unreplied`、`mark` 以及 `original` 和 `reply` 两个方向 |
| `connections[].original` 和 `connections[].reply` | 各含 `src`、`dst`、`sport`、`dport`、`packets`、`bytes`。`upload_dir=0` 表示原方向上传，`1` 表示应答方向上传。DNAT 场景下需按 `user_ip` 筛选用户 |
| `connections[].expired` | 仅已超时待摘链时输出 `true`。保留在原始连接数组中，用于累计流量。当前连接数、明细筛选和在线未知连接诊断排除这些行 |
| `connections[].dpi_quic` | 可选的 [UDP/443 和 UDP/7844 解析诊断](#dpi-quic)，仅细分 `unknown` 且 `dpi_reason=no_evidence` 的连接 |
| `connections[].dpi_hint` | 可选的[协议或服务提示](#dpi-hint)。仅在未知连接满足条件时出现，保留原有 `app_id=0`、`dpi_state=unknown` 和诊断字段 |
| `meta` | 同上文的历史状态和筛选前行数，省略 `skipped`、`user_app_groups` 和 `app_groups` |

部署时同步更新 `natflow.ko`、`natflow-dpi-usage` 和前端 `dpi-usage.js`。只更新识别库不会改变连接导出。新前端兼容缺少 `expired` 的旧数据。

原始数据保留未跟踪、缺少用户、方向或计数的连接。缺失值为 `null`，64 位计数为十进制字符串，零值为 `"0"`。[示例代码](docs/examples/dpi-usage.mjs)用 `BigInt` 累加，沿用 `--json` 的统计口径，按上传加下载的总字节数降序排列。明细仍可查看未纳入排行的连接，例如 `view.selectConnections({ ip: null })` 可列出未关联用户的连接。`state` 可区分 `app_id=0` 的不同状态。

`--raw` 自带 JSON 输出，不接受 `--apps` 或 `--top`。要在本地任意切换用户和应用，请全量采集。可选的 `--user` 和 `--app` 会裁剪两个数组。采集端暂存的行数和响应大小随导出的记录数增长。两表遵循上文的采集和重试规则，存在跨表采样误差。

<a id="dpi-hint"></a>

### 未知连接的协议和服务提示

`natflow-dpi-usage --raw` 仅对已结束检测的未知 TCP 连接输出 `dpi_hint`。检测中止、结束原因不可用或已经命中应用时省略该字段。提示只用于诊断，不改变应用 ID、排行、历史或访问策略。

**邮件和文件传输**需要有 TLS 域名未命中记录（`dpi_miss=tls`），或完整 ClientHello 没有 SNI（`dpi_reason=no_sni`）。再按原始目的端口给出下列提示。

| 原始目的端口 | `dpi_hint` | 可能的用途 |
| --- | --- | --- |
| 465 | `SMTPS` | 加密邮件提交 |
| 990 | `FTPS` | 加密 FTP 控制连接 |
| 993 | `IMAPS` | 邮箱同步 |
| 995 | `POP3S` | 邮件收取 |

例如，TCP/993 已命中 QQ 邮箱或 IMAPS、TCP/995 已命中 Gmail 或 POP3S 时，保留相应应用。快照没有 ALPN，也不保留双向握手报文，无法追溯确认旧连接的服务或客户端。

**Telegram** 仅在 `dpi_reason=no_evidence`、双向计费字节均大于零、原始目的地址落在[官方地址段](https://core.telegram.org/resources/cidr.txt)且[目的端口](https://core.telegram.org/mtproto/transports)为 80、443 或 5222 时提示 `TELEGRAM`。地址段随工具发布，运行时无需联网。地址归属不能证明连接使用了哪种协议。原有 Telegram 域名识别仍直接提交 `app_id=0x2001`。

<a id="dpi-unknown"></a>

### 调查大流量未知连接

在管理电脑上用 Python 3 运行[诊断工具](tools/natflow-dpi-unknown.py)。目标设备应有 `natflow-dpi-usage`，SSH 使用已验证的主机密钥和非交互登录。第一条命令只读连接和已有的摘链样本。第二条命令额外核对 X-WRT 域名日志和本地规则。

```sh
python3 tools/natflow-dpi-unknown.py --ssh root@192.168.16.1
python3 tools/natflow-dpi-unknown.py --ssh root@192.168.16.1 --with-log \
    --rules natflow_dpi_lib.c --top 20 --min-bytes 65536 --json
```

工具先读可用的摘链样本，再读取一次连接快照。默认调用 `natflow-dpi-usage --raw --app 0`。指定 `--with-log`、`--url-log` 或 `--tcp-sizes` 时改用完整的 `--raw`，以发现其他状态的连接是否复用了五元组。报告仅选 `dpi_state=unknown` 的 TCP/UDP 连接。按用户上传加下载的总字节数降序排列，默认至少 64 KiB，最多显示 20 条。可用 `--user IP` 限定用户。缺少用户、方向或字节计数的未知连接计入 `live_skipped`。在设备本地运行可省略 `--ssh`。离线分析用 `--snapshot raw.json`，可附加 `--closed closed.txt` 和 `--url-log url.log`，分别对应原始 JSON、下方设备输出和原始方向的 X-WRT 日志。

**按协议和目的端口排查。** `--service tcp/55001` 或 `--service udp/443` 按原始方向匹配。JSON 的 `meta.service` 在应用用户、端口和字节过滤后、截取 `--top` 前统计用户数、目标地址数和上下行字节。第一条命令回放旧快照，第二条在设备上观察最多 60 秒，再读取快照。

```sh
python3 tools/natflow-dpi-unknown.py --snapshot raw.json --closed closed.txt --service tcp/55001 --json
python3 tools/natflow-dpi-unknown.py --ssh root@192.168.16.1 --service tcp/55001 \
    --tcp-sizes 60 --interface br-lan --min-bytes 1 --json
```

`--tcp-sizes` 只支持实时 TCP 排查，接受 1 至 300 秒。设备需要 `tcpdump` 和 `timeout`。选择能看到原始五元组的接口，默认 `br-lan`。最多观察指定端口双向共 256 个包，含空载荷包。仅返回数字端点和长度供关联，不保存报文。用户与字节过滤只作用于报告。

查看 `meta.tcp_sample.packets` 和 `unparsed` 判断观察量和无法解析的行数。能唯一关联的明细给出 `tcp_sizes.original` 和 `reply`，各保留观察期间最先看到的 4 个非零 TCP 载荷长度。方向按原始五元组区分。采样可能从连接中途开始，重传、分段合并、硬件卸载或连接已离开采样表都会影响结果。没有可关联数据时省略 `tcp_sizes`。长度只用于对比样本，不能据此确定应用。

**先看 `dpi_reason` 决定排查方向。** 文本报告和 JSON 的 `meta.by_reason` 都按原因汇总连接数 `connections` 和双向总字节数 `total_bytes`（十进制字符串）。统计覆盖通过阈值和用户过滤的全部在线连接及可用摘链样本。`--top` 仅限制明细行数。

诊断工具用同一规则从在线和摘链记录重算 `dpi_hint`，可以直接分析已有证据的旧快照。文本末列 `DPI_HINT` 用 `-` 表示无提示。JSON 的 `meta.by_hint` 只列出有提示的协议和服务，统计时机和单位同 `by_reason`。两者覆盖的连接有重叠，不要相加。

| `dpi_reason` | 能确认什么 | 下一步 |
| --- | --- | --- |
| `domain_miss` | 识别库查过 HTTP Host、TLS SNI 或 QUIC SNI，未得到有效应用 ID | 用日志核对具体主机名和规则覆盖范围 |
| `no_sni` | 完整解析了可见的 TCP TLS 或 QUIC ClientHello，未发现 `server_name` 扩展 | 检查是否有其他协议特征，仅增加域名规则无法识别这次握手 |
| `no_evidence` | 检测窗口内没有记录以上两类证据 | UDP/443 和 UDP/7844 先看[解析进度](#dpi-quic)。对照新建连接，排查错过握手、分段不全、格式异常或其他协议 |
| `unavailable` | 连接缺少可用的诊断信息 | 核对模块和工具版本，观察新建连接 |

**再看检测结束时机和查库来源。** 扩展连接行、摘链样本和新版 `--raw` 的未知连接还保留以下两个字段。

| 字段 | 读法 |
| --- | --- |
| `dpi_end` | `budget` 耗尽双向共 8 个载荷包的检测预算，`transport` 收到 TCP FIN/RST，`acct_limit` 双向记账包数超过 256，`no_candidate` 识别库未留下候选状态，`aborted` 由主模块终止检测（例如缺库时遇到后续包），`unavailable` 无结束原因 |
| `dpi_miss` | `http`、`tls`、`quic` 分别表示首次送到识别库却未得到有效应用的 HTTP Host、TLS SNI、QUIC SNI。排除 DNS 查询。`none` 仅表示未记录这类未命中 |

例如，同样是 `dpi_end=budget dpi_miss=none`，完整握手没有 SNI 会显示 `dpi_reason=no_sni`。错过握手、仅看到部分握手或遇到空的 `server_name` 扩展且没有其他域名证据时，显示 `dpi_reason=no_evidence`。后者不能单独证明连接建立于启用 DPI 之前。

在线诊断不依赖摘链补丁。旧快照没有 `dpi_reason` 时，管理端仅根据明确的 `http/tls/quic` 查库记录推断 `domain_miss`，其余归入 `unavailable`。

<a id="dpi-quic"></a>

**排查 UDP/443 和 UDP/7844 大流量未知连接。** 以下命令合并在线连接和已启用的摘链样本，按原始目的端口筛选 UDP/7844，统计双向合计至少 64 KiB 的未知连接。改用 `--service udp/443` 可单独查看 443，省略 `--service` 可汇总两个端口。

```sh
python3 tools/natflow-dpi-unknown.py --ssh root@192.168.16.1 --service udp/7844 --min-bytes 65536 --json | jq '.meta.by_quic'
```

| `meta.by_quic` 分组 | 排查依据 |
| --- | --- |
| `no_initial` | 主机名检测期间未见可识别的 Initial。短报文、其他包类型、版本协商和其他协议均有可能 |
| `unsupported_version` | 报文符合长包头特征，连接 ID 字段边界有效，版本字段既非零也非 v1。仅凭这些字段无法确认它是 QUIC 或判断具体应用 |
| `incomplete` | 已进入握手解析，CRYPTO 数据仍不足。可检查分段、乱序和跨 CPU 处理 |
| `parse_failed` | 疑似 v1 Initial，但包头、载荷或握手解析未取得有效结果。也包括本机缺少解析能力的情况 |
| `no_sni`、`domain_miss` | 沿用完整握手无 SNI 或 QUIC 主机名未命中的原有诊断 |
| `unavailable` | 没有更细的观测，例如旧版本的 `no_evidence`，不能据此推断首包缺失 |

仅前四项会在扩展连接行、摘链样本及 `--raw` 中额外出现 `dpi_quic`。文本明细用 `DPI_QUIC` 列显示。`meta.quic_ports` 列出实际参与汇总的端口。单一端口的文本汇总用 `udp443=...` 或 `udp7844=...`，混合时用 `quic=...`。先按用户、服务和字节数过滤并汇总，再按 `--top` 截取明细。`by_quic` 和 `by_reason` 有重叠，不能相加。诊断不产生应用 ID，不改变流量排行。

获取新字段需要更新主模块 `natflow.ko`、设备上的 `natflow-dpi-usage` 和管理端脚本。识别库可继续使用 v5。旧版工具会忽略不认识的附加字段。

<a id="dpi-quic-events"></a>

**定位 QUIC 分段问题。** 更新主模块后，在路由器上间隔一段时间读两次以下计数，比较增量即可。识别库和流量工具均无需为这些计数升级。

```sh
grep '^quic_' /dev/natflow_dpi_ctl
```

只统计 DPI 参与域名检测的原方向 UDP/443 和 UDP/7844 报文，包括最终识别成功的连接。每个报文在每一项最多计一次，各项可重叠。按报文观察解析过程，不能直接换算成未知连接数、字节数或识别率。写入 `events_clear` 会同时清空这些计数和原有事件、分类计数，保留等待中的连接和分段缓存。

| 计数 | 含义 |
| --- | --- |
| `quic_need_more` | 解析器还需要更多数据才能取得结果 |
| `quic_cache_saved` | 保存了 CRYPTO 前缀或乱序后段，等待续包。重复保存也会计数 |
| `quic_cache_hit` | 当前 Initial 取到了之前保存的前缀或后段 |
| `quic_cache_miss` | 连接先前已记录 `incomplete`，仍在做域名检测，本次 Initial 未取到缓存。首次查空不计 |
| `quic_crypto_gap` | 至少一段 CRYPTO 起点超过当前连续前缀长度。即使同包补齐也计数 |
| `quic_gap_recovered` | 暂存后段被并入连续前缀后，取得 SNI 或确认无 SNI。同包补齐时无需命中缓存 |
| `quic_gap_skipped` | 至少一个后段超过乱序窗口或区间数限制，未暂存 |
| `quic_crypto_nomem` | 拼接 CRYPTO 数据时申请内存失败 |
| `quic_cache_store_failed` | 有可保存的前缀或后段，但缓存未接收，例如缓存槽已满 |
| `quic_non_initial_stop` | 已记录 `incomplete` 后遇到 `no_initial`，结束本连接的域名检测。报文规则仍可继续 |
| `quic_reassembled` | 命中缓存后取得 SNI 或确认完整握手没有 SNI，未必命中应用 |

`quic_cache_miss` 和 `quic_crypto_gap` 同时增长时，先核对接收 CPU、缓存时限和连接 ID。仅凭全局计数无法确定两者发生在同一条连接上。只有缺口增长时，可优先检查后段先到和中间缺段。等待中的连接若再无首部可解析的报文，也可能直接耗尽预算。排查具体未知流量仍使用上面的 `meta.by_quic`。

**升级后用新连接核对诊断。** 旧主模块已经结束检测的连接会保留原有状态。若旧版记录了结束原因和 `dpi_miss=none`，却没有记录无 SNI 标志，新主模块读取时会显示 `no_evidence`，后续摘链样本也沿用该结果。升级不会回放握手。评估新版时应排除升级前已存在的连接。

识别库 v3 至 v19 均与支持独立换库的 ABI 1 主模块兼容。换库后新连接使用当前规则，已结束检测的连接保留原结果。要完整记录 PUT、OPTIONS、DELETE 等请求中仅由识别库解析的 HTTP Host 未命中，需要同时更新主模块。Host 无效或报文不完整时不会产生这条查库证据。

**排查 TLS 时看 ClientHello 到达的时机。** 对仍在慢路径、有可用 Natflow 会话且域名检测未结束的连接，在 TCP 三次握手后、首个 ClientHello 前启用 DPI，仍有机会识别 SNI。若在 ClientHello 通过后才启用，先前的握手不会回放。新建连接也可能不携带 SNI。TCP/995 等端口不能单独证明应用身份。

**在 X-WRT 上保存采样阈值。** 若配套的 `natflow-auth` 启动脚本支持 `unknown_min_bytes`，在应用识别已开启的设备上执行以下命令，收集双向合计至少 64 KiB 的已结束未知连接。

```sh
uci set natflow.dpi.unknown_min_bytes='65536'
uci commit natflow
/etc/init.d/natflow-dpi reload
grep '^unknown_' /dev/natflow_dpi_ctl
```

启动和重载服务时会重新应用 UCI 阈值。设备重启后恢复阈值，样本从零开始。将阈值设为 0、关闭应用识别或停止服务都会清空运行中的样本。通过 UCI 重新开启识别时会使用已保存的阈值。内核不支持采样时，启动脚本会跳过该选项，已支持的识别和统计仍可用。

**临时采样。** 直接写控制设备只改变当前运行值。在设备上确认 `unknown_available=1` 后设置采样阈值。采样要求 [v1 摘链接口](#ct-final)、用户归属、确定的上传方向和连接记账，独立于历史表开关。控制和读取需要初始用户命名空间的 `CAP_NET_ADMIN`。

```sh
grep '^unknown_' /dev/natflow_dpi_ctl
echo unknown_min_bytes=65536 >/dev/natflow_dpi_ctl
# 等待目标连接摘链后查看快照
cat /dev/natflow_dpi_unknown
```

- `unknown_min_bytes` 默认 0。设为 1 到 4294967295 之间的十进制数，采集摘链时上传加下载达到该字节数的未知连接。重复写相同值保留样本。更改阈值重新计数并清空旧样本。用 `echo unknown_min_bytes=0 >/dev/natflow_dpi_ctl` 停止并释放缓存。已打开的快照仍可读。
- `unknown_capacity=128`，按摘链顺序保留最近 128 条，最新在前。`unknown_recorded` 为本轮累计采样数，`unknown_overwritten` 为已覆盖数。设备首行给出 `min_bytes`、`recorded` 和 `capacity`。每行包含摘链时的系统运行秒数 `ended`、原始五元组、用户、方向、双向字节和诊断字段。缓存不保存域名、URL 或载荷。
- 工具标明 `scope=live` 或 `closed`。两次读取有时间差。样本已包含在相应的历史汇总中，不能再次相加。降低工具侧阈值无法找回内核未采集或已覆盖的记录。

**最后核对域名。** `--with-log` 只在 `tuple_type=0` 时从设备读取现有 `/tmp/url.log` 中的时间、原始五元组和主机名。工具不会开启日志或传回请求路径。`log_evidence=tuple_only` 表示五元组相同，仍可能发生端口复用。同一五元组在样本和快照中出现多次，或日志存在多个候选时，工具显示 `ambiguous` 并隐藏域名。已识别、等待中、未跟踪、缺少用户或计数以及被筛掉的连接均参与查重。离线关联请提供未过滤的 `--raw` 快照，工具无法发现已被移除的重复项。来源冲突（含 `no_sni` 连接关联到主机名）时显示 `source_conflict` 并隐藏域名。日志缺失、轮转和合并都可能导致无法关联。

如果多条连接在合并窗口内访问同一主机，日志可能只留下第一条的源端口。排查前可在设备上设置 `echo 1 >/proc/sys/urllogger_store/merge_by_sport`。此后源端口不同的记录分开保存，日志量可能增加。排查完恢复原值，默认是 0。已经合并的记录无法拆分。日志轮转和五元组复用仍可影响关联。

`--rules` 按所给源码中的精确和域名后缀规则检查候选主机名。`rule_check=missing` 表示该份域名表没有覆盖，`covered` 会附带候选应用名，`unchecked` 表示未比较。换库或日志关联偏差都可能造成结果与连接分类不一致。工具不修改分类。输出可能含用户 IP 和域名，请限制报告的读取权限。

### 清理连接

**以下命令会中断现有连接，可能断开远程管理会话。**

```sh
echo 'kickall' >/dev/natflow_conntrackinfo_ctl
```

`kickall` 等价于对 `init_net` 执行一次带过滤条件的 `conntrack -F`：删除当前
conntrack 表中除 fakeuser (`IPS_NATFLOW_USER`) 和 NATCAP peer
(`IPS_NATCAP_PEER`) 之外的所有已确认连接。命令要求调用进程在 `init_net`
所属 user namespace 中具有 `CAP_NET_ADMIN`，否则返回 `-EPERM`。这是同步且
破坏性的操作。启用软件快表时，natflow 先暂停新批次，等各 CPU 尝试结算
8 秒内的有效批次，再遍历删除。清理完成时旧软件快表已失效，后续报文可以重新建立连接和 NAT 映射。
QCA/ZTE 异步卸载在清表前排空，排空失败时命令返回错误并保留连接。使用传统硬件卸载时，
硬件项的实际撤销时间取决于驱动保活。执行期间新建的连接可能不在本次遍历快照内。

<a id="ipsets"></a>

## 常用 ipset 名称

构建时会先检查目标内核头文件是否包含 `ip_set_type_variant.region_lock`，缺少头文件时按内核版本回退判断。Linux 4.15 使用集合锁，支持分区锁的内核由集合类型决定是否自行加锁。如需覆盖自动探测，可在现有 `EXTRA_CFLAGS` 中追加 `-DNATFLOW_HAVE_IP_SET_REGION_LOCK=1` 或 `=0`。

| 名称 | 用途 |
| --- | --- |
| `dst_bypasslist_name=<ipset>` | 目的地址认证旁路。 |
| `src_bypasslist_name=<ipset>` | 源地址认证旁路。 |
| `sipgrp=<ipset>` | auth 规则的源用户匹配集合。 |
| `ipwhite=<ipset>` | auth 规则源 IP 白名单。 |
| `macwhite=<ipset>` | auth 规则源 MAC 白名单。 |
| `host_acl_rule<id>_ipv4` | Host ACL 对 IPv4 源过滤。 |
| `host_acl_rule<id>_ipv6` | Host ACL 对 IPv6 源过滤。 |
| `host_acl_rule<id>_mac` | Host ACL 对 MAC 源过滤。 |
| `vline_filter_dst_netport`、`vline_filter_dst`、`vline_filter_src`、`vline_filter_src_mac` | IPv4 vline 过滤。 |
| `vline_filter6_dst_netport`、`vline_filter6_dst`、`vline_filter6_src`、`vline_filter_src_mac` | IPv6 vline 过滤。 |

<a id="troubleshooting"></a>

## 排障建议

| 现象 | 先检查什么 |
| --- | --- |
| 找不到设备或开关 | 对照[构建条件](#interfaces)检查编译宏，再核对加载日志中的版本和设备号。`natflow_ctl` 存在不代表已经编译 PATH |
| 写入成功但配置没变 | 确认目标 fd、换行、短写和[命令上限](#control)，读回生效值。检查同名命令是否写错设备 |
| 流量未加速 | 检查 PATH 开关、zone 匹配、双向 conntrack、接口组、认证、限速及 L7 等待状态。桶满的连接退避约 8 秒后，靠后续符合条件的报文重试 |
| 只在大包时回退 | 路由快表将超过缓存路径 MTU 的非 GSO 包交回协议栈，接口 MTU 变化会触发重学。日志中的 `FRAG=1` 指 IPv4 PRE_ROUTING 的 `IPSKB_FRAG_PMTU`，与 IP 头 DF 位不同 |
| 认证或限速调整后有延迟 | 新增用户限速由有效保活复核。解除限速后仍需检查连接是否命中 QoS 规则。变更规则时用新连接复核 |
| 速度字段更新晚 | 读数取当前 2 秒窗口之前的第二个窗口。累计值和当前瞬时速率不能直接比较 |
| URL 无输出 | 检查 `enable`、reader 是否独占、`cache` 和 `timestamp_freq`。Host ACL 与记录共用开关，执行 ACL 无需启动 reader |
| DPI 有匹配但队列为空 | 比较 `matches`、`events`、`events_suppressed` 和 `events_lost`，区分分类成功、未开启缓存和丢失 |
| 连接显示 `HW_OFFLOAD` | 先核对[状态位复用](#hardware)和驱动计数。单凭这个标记无法确认硬件已接管 |

## Donate

Buy me a beer!

[<img src="https://www.paypalobjects.com/en_US/i/btn/btn_donate_LG.gif">](https://paypal.me/ptpt52)

BITCOIN ADDR: `3CJ5VwxL8ageKpA3jJ561rvhkFW4FmZiqc`
