# Natflow 验证指南

以下命令从仓库根目录运行。先按改动选择检查，记录源码版本、内核、编译开关和实际运行的项目。宿主机测试、模块构建、加载后的行为和硬件转发分别验收。

<a id="host"></a>

## 宿主机回归

无需 root 或加载模块。准备 Python 3、C 编译器、pthread 及 ASan/UBSan 运行库。控制和 QoS 脚本通过 `sh` 调用，测试产物留在脚本打印的临时目录中。

```sh
git diff --check
sh tests/control/run.sh
sh tests/qos/run.sh
python3 tests/test-ct-final.py
python3 tests/test-ct-scan.py
python3 tests/test-dpi-domain.py
python3 tests/test-dpi-index.py
python3 tests/test-dpi-tls.py
python3 tests/test-dpi-usage.py
python3 tests/test-dpi-unknown.py
python3 tests/test-fastnat-expiry.py
python3 tests/test-fastnat-hash.py
python3 tests/test-fastnat-ingress.py
python3 tests/test-fastnat-xmit.py
python3 tests/test-history.py
python3 tests/test-ipset.py
python3 tests/test-kbuild-compat.py
python3 tests/test-speed.py
python3 tests/test-pppoe-ingress.py
python3 tests/test-ppp-accounting.py
python3 tests/test-user-keepalive.py
tests/dpi/run-corpus.sh --check tests/dpi/cases/*.cases
```

| 入口 | 主要断言 |
| --- | --- |
| [control](control/README.md) | 256/512 字节边界、半行隔离、短写、并发和重试 |
| [qos](qos/README.md) | 预约、额度、入队 CPU、热插拔和设备生命周期 |
| [ct-final](test-ct-final.py) | 缺少摘链接口、版本不匹配、注册冲突和注销顺序。覆盖快照与结算共享的双栈归属、方向歧义、两级 master、DYING、锁内读取分类、64 位流量和跳过原因 |
| [ct-scan](test-ct-scan.py) | 模拟单锁、分桶锁和内核锁函数，验证全局表与桶数同步取样、旧表桶头复制及缩容边界。覆盖两种引用计数 API、确认与超时检查顺序、零引用、未确认、反向和过期项的引用平衡 |
| [dpi-domain](test-dpi-domain.py) | 用线性查找核对全部精确项、后缀和子域，检查非对齐输入、短名称、哈希碰撞及两类规则间的重复项 |
| [dpi-index](test-dpi-index.py) | 与二分查找逐项对照，验证固定目录直接命中、回滚后当前与累计目录分离、稀疏及 32 位 ID 和目录容量边界 |
| [dpi-usage](test-dpi-usage.py) | GNU ld `--wrap` 模拟三个设备，运行真实 CLI。验证短读写、正常时每表一次扫描、待结算流量连续性与活跃列表过滤、旧主模块命令回退、换表重试、无补丁、双栈、DNAT、旧版名称回退和动态应用目录、64 位计数、分组扩容、排行、原始及汇总 JSON。验证四种 TLS 协议提示只看原始目的端口与握手证据，汇总不变。使用 ASan 和 UBSan。安装 Node.js 时还核对前端本地筛选和两级排行 |
| [dpi-tls](test-dpi-tls.py) | 对实际 ClientHello 解析函数逐字节截断，区分完整无 SNI、不可用扩展、结构异常和可提前提取的域名。验证 QUIC 同包和跨包乱序、重叠、区间及窗口上限、分配失败和无 CRYPTO 帧 |
| [dpi-unknown](test-dpi-unknown.py) | 验证按原因及协议提示汇总先于明细截取，覆盖在线与摘链、DNAT、IPv6、旧版字段、五元组复用、域名冲突、日志晚于摘链、精确和后缀规则、残缺快照，以及按服务过滤、限时 TCP 长度观察和错误处理 |
| [history](test-history.py) | 未知连接采样阈值、u64 边界、覆盖顺序、重复设置、分配失败与停采。历史表覆盖固定冲突链、共享池耗尽、32,768 条记录、双栈键、64 位溢出统计、分配失败、并发写入、暂停及换表清空。使用 ASan 和 UBSan |
| [fastnat-expiry](test-fastnat-expiry.py) | 2/4 路桶、双栈退出快表、碰撞、限速与重试。保留有效的繁忙对端，失效对端可重建。待结算槽禁止复用，同桶前面有空槽时也不能重复发布同一方向 |
| [fastnat-hash](test-fastnat-hash.py) | 双栈端口对和分离端口的哈希一致性，覆盖五种表配置及全部源端口 |
| [fastnat-ingress](test-fastnat-ingress.py) | 双栈入口、conntrack 和 vline 分流、过期流对删除。模拟独立标签位和 `vlan_all`，检查 PPE 回注、VLAN 哈希、VID 0 以及普通包、GSO、NO_ARP 的 PPPoE 短包处理 |
| [fastnat-xmit](test-fastnat-xmit.py) | 双栈单包 Ethernet 头与记账、通用出口接手前的 skb 完整性。模拟两个独立的 GSO 分段，逐段验证 PPPoE 头偏移、协议、SID、长度和回注 VLAN |
| [ipset](test-ipset.py) | 模拟读写锁、自旋锁、分区锁及稳定版回移边界，检查增删、查询和补写 |
| [kbuild-compat](test-kbuild-compat.py) | 用 GNU Make 和临时头文件验证 ipset、Netfilter 探测，覆盖两种 `-D` 写法及相似宏名 |
| [speed](test-speed.py) | HZ 为 100、250、300、1000 时的回绕、分 CPU 扫描、3 秒和 8 秒边界、超窗放弃、连接或会话缺失、短期引用释放、速率窗口、10/25/50 Gbit/s 等效字节数和卸载动作 |
| [pppoe-ingress](test-pppoe-ingress.py) | 双栈双向记账、首包和透传、关闭包查找复用与失效、PPP 标志和两字节协议回退、反向出口与逻辑 ifindex 匹配、TCP 未记账和计数清零 |
| [ppp-accounting](test-ppp-accounting.py) | 逻辑 PPP 接口、方向、桥接、接口复用和旧回调 |
| [user-keepalive](test-user-keepalive.py) | 模拟时钟和用户连接存活期 |
| [DPI 语料检查](dpi/README.md) | `--check` 校验 fixture 格式，不注入网络流量，不断言内核分类结果 |

上述 C 模型从生产代码提取函数并替换部分内核设施。它们无法证明真实并发顺序、驱动行为或吞吐。

### 可选的 OpenWrt Lua 测试

[test-userinfo.lua](test-userinfo.lua) 依赖配套软件包提供的 `files/natflow-userinfo.lua`。已有 `<包目录>/src/tests/` 布局时，使用带完整路径的脚本名。独立检出可按下例临时组装目录，将 `NATFLOW_PACKAGE` 设为实际包目录。

```sh
(
    set -eu
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    ln -s "$PWD" "$tmp/src"
    ln -s "$(cd "$NATFLOW_PACKAGE" && pwd)/files" "$tmp/files"
    lua5.1 "$tmp/src/tests/test-userinfo.lua"
)
```

<a id="readers"></a>

## 编译事件读取示例

编译无需加载模块。运行时各自独占对应设备，已有采集程序时不要再启动第二个 reader。

```sh
out=$(mktemp -d)
for file in docs/examples/*-reader.c tools/natflow-dpi-reader.c tools/natflow-dpi-queue-smoke.c; do
    cc -std=c11 -O2 -Wall -Wextra -Werror -o "$out/$(basename "$file" .c)" "$file" || exit 1
done
```

记录长度、版本和开关分别见[事件读取协议](../README.md#control)。URL 记录存在老化时间，空读返回 0 时保持 fd 打开。

<a id="build"></a>

## 内核构建

需要匹配的内核构建树。交叉编译时按目标设置 `KERNELDIR`、`ARCH` 和 `CROSS_COMPILE`。矩阵在每组前和脚本退出时执行 `make clean`，不要与同目录的其他构建并行。

```sh
./tools/build-matrix.sh
```

[构建脚本](../tools/build-matrix.sh)覆盖基础、URLLOGGER、DPI、PATH+DPI、URLLOGGER+DPI、完整配置、完整配置模拟无 ingress、完整配置 `NO_DEBUG=1` 共八组。无 ingress 通过[预包含头](no-ingress.h)取消宏定义，无法代替在原生无 ingress 内核上加载。最后一组还检查三个对象均含 `-DNO_DEBUG`，`natflow_main.o` 和 `natflow_path.o` 的最终优化选项为 `-Os`，`natflow_fastnat.o` 为 `-O2`。

在 x86、ARM、arm64 或 MIPS 的 PATH + ingress 构建后，可检查实际发包函数是否仍有整数除法。
使用目标工具链的 `objdump`，必须找到 IPv4、IPv6 两个 ingress 入口和
`natflow_fastnat_xmit_list`。检查也覆盖硬件发送、独立生成的记账函数、
`natflow_speed_bin` 以及编译器生成的函数副本。常规宿主机测试包含反汇编解析回归。
常量除数由编译器优化，保留完整字长的 jiffies 和目标内核的 HZ。

```sh
make NO_DEBUG=1 EXTRA_CFLAGS="-DCONFIG_NATFLOW_PATH"
OBJDUMP="${CROSS_COMPILE}objdump" python3 tests/test-speed.py --check-object natflow_fastnat.o
```

修改构建输入、公共头或兼容层时，另行验证 DKMS **打包后的源码**能独立编译。下例不安装模块。

```sh
dkms_src=$(mktemp -d)
make -f Makefile.dkms src_install DKMS_DEST="$dkms_src"
make -C "$dkms_src"
```

<a id="forwarding"></a>

## 隔离环境中的转发验收

仅在可恢复的测试设备或虚拟机中执行。准备客户端、运行待测模块的路由器和服务端，先记录原配置及管理路径。用独立管理链路操作清表和接口变更。两端同时观察收发，分别跑 IPv4 和 IPv6。测试软件转发时核实 `disabled=0`，支持硬件卸载的目标还应关闭 `hwnat` 并确认旧硬件流已退出。

| 场景 | 操作与观察 | 验收条件 |
| --- | --- | --- |
| 存量连接限速 | 同一用户持续发送 UDP 回显，建立加速后设置 `set-token-ctrl <IP> 0 4000`，再增加第二条流，最后将两方向都置 0 | 下一次有效保活后观察两流的**合计**速率。解除后无其他 QoS 约束的连接可重新建表。另测命中规则时的约束保留 |
| 路径 MTU | 固定出口 MTU 1280，另测建立加速后从 1500 降至 1280。用 1400 字节 UDP 负载，IPv4 设置 DF | 超限报文交回协议栈。允许 ICMP 反馈时检查客户端学到的 PMTU。另测允许 IPv4 分片、桥接和 TCP GSO |
| 连接清表 | 建立使用 NAT 的双向流，确认连接存在。暂停发包，用 [conntrack 控制设备](../README.md#conntrack) 清表，再单发一个包 | 旧记录消失。允许重新建连的包重新经过 conntrack/NAT。只比较外部端口无法判定是否复用了旧路径 |
| 桶满恢复 | 在独立测试构建中模拟单向及双向 `-ENOSPC`，随后恢复可用槽 | 约 8 秒后由后续合格报文触发重试。对比同桶竞争 `-EAGAIN`，后者不触发桶满退避 |
| 速率采样 | 稳定流量下跨多个 2 秒窗口读取，停止发送后再恢复 | 对齐读取的历史窗口，检查无旧速率重复出现，过期增量仍进入累计统计 |
| PPPoE 收包 | 启用 conntrack 记账。LAN 客户端用新 UDP 五元组请求 WAN 服务端返回 32 个 1000 字节的有效负载。分别关闭 natflow、设置 `go_slowpath_if_no_qos=1` 强制慢路径、允许软件快转。等 5 秒再读回复方向 | 三轮均为 32 包，无 IP 选项时 IPv4 共 32896 字节，无扩展头时 IPv6 共 33536 字节。TCP 按同轮对端发出的 IP 包数和字节数核对，包含纯 ACK 和重传。快转可能早于本机抓包点接管。VLAN 上拨号检查物理口、VID 和 SID，执行 `update_magic` 后应能重新建表。纯桥与 vline 透传在物理口首包即有连接。延迟 2 秒以上只回 1 个 UDP 包时应计 1 包，允许连接仍进入 ASSURED |
| PPPoE 入口约束 | 分别从路由器本机和 WAN 端主动建连，使用有 `IFF_PPPOE` 标志的设备和保留两字节 PPP 协议字段的无标志设备。另用新连接测试普通 PPP 隧道 | 有效 PPPoE 入口的连接计数应与对端 IP 流量一致。仅有设备标志或 PPP 协议字段，但未学到 PPPoE 反向出口或逻辑接口索引不匹配时不扣账 |
| 软件快表尾量 | 建连前开启 conntrack 记账，关闭硬件卸载。2 秒内双向各发 101 个固定长度的 UDP 包，停发并重复读取计数 | 确认停发时仍有未入账流量。等待满 3 秒并留出扫描和调度时间，按方向核对两端包数和 IP 字节数。空闲后重复读取不再增长，超时不因补账延长 |
| [批次内换核](../SYSTEM_DESIGN_SPEC.md#fastnat-owner) | 沿用尾量测试配置。在双核虚拟机中固定同一方向的 UDP 五元组，先保持入口队列的 `rps_cpus=3` 做对照。另起一轮，先设为 `1`，确认有未结算流量后改为 `2`，在同一批次内继续发包。观察快表入口 CPU 和 `owner_cpu` | 流哈希稳定且无 RFS 改选时，对照组应保持同核。换核组的 CPU1 在 CPU0 释放前走 conntrack，释放后可认领新批次。补账后核对连接总量无遗漏、无重复，单独记录 VLAN 接口计数 |
| 双核并发 | 让两个 CPU 分别处理 512 条连接的去程和回程，使用不同的端口组合分散哈希。去程和回程先发 49/33 包，间隔 2.1 秒后再发 10/12 包，交换 CPU 后发 42/26 包。每包 IP 长度 48 字节 | 正向每条 101 包、4848 字节，反向每条 71 包、3408 字节。用同一工具检查停发时和补账后的连接引用数，未结算批次不应额外持有引用 |
| 对端老化后重试卸载 | 双向软件建表后，间隔约 1.5 秒只刷新一侧，再等 24 秒，从该侧持续发送超过卸载门槛的流量。分别测试正向、反向及 IPv4、IPv6 | 首次尝试下发时对端已老化。检查同一轮或下一轮可建表时对端恢复，双向校验通过。无需反向流量，未触发桶满退避 |
| 强制结算与复用 | 每轮制造未结算流量，分别下线归属 CPU、卸载模块或用 `conntrackinfo_ctl` 执行 `kickall`。清表前监听 `conntrack -E -e DESTROY`，清表后复用同一五元组 | 下线和卸载后检查原连接总量。清表时检查旧连接的销毁事件，复用后检查新连接独立计数 |
| 大表快照 | 保持连接集合稳定，跨越一个扫描批次。用小缓冲区读到 EOF，同一 fd 再读，再重新打开 | 三轮记录集合一致。`EAGAIN` 时继续读。同一连接只比较稳定标识，忽略超时和计数变化 |
| 在线调整桶数 | 在隔离环境并行读连接列表、读用户列表及执行用户 `kickall`，交替调大和调小 `nf_conntrack_buckets` | 各操作能结束，内核无异常。允许换表时记录漏扫或重复，稳定后再次核对连接和用户集合 |
| 连接槽位复用 | 隔离环境中持续读取 `dpi=1` 快照，同时反复清理并重建连接 | 读取和卸载均能完成。稳定后核对原始五元组的唯一性、用户归属和上传方向 |

PPPoE 重复记账修正按[每条连接收发使用同一逻辑 PPP 接口、物理口持续记账](../SYSTEM_DESIGN_SPEC.md#pppoe-收包与记账)验收。以下两种情况仅记录隔离环境中 UDP 慢路径的观察值，不作为验收条件。

- 同一连接从 `ppp0` 发出、从 `ppp1` 收回，交替收发时实际回复 16 包，conntrack 记录 32 包。
- 同一连接先经 PPPoE 收 32 包，保留旧路径再经 PPPoL2TP 收 32 包，conntrack 合计记录 33 包。另建的 PPPoL2TP 连接收 32 包，记录 32 包。

核对用户累计量时，在同一条已建连接上比较前后增量。创建或关联 fakeuser 时，内部 UDP 包也可能进入其 RX 计数。IPv4 该包长 28 字节，IPv6 长 48 字节。业务连接和用户的累计值应分开核对。

[控制更新](control/README.md)、[QoS 续发](qos/README.md)和 [DPI 网络回归](dpi/README.md)另有前置条件。DPI 脚本会清空事件和统计，恢复开关无法找回此前的记录。硬件接管需要检查后端实际表项、命中及回写，驱动回调和端口计数应互相印证。

### DPI 连接结算

仅在隔离网关测试。清表会断开其他业务连接，`events_clear` 会删除 DPI 事件和分类计数。
按[结算说明](../README.md#ct-final)配置用户、DPI 和 accounting，用独立五元组发包，在流量静止时比较计数增量。

1. 未打补丁的内核上，用其头文件构建并加载。预期 `ct_final=unsupported`，双栈转发、分类和 `dpi=1` 快照仍可用。
   在其余内核 ABI 匹配的环境，再用带接口声明的模块配合未导出接口或只导出旧 `nf_ct_final_api` 的内核复测。
2. 使用带补丁的内核和对应模块，预期 `ct_final=ready`。用可识别的 STUN 载荷建流，分别测试 IPv4 SNAT、
   IPv6 路由和外部发起的 IPv4 DNAT。正向发 101 包，反向发 71 包。前两种应上传 101 包、下载 71 包，
   DNAT 内网用户应上传 71 包、下载 101 包。清表前读 `dpi=1` 核对 `user_ip` 为内网地址，
   `upload_dir` 依次为 `0`、`0`、`1`。对照清表前已完成回写的双向计数和清表后同一用户的历史增量。
3. 保持连接时结算计数不变。关 DPI 后连续两次向 `/dev/natflow_conntrackinfo_ctl` 写 `kickall`，
   第一次返回时每条连接已结算一次，第二次无新增。`events_clear` 应保留结算值。另用单包 UDP
   等待自然超时和 GC，验证未调用 `kickall` 也能结算。允许快照先于摘链过滤超时连接。
4. 重新开启 DPI。分别发 1 个和 8 个非空未命中 UDP 载荷，核对摘链后的 `pending` 和 `unknown`。
   在新建连接前分别关闭用户识别或 accounting，检查 `no_user` 或 `no_acct` 增加且总流量不变。
   前者快照应显示 `user_ip=- upload_dir=-`，后者应保留已知用户和方向且不显示包数和字节数。
5. 另一个观察者先注册时应显示 `busy`。卸载 natflow 不得移除该观察者。释放观察者再重载 natflow
   应恢复 `ready` 并从零累计。有 ctnetlink 时并行订阅 DESTROY 事件，核对事件仍可收到。
6. 启用历史，用测试模块通过 `nf_conntrack_find_get()` 额外持有一条已识别连接。分别用
   `conntrack -D` 和 `kickall` 删除。保留引用时全局和历史计数都应已更新。用该引用调用
   `nf_ct_acct_add()` 模拟晚到的 1 包 40 字节，再 `nf_ct_put()`。两个统计均应保持不变。
   另在摘链后、释放前清空历史，确认释放时不会重新入表。
7. 在支持事件的隔离内核上，让订阅 DESTROY 的 netlink 读者开启 `NETLINK_BROADCAST_ERROR`，
   用小接收缓冲暂缓读取，批量删流。当 `conntrack -L dying` 仍有待重试连接时，全部已摘链的
   有效流都应已入账。关闭读者，等重试结束，再核对全局和历史都没有重复计数。

<a id="dpi-history"></a>

### 用户应用历史统计

沿用上述隔离环境，确认 `history_available=1`，按[使用说明](../README.md#dpi-history)配置。
暂停后清空会删除所有明细并释放内存。仅在允许丢弃旧历史的设备执行。

1. 初始 `history_enable=0`、`history_allocated=0`。开启后发起 512 条同一用户的 STUN
   连接，每条上传 101 包、下载 71 包，每个 IPv4 包含头共 48 字节。支持在线调整 conntrack
   哈希表大小时，先调整一次并确认迁移不会触发结算。待软件尾量回写后连续两次清表。
   预期只有一行，`app_id=4`、`connections=512`，上传 51,712 包、2,482,176 字节，
   下载 36,352 包、1,744,896 字节。再用 IPv6、DNAT、不同应用和 ID 0 的两种状态验证分组与方向。
2. 重复读取、`events_clear` 和暂停均保留数据。暂停时摘链只增加全局统计，恢复后继续累计。
   运行中清空应保留开关，清零明细和溢出统计。已有表变更容量应返回 `EBUSY`。
3. 暂停、清空后设容量 64，再启用。从 80 个不同用户地址分别发一个 48 字节 STUN 包并清表。
   在未达到单桶链长上限时预期 64 行、`history_insert_failed=16`、溢出 768 字节。
   同一批用户再做一次，各行连接数为 2，溢出字节数翻倍。核对明细加溢出与全局结算增量相等。
4. 正常读取与每次只读 3 字节的结果应一致。多设备描述符并发读取时反复发包、清表和清空历史。
   换表时旧缓冲用完后继续扫描应报 `ESTALE`，整轮重读，不混合两代数据。检查卸载后设备消失。
5. 无内核接口或回调被占用时 `history_available=0`，无历史设备，合法命令返回 `EOPNOTSUPP`，
   非法命令仍返回 `EINVAL`。可用时无权限写入返回 `EPERM`。

### URL 源端口合并

在启用 URLLOGGER 的隔离网关中，打开唯一的 URL 队列读者并设置 `cache=32`，启用记录，使用 `tuple_type=0`、`timestamp_freq=10`。对 IPv4 和 IPv6 各验证 HTTP 与 QUIC。每轮用同一客户端到同一服务地址和端口发起两次请求，源端口不同，主机名、方法和路径均相同。

1. 默认 `merge_by_sport=0` 时，队列中只增加一条记录。老化后读出首个源端口和 `hits=2`。
2. 清空已读队列后置 `merge_by_sport=1`，用两个新源端口重复。应读出两个源端口，各自 `hits=1`。
3. 恢复 0 后再用两个新源端口重复第一轮。核对 ABI 版本与 DPI 分类保持不变，测试结束后恢复原设置。

### 应用流量工具

按[使用手册](../README.md#dpi-aggregate)编译 `natflow-dpi-usage`，只在隔离环境生成连接及切换历史状态。

在隔离网关验证[未知连接采样](../README.md#dpi-unknown)。有 v1 摘链接口时，先开启用户识别、记账和 DPI，确认 `unknown_available=1`、`unknown_min_bytes=0`。保持历史关闭，设置阈值 240。使用不同源端口分别发送 8 个 IPv4 UDP 包，每包载荷 1、2、3 字节，禁止目标回复。等连接摘链，232 字节的流应被过滤，240 和 248 字节的流应记录 `dpi_end=budget dpi_miss=none dpi_reason=no_evidence`。累计 136 条达标记录后确认保留最新 128 条，覆盖 8 条。打开只读 fd 后改阈值，旧 fd 的内容应稳定，新读为空。写 0 停采。无补丁时应保留在线诊断，控制口显示 `unknown_available=0`，设置阈值失败。

使用 [X-WRT 配套包](../README.md#dpi-xwrt)时，先确认出厂配置下 DPI 关闭且未分配历史表。在有、无摘链补丁的内核分别启用识别和历史，验证当前连接均可查询，后者显示 `unavailable`。已有记录时更改容量并重载，确认原容量、代次和数据保留。暂停再恢复应保留旧记录。在 LuCI 验证保存并应用、只读权限、刷新失败保留上次数据，以及连续筛选和翻页不再调用采集程序。

1. 使用双栈和 DNAT 样本。记录当前连接的两组包数和字节数，核对 `live` 上下行。摘链后对应增量应转入 `history`，无并发流量时 `total` 保持一致。暂停后查询仍包含历史，未提供摘链 API 时只包含当前流量。
2. 在下方 10 万连接实验中先执行 `--json`，逐用户应用累加并核对 `apps`。同一静止数据集上的 `--apps --json` 应给出相同的应用表。启用 `--top 1` 时榜首仍使用全部用户的流量。
3. 在相同的静止数据集上执行一次 `--raw`。将结果传给[前端示例](../docs/examples/dpi-usage.mjs)，逐组核对 `apps`、`userApps` 与第 2 步结果。按用户、应用、协议组合筛选，并核对命中行和分页。切换筛选条件时不得重新采集。无 accounting 的连接仍应在明细中，方向计数均为 `null`。
4. 计时覆盖进程启动、两表读取、解析、可选汇总和输出。将标准输出重定向到内存文件系统，分别记录 `--raw`、`--json` 和 `--apps --json` 的字节数、耗时和峰值内存。独立报告下方连接扫描基准。

<a id="conntrack-export"></a>

### 连接表全量导出

[读取工具](../tools/natflow-conntrack-dump.c)直接读取已有连接。省略 `--bench N` 时输出明细。
基准模式每轮重新打开设备，使用 64 KiB 缓冲区读到 EOF，计入选择格式、内核扫描及格式化、复制、
用户态计行和关闭。计时使用单调时钟，排除打印、网络发送和业务字段解析。`reads` 只计有数据的读取，
`retries` 统计 `EINTR` 和 `EAGAIN` 的读取重试。

```sh
cc -std=c11 -O2 -Wall -Wextra -Werror tools/natflow-conntrack-dump.c -o /tmp/natflow-conntrack-dump
/tmp/natflow-conntrack-dump --dpi --bench 1
/tmp/natflow-conntrack-dump --dpi --bench 13
/tmp/natflow-conntrack-dump --bench 1
/tmp/natflow-conntrack-dump --bench 13
```

10 万连接对照实验可在隔离网关按以下步骤进行。

1. 开启用户识别、DPI 和 accounting，设足够的 conntrack 容量和超时时间。记录 CPU、内核、桶数、
   协议与负载。100 个 IPv4 用户各建 1,000 条 UDP 连接，源端口 40000–40999。按源端口最后一位轮换
   [语料](dpi/cases)中的 STUN、TURN、WireGuard、BitTorrent、NTP、SIP、SNMP、RADIUS、TFTP、CoAP。
   每条发送一个可识别的请求及一个 1,200 字节载荷的应答。
2. 要核对用户态合计时，预先开启历史统计，让相同规模的一批连接摘链，确认历史中有 1,000 组，
   插入失败为零，再建立当前批次。采样时保持连接集合不变。100 条 fakeuser 不应出现在输出中。
3. 各格式先预热一次，再记录多轮 `rows`、`bytes` 和 `us`，每轮应有 100,000 行。
   [用户态合并](../README.md#dpi-aggregate)另行计时，从打开历史表到两张表都读完并汇总，核对
   每个用户每应用 200 条、全网每应用 20,000 条、每方向合计 200,000 包。

## 性能对比

固定测试两端、设备固件、CPU 频率、队列与中断分配、卸载开关、MTU 和流数，记录基线与候选提交。分别比较单向、双向、大小包和多流。先在相同接收速率下比较每核 CPU、softirq、丢包和延迟，再测最大可持续吞吐。预热和采样时间保持一致，覆盖多个保活周期。记录实际 PPS 和 GSO/GRO 状态，避免把限速策略生效或聚合粒度的改变误判为转发开销。
