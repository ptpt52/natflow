# Natflow 验证指南

以下命令从仓库根目录运行。先按改动选择检查，记录源码版本、内核、编译开关和实际运行的项目。宿主机测试、模块构建、加载后的行为和硬件转发分别验收。

<a id="host"></a>

## 宿主机回归

无需 root 或加载模块。准备 Python 3、C 编译器、pthread 及 ASan/UBSan 运行库。控制和 QoS 脚本通过 `sh` 调用，测试产物留在脚本打印的临时目录中。

```sh
git diff --check
sh tests/control/run.sh
sh tests/qos/run.sh
python3 tests/test-fastnat-expiry.py
python3 tests/test-fastnat-hash.py
python3 tests/test-fastnat-ingress.py
python3 tests/test-fastnat-xmit.py
python3 tests/test-ipset.py
python3 tests/test-kbuild-compat.py
python3 tests/test-speed.py
python3 tests/test-ppp-accounting.py
python3 tests/test-user-keepalive.py
tests/dpi/run-corpus.sh --check tests/dpi/cases/*.cases
```

| 入口 | 主要断言 |
| --- | --- |
| [control](control/README.md) | 256/512 字节边界、半行隔离、短写、并发和重试 |
| [qos](qos/README.md) | 预约、额度、入队 CPU、热插拔和设备生命周期 |
| [fastnat-expiry](test-fastnat-expiry.py) | 2/4 路桶、双栈退出快表、碰撞、限速与重试。保留有效的繁忙对端，失效对端可重建。待结算槽禁止复用，同桶前面有空槽时也不能重复发布同一方向 |
| [fastnat-hash](test-fastnat-hash.py) | 双栈端口对和分离端口的哈希一致性，覆盖五种表配置及全部源端口 |
| [fastnat-ingress](test-fastnat-ingress.py) | 双栈入口、conntrack 和 vline 分流、过期流对删除。模拟独立标签位和 `vlan_all`，检查 PPE 回注、VLAN 哈希、VID 0 以及普通包、GSO、NO_ARP 的 PPPoE 短包处理 |
| [fastnat-xmit](test-fastnat-xmit.py) | 双栈单包 Ethernet 头与记账、通用出口接手前的 skb 完整性。模拟两个独立的 GSO 分段，逐段验证 PPPoE 头偏移、协议、SID、长度和回注 VLAN |
| [ipset](test-ipset.py) | 模拟读写锁、自旋锁、分区锁及稳定版回移边界，检查增删、查询和补写 |
| [kbuild-compat](test-kbuild-compat.py) | 用 GNU Make 和临时头文件验证 ipset、Netfilter 探测，覆盖两种 `-D` 写法及相似宏名 |
| [speed](test-speed.py) | HZ 为 100、250、300、1000 时的回绕、分 CPU 扫描、3 秒和 8 秒边界、超窗放弃、连接或会话缺失、短期引用释放、速率窗口、10/25/50 Gbit/s 等效字节数和卸载动作 |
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
| 软件快表尾量 | 建连前开启 conntrack 记账，关闭硬件卸载。2 秒内双向各发 101 个固定长度的 UDP 包，停发并重复读取计数 | 确认停发时仍有未入账流量。等待满 3 秒并留出扫描和调度时间，按方向核对两端包数和 IP 字节数。空闲后重复读取不再增长，超时不因补账延长 |
| [批次内换核](../SYSTEM_DESIGN_SPEC.md#fastnat-owner) | 沿用尾量测试配置。在双核虚拟机中固定同一方向的 UDP 五元组，先保持入口队列的 `rps_cpus=3` 做对照。另起一轮，先设为 `1`，确认有未结算流量后改为 `2`，在同一批次内继续发包。观察快表入口 CPU 和 `owner_cpu` | 流哈希稳定且无 RFS 改选时，对照组应保持同核。换核组的 CPU1 在 CPU0 释放前走 conntrack，释放后可认领新批次。补账后核对连接总量无遗漏、无重复，单独记录 VLAN 接口计数 |
| 双核并发 | 让两个 CPU 分别处理 512 条连接的去程和回程，使用不同的端口组合分散哈希。去程和回程先发 49/33 包，间隔 2.1 秒后再发 10/12 包，交换 CPU 后发 42/26 包。每包 IP 长度 48 字节 | 正向每条 101 包、4848 字节，反向每条 71 包、3408 字节。用同一工具检查停发时和补账后的连接引用数，未结算批次不应额外持有引用 |
| 对端老化后重试卸载 | 双向软件建表后，间隔约 1.5 秒只刷新一侧，再等 24 秒，从该侧持续发送超过卸载门槛的流量。分别测试正向、反向及 IPv4、IPv6 | 首次尝试下发时对端已老化。检查同一轮或下一轮可建表时对端恢复，双向校验通过。无需反向流量，未触发桶满退避 |
| 强制结算与复用 | 每轮制造未结算流量，分别下线归属 CPU、卸载模块或用 `conntrackinfo_ctl` 执行 `kickall`。清表前监听 `conntrack -E -e DESTROY`，清表后复用同一五元组 | 下线和卸载后检查原连接总量。清表时检查旧连接的销毁事件，复用后检查新连接独立计数 |
| 大表快照 | 保持连接集合稳定，跨越一个扫描批次。用小缓冲区读到 EOF，同一 fd 再读，再重新打开 | 三轮记录集合一致。`EAGAIN` 时继续读。同一连接只比较稳定标识，忽略超时和计数变化 |

核对用户累计量时，在同一条已建连接上比较前后增量。创建或关联 fakeuser 时，内部 UDP 包也可能进入其 RX 计数。IPv4 该包长 28 字节，IPv6 长 48 字节。业务连接和用户的累计值应分开核对。

[控制更新](control/README.md)、[QoS 续发](qos/README.md)和 [DPI 网络回归](dpi/README.md)另有前置条件。DPI 脚本会清空事件和统计，恢复开关无法找回此前的记录。硬件接管需要检查后端实际表项、命中及回写，驱动回调和端口计数应互相印证。

## 性能对比

固定测试两端、设备固件、CPU 频率、队列与中断分配、卸载开关、MTU 和流数，记录基线与候选提交。分别比较单向、双向、大小包和多流。先在相同接收速率下比较每核 CPU、softirq、丢包和延迟，再测最大可持续吞吐。预热和采样时间保持一致，覆盖多个保活周期。记录实际 PPS 和 GSO/GRO 状态，避免把限速策略生效或聚合粒度的改变误判为转发开销。
