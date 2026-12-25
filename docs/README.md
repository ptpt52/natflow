# Natflow 文档地图

第一次部署请先读[使用手册](../README.md#start)。核对版本时从目标模块的 `/dev/natflow_ctl` 读取版本，再确认构建配置和驱动。文档中的历史里程碑只说明当时的实现和测试范围。

## 按任务查找

| 任务 | 使用与实现 | 复核入口 |
| --- | --- | --- |
| 选择构建选项、独立构建 DKMS 源码 | [构建与安装](../README.md#build) · [编译宏](../SYSTEM_DESIGN_SPEC.md#build) | [构建矩阵](../tests/README.md#build) |
| 确认软件转发、MTU、建表重试 | [转发控制](../README.md#path) · [查表、回退和采样](../SYSTEM_DESIGN_SPEC.md#fastnat) | [双栈转发验收](../tests/README.md#forwarding) |
| 排查硬件卸载与接口统计 | [平台条件](../README.md#hardware) · [卸载与保活](../SYSTEM_DESIGN_SPEC.md#offload) | [设备事件](../SYSTEM_DESIGN_SPEC.md#notifiers) |
| 处理限速、认证、用户状态 | [用户命令](../README.md#userinfo) · [认证](../SYSTEM_DESIGN_SPEC.md#auth) · [QoS](../SYSTEM_DESIGN_SPEC.md#qos) | [队列与设备生命周期测试](../tests/qos/README.md) |
| 编写设备读写程序 | [接口表](../README.md#interfaces) · [控制协议](../README.md#control) · [连接清理](../README.md#conntrack) | [控制输入测试](../tests/control/README.md) |
| 解码事件 | [用户 v3](examples/userinfo-reader.c) · [URL v2](examples/urllogger-reader.c) · [DPI v3](../tools/natflow-dpi-reader.c) | [编译示例](../tests/README.md#readers) |
| 统计用户应用流量 | [连接结算](../README.md#ct-final) · [历史查询](../README.md#dpi-history) · [用户态汇总](../README.md#dpi-aggregate) | [历史表实现](../SYSTEM_DESIGN_SPEC.md#dpi-history) · [历史验证](../tests/README.md#dpi-history) · [全量导出测试](../tests/README.md#conntrack-export) |
| 排查 URL、ACL、分类 | [共享 L7](../SYSTEM_DESIGN_SPEC.md#l7) · [DPI 接口](../README.md#dpi) | [DPI 实现与转发实验](dpi-analysis.md) · [DPI 测试](../tests/dpi/README.md) · [审查清单](agent/DPI_IMPLEMENTATION_CHECKLIST.md) |

## 设计文档的适用范围

- [系统规格](../SYSTEM_DESIGN_SPEC.md)按当前源码描述实现、状态和兼容约束。设备命令、默认值和事件格式见[使用手册](../README.md#interfaces)。
- [固定 DPI 状态机设计](../DPI_HARDCODED_STATE_MACHINE_DESIGN.md)保留目录、识别证据与状态机的设计依据。第 10、11 节记录历史迁移过程。
- [原始 L7 与 DPI 设计](../DPI_DESIGN.md)保留解析器共享、方向预算及替代方案的来由。旧版用户规则、动态发布和策略设想不属于当前 DPI 接口。
- [测试指南](../tests/README.md)区分可在源码树运行的检查、依赖配套软件包的检查，以及会改动设备状态的实验。构建通过不能证明硬件接管或吞吐表现。

## 维护入口

按 [AGENTS.md](../AGENTS.md) 的顺序进入仓库。[实现摘要](agent/MEMORY.md)用于定位关键约束，[路线图](agent/ROADMAP.md)区分已交付功能和待办，[决策记录](agent/DECISIONS.md)保留取舍依据。提交和验证流程见[工作流](agent/WORKFLOW.md)，交接可使用[任务模板](agent/TASK_TEMPLATE.md)。
