# AF 核心映射：Z7 C3.80 → 第一代 Z6 C3.80

## 已完成的边界

本报告依据实际解出的两份原厂 MAIN 逐字节与 Capstone 5.0.7 静态比较。未创建修改固件，未执行相机连接、刷写或插入补丁后的仿真。

输入均使用 base `0x10020000`，不含模块末尾 CRC 两字节：
- Z6：33,502,840 B；SHA-256 `2953fe932d00d160d9794d8dea0625aeaadf9e0cb82aebca37fe4a79e860ec35`。
- Z7：33,052,088 B；SHA-256 `e6df1764323fb1c287159dd3ce1c84ac93c72b96ba6eb09c070295c093fecbff`。
- 两份完整模块的 CRC-16/XMODEM 余数均为 0；原厂容器、完整 MAIN 的固定指纹均通过。提取清单见同目录 `z6-extraction.json`、`z7-extraction.json`。

## 定位方法与完整比较范围

先在各 Z7 入口前后采样12字节片段，搜索 Z6 代码区唯一命中，按局部相对位移聚合；随后对每个候选执行实际反汇编、原窗口比较、分支/字面量解析和字段访问断言。未使用一个全局偏移换算地址。

| 对象 | Z7 地址 | Z6 地址 | 比较证据 |
|---|---:|---:|---|
| `build_af_targets` | 0x10169DC6 | 0x1016A326 | 完整716B，244条指令；244条的布局一致；除分支目标外，仅一处诊断行参数不同 |
| `box_center` | 0x10163ABC | 0x10163F24 | 完整38B/13条，字节完全一致 |
| `point_in_box` | 0x10163CE0 | 0x10164148 | 完整50B/19条，字节完全一致；有符号XYXY、边界包含 |
| 结果记录选择器 | 0x10169D40 | 0x1016A2A0 | 38B/15条范围，标准化后相同；记录队列字面量另行解析 |
| 发布函数 hook→return | 0x1016E01A | 0x1016E59C | 140B/62条范围，地址标准化后相同 |

builder 唯一非地址差异在 Z7 `0x10169E38` / Z6 `0x1016A398`：给 r2 的数值从 `0x6B4D` 变为 `0x6B44`。前一指令给 r1 的两处字符串都为 `CaptureInformationService.c`，随后 r0 为 PID `0x1326` 并调用属性查询；与诊断源代码行参数变化相符。未把该差异当作 AF 布局变化。

标准化只忽略分支目的地址及 PC 相对 literal 距离；实际调用地址和读取到的 literal 值均保留在 `af-instruction-evidence.json`，没有把目标地址差异隐藏为相等。完整并排反汇编留在 `.private/analysis/af/paired-instructions.txt`。

preview 续执行处不能直接线性比较64B：Z7 `0x1016A0CE` 跳到 `0x1016A0F4`，跨过 `0x1016A0D0..0x1016A0F3` 的 literal 池；Z6 对应 `0x1016A62E→0x1016A654`，池为 `0x1016A630..0x1016A653`。实际代码块已完整复核：入口到池前62B/21条、池后182B/60条、共享返回分支2B和最终pop4B，均标准化相同。Z7尾部 `0x1016A1A8→0x10169DC4→0x10169856` 返回；Z6为 `0x1016A708→0x1016A324→0x10169DB6`。因此原来64B线性反汇编出现的条数差异属于把数据解成指令，不是该resume地址错误。

## 四个 AF hook 与续执行点

原 hook 窗口四项均在两份固件中逐字节完全相同；其地址分别属于 +0x560 和 +0x582 两种局部位移。

| hook | Z7 | Z6 | 原窗口长度 |
|---|---:|---:|---:|
| af_select_subject | 0x10169E56 | 0x1016A3B6 | 12B |
| af_preview_job | 0x1016A0A6 | 0x1016A606 | 12B |
| af_frame_job | 0x1016B27C | 0x1016B7DC | 14B |
| af_publish_subject | 0x1016E01A | 0x1016E59C | 10B |

以下为包括 Thumb 位的目标；每一项已检查偶地址指令边界及首条指令语义：

| 续执行用途 | Z7 Thumb | Z6 Thumb |
|---|---:|---:|
| preview 继续 | 0x1016A0B3 | 0x1016A613 |
| frame 继续 | 0x1016B28B | 0x1016B7EB |
| select 原流程 | 0x10169E63 | 0x1016A3C3 |
| select 接受/回退的公共后续 | 0x1016A031 | 0x1016A591 |
| publish subject | 0x1016E029 | 0x1016E5AB |
| publish 普通区域 | 0x1016E025 | 0x1016E5A7 |

## 属性与候选结果结构

两份固件均直接解析 ROM PID 表，不靠 RAM 高位替换：
- Z7 表指针池 `0x10070608` → group表 `0x114D8D9C` / item表 `0x114D09AC`。
- Z6 表指针池 `0x10070474` → group表 `0x114DD478` / item表 `0x114D4FF8`。
- group记录28B、item记录16B；以下两 PID 的 type=7、size=4，ROM默认值也相同。

| 属性 | PID | Z7 RAM | Z6 RAM | Z7/Z6 ROM item |
|---|---:|---:|---:|---|
| AF-area | 0x1400 | 0xA24F3D60 | 0xC24DE910 | 0x114D524C / 0x114D9898 |
| a4 face/eye/animal 模式 | 0x1003 | 0xA24F1784 | 0xC24DC334 | 0x114D2E2C / 0x114D7478 |

AF-area 默认0，a4默认2；相关补丁使用 Wide-L=4、Auto=6。该模式命名来自固定版本 Z7 项目，与两固件访问路径共同对应；不意味着已跑过 Z6 模式切换。

默认 detector 结果缓冲：
- Z7 `0xA236960C` → Z6 `0xC235318C`。
- 直接由 builder 三处 PC 相对 LDR 读取的 literal 解析出来；Z6 literal 位于 `0x1016A63C`。
- 每帧可以有替代记录：builder 将入参 r1 送给记录选择器，非空返回值加0xC后成为 r6；否则使用上述默认结果。
- 该选择器使用的队列 literal：Z7 `0xA236F61C` → Z6 `0xC235919C`。

候选记录中已比较确认的访问布局：
- `+0x20` u8状态；`+0x21` u8种类；`+0x22` u8辅助状态。
- `+0x2C` u32候选计数。
- `+0x34/+0x36` 两个u16空间尺寸。
- `+0x38` 起为8B矩形记录，stride=8；几何 helper 按有符号16位XYXY解释。
- 原 builder 将计数复制到输出 `+0x28C/+0x2AC`，将每个候选框复制到输出 `+4+8*i`。状态/种类写输出 `+0x2A8/+0x2A9`。
- 未把这些静态字段检查扩张为候选计数上限、跨帧寿命或真实识别行为已验证。

## 参数与 packet 数据流闭环

原 builder：
- r0：目标结构地址。
- r1：每帧结果记录选择参数；preview 原调用为0，frame调用为 `frame+0x2970`。
- 函数开头压入12个寄存器共48B，因此 Z7 补丁新增的首个栈参数在内部位于 `sp+0x30`。该参数是新补丁约定，不是证明原固件已有同义 fifth argument。

frame路径在两固件中的原生指令给出：
1. `frame+0xE0` 起12B复制到 `display_packet+0x90`，所以 `frame+0xE4` 的8B框对应 `packet+0x94`。
2. `r8=packet+0x9C`，原调用把 r8送入 builder 的r0。
3. 因而 builder输出的 `+4/+0x28C/+0x2AC` 正好对应 packet `+0xA0/+0x328/+0x348`。
4. packet `+0x9C` 的空间尺寸来自 builder调用前的结构初始化；不能声称 builder本身写入了该尺寸。
5. Z7补丁给新增栈参数传 preview结构 `+0x78` 或 packet `+0x94`，这两个位置应在Z6移植时维持各自上下文。
6. 这一12B复制只覆盖frame `+0xE0..+0xEB`；`+0xEC` 的CV空间尺寸须由CV调用链独立核查。

数据流关键指令位置：Z7 `0x1016B262/B26C/B272/B276/B286`；Z6 `0x1016B7C2/B7CC/B7D2/B7D6/B7E6`。已与显示验证 agent 独立复核结果对齐。

## 可复现产物

- `af-map.json`：最终机器可读摘要；13个字段访问断言、6个resume边界/语义断言。
- `af-instruction-evidence.json`：完整比较区间、块哈希、实际call与literal配对。
- `af-properties.json`：两份固件的PID原始记录解析结果。
- `af-anchor-candidates.json`：唯一字节锚点定位记录。
- 工具：`phase1/tools/af_anchor_scan.py`、`af_instruction_evidence.py`、`af_property_map.py`、`af_emit_map.py`。
- 参考补丁源码固定为 Z7 仓库 commit `2f61604fccf77598248c55c9d4c5424b7e6befc3`；Z6解包器固定 Astro commit `2dc5290aece6d59d404972ad4d3aea1f66576d45`。

静态映射支持后续编写独立 Z6 适配层；不构成可刷固件或实机功能验收。

