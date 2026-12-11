# 第一阶段结果：Z7 区域识别 → Z6 C3.80 原厂静态映射

日期：2026-12-11。**第一阶段已完成：两份原厂固件下载与指纹校验、区域 AF 的 13 处入口、直接原厂依赖与续执行地址，以及适配器实际使用的数据字段均已取得静态映射证据。** 结果支持进入 Z6 专用适配器的离线执行验证。

本阶段覆盖的是区域识别补丁所依赖的原厂链路。未生成修改固件或卡模块，未连接相机，未刷机，也未运行插入补丁后的模拟器。加载器、菜单、内存预留、短跳板及实机稳定性属于后续实现与验证范围。

## 已下载与验证的输入

下载来自尼康官方页面：[Z6 C3.80](https://downloadcenter.nikonimglib.com/en/download/fw/557.html)、[Z7 C3.80](https://downloadcenter.nikonimglib.com/en/download/fw/558.html)。完整重定向与最终下载地址保存在下载清单。

| 文件 | 字节数 | SHA-256 |
|---|---:|---|
| Z_6_0380.bin | 34,923,366 | `ff978ffdf77c58c0b861a06e16d432d5886969f3cdd05d62f6c8e82e8a4cea54` |
| Z_7_0380.bin | 34,472,614 | `07cf19513ada5b770caec4cfc3531a6734c48aede28dcec037f0f8374ef441a2` |
| Z6 原厂 MAIN，去除末尾 CRC | 33,502,840 | `2953fe932d00d160d9794d8dea0625aeaadf9e0cb82aebca37fe4a79e860ec35` |
| Z7 原厂 MAIN，去除末尾 CRC | 33,052,088 | `e6df1764323fb1c287159dd3ce1c84ac93c72b96ba6eb09c070295c093fecbff` |

两份完整 MAIN 模块的 CRC-16/XMODEM 余数均为 0。两份 MAIN 的代码基址均按 `0x10020000` 分析。原厂包、解包映像和完整反汇编只保留在本项目 `.private/`，分析工具不写回这些输入。

补丁源码固定为 `WonderLantern/wonder-lantern-z7` 提交 `2f61604fccf77598248c55c9d4c5424b7e6befc3`；Z6 解包器来自 `sedirk/nikon-z-astro-firmware` 提交 `2dc5290aece6d59d404972ad4d3aea1f66576d45`。静态反汇编使用 Capstone 5.0.7。

## 核验结果

- **13/13 处 hook 覆盖窗口**可完整解码，忽略地址重定位后指令一致。12 处原窗口逐字节相同；1 处 CV 提交 BL 的编码不同，实际目标已对应到 Z6 调度函数。
- 上游 AF 汇编中 **38 处显式原厂地址引用全部有映射**：11 个直接调用函数、21 个续执行地址、5 个 RAM 对象，加上注释中记载的 1 个帧组装函数。
- 33 个代码引用逐一通过指令邻域复核；涉及字面量池的三个位置按实际代码边界检查，并在分支审计中比较跨池后的代码块。没有把地址池当作指令差异。
- 三路审计与综合映射做了 **40 项地址对一致性检查**，全部通过。AF 侧另有 13 项字段访问和 6 项续执行检查。
- 显示侧 10 个完整外围函数排除明确的数据池／跳转表后，无非地址指令差异。CV 公共 initializer 的 135 条指令、坐标缩放函数的 354 条指令均在地址重定位后对应。
- AF builder 完整 716B／244 条指令仅有一处非地址常数差异：诊断源文件行参数 `0x6B4D→0x6B44`；两侧源文件字符串都是 `CaptureInformationService.c`。候选字段与目标输出布局保持。

这不是一个统一偏移移植：例如 AF 前三个入口移动 `+0x560`，发布入口移动 `+0x582`；CV 与显示入口另有不同位移。RAM 对象也不能只替换 A/C 高位。

## 13 个区域 AF 入口

表内为偶数指令地址，不含 Thumb 调用位。每个原始窗口、全部续执行目标及依赖函数见机器映射和分支报告。

| 分类 | 入口 | Z7 C3.80 | Z6 C3.80 |
|---|---|---|---|
| CV | 动物作业放行 | `0x10073CFE` | `0x10073B82` |
| CV | 提交检测 ROI | `0x10073F96` | `0x10073E1A` |
| CV | 视频窗口分支 | `0x100B734A` | `0x100B759A` |
| CV | 检测窗口计算 | `0x100B8F12` | `0x100B9162` |
| CV | 保留主体状态 | `0x100BB242` | `0x100BB492` |
| CV | 候选晋升分支 | `0x100BB310` | `0x100BB560` |
| AF | 选择框内主体 | `0x10169E56` | `0x1016A3B6` |
| AF | 预览目标构造入口 | `0x1016A0A6` | `0x1016A606` |
| AF | 拍摄帧目标构造入口 | `0x1016B27C` | `0x1016B7DC` |
| AF | 发布主体结果 | `0x1016E01A` | `0x1016E59C` |
| 显示 | 主体框分类 | `0x1036629C` | `0x10368880` |
| 显示 | 主体框定位 | `0x10365D74` | `0x10368358` |
| 显示 | L 区域轮廓 | `0x10436A24` | `0x104394E0` |

## 关键函数与全局对象

| 对象／函数 | Z7 | Z6 | 依据 |
|---|---|---|---|
| AF-area 属性，PID `0x1400` | `0xA24F3D60` | `0xC24DE910` | 两机 ROM 属性表，type=7，size=4 |
| a4 识别类型，PID `0x1003` | `0xA24F1784` | `0xC24DC334` | 两机 ROM 属性表，type=7，size=4 |
| 默认检测结果 | `0xA236960C` | `0xC235318C` | AF builder 多处 PC literal |
| CV 状态 | `0xA255B0C4` | `0xC252ADA0` | 两机各 5 处同角色 literal |
| AF 显示对象 | `0xA181B7D8` | `0xC181B7D8` | 分类函数 literal 与对象访问 |
| 显示包存储 | `0xA2367974` | `0xC23514F4` | 帧组装函数 literal |
| 原厂 AF builder | `0x10169DC6` | `0x1016A326` | 完整函数比较及调用图 |
| AF→CV 中心转换 | `0x100731C0` | `0x10073044` | 完整函数 78 条指令 |
| CV 提交 | `0x101E9218` | `0x101EB01C` | 99 条主体指令及共享 epilogue |
| 原厂检测窗口 | `0x100B8DC6` | `0x100B9016` | 完整函数 102 条指令 |
| 通用 CV 请求初始化 | `0x100B722E` | `0x100B747E` | 135 条指令及 7 个作业描述符 |

调用 Thumb 函数时需设置最低位；机器映射保留上游带 Thumb 位的调用／续执行引用，避免与偶数 hook 地址混用。

## 数据结构映射与证据链

下列为补丁用到并已核验的字段，不表示恢复了这些结构的所有字段或全部运行时语义。

| 结构 | 两机保持的字段 | 核验方式 |
|---|---|---|
| Frame context | `+0x130` frame-state 指针；`+0x74` picture descriptor | 原厂指针链与调用参数 |
| Frame-state | `+0x20` 区域；`+0x38` a4；`+0xE4` XYXY；`+0xEC/+0xEE` 坐标尺寸 | 模式读取、帧组装复制、原厂坐标缩放消费者 |
| Picture descriptor | `+0x22/+0x24` 尺寸 | 复制 `0x48` 字节至 job `+0x98`，窗口函数使用 job `+0xBA` |
| CV request | 长度 `0x2C`，整块复制到 job `+0x180` | 预览生产者清零及公共 initializer |
| 扩展计划占用的位置 | request `+0x11/+0x12/+0x1A` → job `+0x191/+0x192/+0x19A` | 对应路径的初始化与完整复制；尚未插入扩展写入 |
| 检测记录 | `+0x20/+0x21` 状态／种类，`+0x2C` 计数，`+0x34/+0x36` 尺寸，`+0x38` 起 stride=8 的 XYXY | 原厂读取、循环复制与几何函数 |
| AF target | `+4` 矩形，`+0x28C/+0x2AC` 两计数，`+0x2A8/+0x2A9` 状态／种类 | builder 完整比较与写入断言 |
| Display packet | `44/4C/55/56/5C/7C/9C/A0/328/348` | 原厂组装、builder 参数与显示消费者交叉核验 |

数据流已闭合：`frame+E4 → packet+94` 提供区域；frame 调用给 builder 的 r0 是 `packet+9C`；因此 builder 的矩形 `+4` 和计数 `+28C/+2AC` 对应 packet `+A0/+328/+348`。显示和 AF 目标共享的布局有两条独立审计链支持。

`EC/EE` 的语义另行验证：原厂从 `context+130` 取 frame，再读 `frame+EC` 的 32 位字；缩放函数将其拆为两个 16 位值，分别用于 X/Y 轴尺寸除法。它与 `E0/E2` 那组显示 ROI 尺寸独立。其具体值的全部 producer 和生命周期没有穷尽，但字段位置及尺寸用途已有直接消费者证据。

## 对下一阶段的具体影响

可以保留 Wide-L=4／Auto=6 的逻辑、已核对字段偏移、同帧坐标携带及候选中心筛选思路；用映射表重定位原厂函数、RAM 对象、13 个入口及续执行目标。模式枚举、栈位置和数据宽度仍应进入 Z6 回放断言。

需要另行实现与验证：Z6 的加载器和 RAM 预留、六个 4B 入口的近端跳板、指令重放、缓存同步、菜单及 a14 默认关闭配置。不得把此次静态对应表直接当作可刷固件。

下一阶段优先用 Z6 原厂映像做 ARM 离线回放，验证插入适配器后的寄存器／标志位／栈、默认关闭路径、目标写回和模式切换；之后才评估实机测试。区域功能仍限标准 Wide-L，当前上游适配器只筛选首个返回主体的中心。

未在本阶段证明的事项：请求 padding 的所有消费者、候选状态 3 的完整语义、候选计数上限与异步寿命、AF-C 时序，以及真实画面识别和镜头合焦。它们已保留为执行验证项，没有填成已通过。

## 交付文件与复核

- [综合机器映射](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase1/z6-af-port-profile.json)：13 个 hook、38 处引用、字段合同、输入指纹及证据文件哈希；明确 `patch_ready=false`。
- [CV 检测链报告](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase1/results/cv-map.md)
- [AF 目标链报告](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase1/results/af-map.md)
- [显示链报告](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase1/results/display-map.md)
- [EC/EE 字段补充](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase1/results/field-ec-map.md)
- [下载清单](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase1/results/download-manifest.json)

在项目根目录，可用以下只读校验命令复核核心结果：

```powershell
.\phase1\.venv\Scripts\python.exe phase1/tools/verify_hook_windows.py
.\phase1\.venv\Scripts\python.exe phase1/tools/verify_native_references.py
.\phase1\.venv\Scripts\python.exe phase1/tools/assemble_port_profile.py
```

三个命令只读取原厂映像、源码和证据，写出 JSON 分析结果，不生成固件。完整逐函数比较的脚本、边界和指令统计见各分支报告；反汇编明文保留在私有分析目录。
