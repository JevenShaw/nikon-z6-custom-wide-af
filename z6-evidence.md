# Z6 C3.80：区域人脸/动物识别移植基础证据

日期：2026-12-11。范围为静态阅读公开源码、文档和作者发布的审计结果；本次未下载或反汇编 Nikon 固件，未执行补丁构建、仿真、相机操作或任何固件写入。

固定源码版本：
- WonderLantern/z6-qemu：`419a1f2a91a1f2d3a0209027c29606475f7fe26f`
- sedirk/nikon-z-astro-firmware：`2dc5290aece6d59d404972ad4d3aea1f66576d45`

## 结论

Z6 已具备公开的原厂 S/L 框几何调用、显示 ROI 地址、RAM 诊断代码注入、属性表解析、C3.80 解包与带边界/原字节检查的 Thumb 固件补丁工具。这些基础足以支持有针对性的移植研究。尚未在这些 Z6 源中找到人脸/动物候选列表、识别窗口配置或候选过滤回调的完整映射，因此不能把已有 AF 框演示当成识别区域功能已经实现。

## Z6 AF 几何与显示

1. [focus_display.py:26–48](https://github.com/WonderLantern/z6-qemu/blob/419a1f2a91a1f2d3a0209027c29606475f7fe26f/tools/focus_display.py#L26-L48)
   - 普通 S/L 分支保护变量：`0xC181B828`，非零时拒绝此诊断路径。
   - 诊断临时结构 1088 字节，`+4` 模式值 S=`3`、L=`4`；`+8` 为两个 uint16 的 `720,480` 源视口。
   - 原厂尺寸函数：`0x103679D2`；输出 w/h 于临时结构 `+12`。
   - 原厂中心→矩形函数：`0x103678FC`；输入中心位于 `+16`，输出四个 int16 位于 `+20`。
   - 注意：这是 helper 构造的调用缓冲区布局，尚不能命名为传感器 AF/人脸检测协议包。

2. [nikon-z6.c:2641–2666](https://github.com/WonderLantern/z6-qemu/blob/419a1f2a91a1f2d3a0209027c29606475f7fe26f/qemu/nikon-z6.c#L2641-L2666)
   - 原生显示 ROI 观察地址：`0xC1F97480`，读取 8 字节。
   - 已提交框几何观察地址：`0xC1F9716C`，读取 10 字节；x/y 为开头的 int16，w/h 位于 +6/+8。
   - 此段是在无镜头 fixture 下排除无效左上角框的 scanout 处理；它没有证明这块 ROI 控制识别器的输入窗口。
   - [nikon-z6.c:2544–2589](https://github.com/WonderLantern/z6-qemu/blob/419a1f2a91a1f2d3a0209027c29606475f7fe26f/qemu/nikon-z6.c#L2544-L2589) 注记原厂 `0x102446CE` 提交每 component 10 个 region、`0x10245494` 选择 region0 色彩基址，AF region5 使用绝对色彩地址/位置。

3. [focus_display.py:51–73](https://github.com/WonderLantern/z6-qemu/blob/419a1f2a91a1f2d3a0209027c29606475f7fe26f/tools/focus_display.py#L51-L73)
   - 原厂分配函数 `0x10164A44`；64 字节对齐。
   - D/I cache 服务：`0x100398B0` / `0x10039890`，以 ARM 状态调用。
   - helper 只写 guest RAM，不改 MAIN 指令。它依赖调试器调用上下文，不能直接当实机的 sideload loader。
   - [af_batch.c:16–50](https://github.com/WonderLantern/z6-qemu/blob/419a1f2a91a1f2d3a0209027c29606475f7fe26f/tools/af_batch.c#L16-L50)：GPU 绘制 `0x10431C0F`（Thumb 位已置）、finish `0x104315CB`；锁 `0xC1D75F74`，release `0x10164645`。队列观察 `0xC1D36534`。仅用于 QEMU 诊断批次。

4. 明确的证据边界：[display-counter.md:32–50](https://github.com/WonderLantern/z6-qemu/blob/419a1f2a91a1f2d3a0209027c29606475f7fe26f/docs/display-counter.md#L32-L50) 与 [test_af_display_live.py:61–71](https://github.com/WonderLantern/z6-qemu/blob/419a1f2a91a1f2d3a0209027c29606475f7fe26f/tests/test_af_display_live.py#L61-L71) 仅验证大小、颜色、清除等显示状态；测试结果显式写 `optical_af_verified=False`。绿色框是注入状态。

## Z6 固件解包、属性与注入基础

- [z6_c380_container.py:23–28](https://github.com/sedirk/nikon-z-astro-firmware/blob/2dc5290aece6d59d404972ad4d3aea1f66576d45/tools/fw/z6_c380_container.py#L23-L28) 固定原始容器 34,923,366 字节，MAIN 33,502,842 字节（包含 CRC 两字节），SHA-256 固定。
- [同文件:87–130](https://github.com/sedirk/nikon-z-astro-firmware/blob/2dc5290aece6d59d404972ad4d3aea1f66576d45/tools/fw/z6_c380_container.py#L87-L130) 验证输入哈希、结构、模块边界、容器与模块 CRC；从用户原厂输入恢复 XOR 掩码后解出四模块。
- [build_modified26.py:66–104](https://github.com/sedirk/nikon-z-astro-firmware/blob/2dc5290aece6d59d404972ad4d3aea1f66576d45/tools/build_modified26.py#L66-L104) 以 `0x10070474` 中的两表指针解析 PID：组记录步长28，子项记录16。已有映射例：PID `0x4523`→RAM `0xC24E2AB4`；`0x460B`→`0xC24E2B94`（16B）。这是保存焦点功能的属性，不能据此推定 AF-area 或 face-detect PID 已定位。
- [build_modified26.py:174–258](https://github.com/sedirk/nikon-z-astro-firmware/blob/2dc5290aece6d59d404972ad4d3aea1f66576d45/tools/build_modified26.py#L174-L258) 校验 stock 大小/哈希、117 段 recipe、逐段 before 字节、等长、不重叠、不越界、可选源码重建一致性、CRC，以及字节级反向恢复。其哈希/段数/分类针对 Modified26，开发 AF 补丁时需新 recipe 和新验证目标，不能直接把它当通用补丁加载器。
- [z6_focus_standby_v3.py:76–114](https://github.com/sedirk/nikon-z-astro-firmware/blob/2dc5290aece6d59d404972ad4d3aea1f66576d45/tools/fw/z6_focus_standby_v3.py#L76-L114) 与 [prepare_modified26_lab.py:136–189](https://github.com/sedirk/nikon-z-astro-firmware/blob/2dc5290aece6d59d404972ad4d3aea1f66576d45/tools/fw/prepare_modified26_lab.py#L136-L189) 展示 B.W trampoline、Thumb 发射、指令边界与进入被覆盖指令内部的分支检查。
- 该已有功能使用代码洞 `0x1002E650..0x1002E76C`（284B）；设定洞上界 `0x1002EF00`，Modified26 之后余 1,940B。不能把这点空间当整个固件唯一可用空间，也不能在不审计占用的情况下直接叠加别的补丁。
- 焦点记忆已有 hook：`0x10162CA0`、`0x10162BCE`、`0x10162C2A`、`0x10162D24`；镜头位置查询 `0x1015E84E`、lens ID `0x1015D3E2`、属性查询 `0x1017039E`。它们属于镜头/待机状态机，不是人脸识别回调。

## 32 MiB 容量疑点

**不能根据 QEMU 的 32 MiB ROM 映射判断实机 MAIN 写入槽只有 32 MiB。**

- [nikon-z6.c:3545–3547](https://github.com/WonderLantern/z6-qemu/blob/419a1f2a91a1f2d3a0209027c29606475f7fe26f/qemu/nikon-z6.c#L3545-L3547) 确实创建 `0x02000000` 字节 ROM 映射，属于仿真配置。
- 作者的 [Modified26 updater 审计:28–41](https://github.com/sedirk/nikon-z-astro-firmware/blob/2dc5290aece6d59d404972ad4d3aea1f66576d45/docs/evidence/modified26_updater_audit.json#L28-L41) 给出：
  - native resource descriptor = `0000000000000210000000000000000000009402`
  - MAIN capacity = `43,253,760 = 0x2940000`
  - payload（无 CRC）= `33,502,840`
  - padding = `9,750,920`
- [probe_eg_update_route.py:126–154](https://github.com/sedirk/nikon-z-astro-firmware/blob/2dc5290aece6d59d404972ad4d3aea1f66576d45/tools/fw/probe_eg_update_route.py#L126-L154) 从原厂执行得到的 RESOURCE `0xC252628C + 0x10` 读取 capacity；在 `0x1014A674` 前停住并检查填充。
- [probe_preflash_review.py:15–18,57–83](https://github.com/sedirk/nikon-z-astro-firmware/blob/2dc5290aece6d59d404972ad4d3aea1f66576d45/tools/fw/probe_preflash_review.py#L57-L83) 使用 `CAP=0x2940000`，扇区 `0x20000`，检查 330 扇区的原厂调度；低层 erase/program 是 RAM 模型。
- 因此“只余 51,592 字节”最多是**假设维持 32MiB 软件容器/映射时**的算术结果，不能写作已确认的 Z6 硬件可用空间。上述作者审计也不证明任意追加 9.75MB 的模块可安全启动或映射。
- Z7 loader 是否可按原包移植，仍需重新定位 Z6 scatter/loader/调用点、核对加载与解压目标地址及寿命。现有证据不足以宣称容量迫使整个方案不可行。

## AF 功能移植尚缺的定位

1. Z6 的 AF-area 模式、a4 人脸/人眼/动物模式、相机状态门控的精确 PID 与存储地址。
2. 真正传给检测器的窗口坐标空间、变换及配置函数；区分检测区域、候选过滤区域、屏幕显示框。
3. 人脸/动物候选记录的地址、字段、数量上限、生产者/消费者、跨帧生命周期。
4. Z7 回调在 Z6 的对应函数与调用约定，以及曝光/连拍/回放/视频切换时的失效路径。
5. 与原厂 AF-S/AF-C 和镜头驱动的连接、实时耗时、目标离开框后的恢复行为。
6. 先在离线 fixture 证明坐标与候选过滤，再用实机验证识别和合焦；显示测试不能替代这一步。


