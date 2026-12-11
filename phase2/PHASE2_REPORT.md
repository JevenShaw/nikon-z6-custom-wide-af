# 第二阶段：Z6 C3.80 区域识别适配器与 ARM 离线回放

日期：2026-12-11。**第二阶段完成：已实现 Z6 专用区域识别适配器，框内目标写回与关闭后的原厂回退均通过 ARM 离线回放，并完成独立交叉审查。**

最终统一结果：**27 个测试方法、2,262 个成功子用例，0 失败、0 错误、0 跳过**。其中关闭／未激活差分覆盖 13 个 hook 的 2,160 个场景。共执行 4,438 次有明确停止点的 ARM 回放。输入的 Z6/Z7 原厂包和 MAIN 指纹在运行后再次核验，均保持不变。

## 实现与产物

- [适配器源码](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase2/src/wide_area_af_z6.S)：严格采用第一阶段的 38 处原厂地址映射，保留 13 个区域 AF 入口与原有字段布局。
- [构建脚本](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase2/build_adapter.py)：校验固定上游源码与映射集合，保留许可证和来源；只接受已识别的源代码版本。
- [回放框架](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase2/replay_core.py)：加载原厂 Z6 MAIN 与其 scatter 数据，使用 Unicorn 执行适配器、原厂函数及测试用 ARM 分派。
- 最终载荷：**1,192 字节，18 个符号**；SHA-256：`9f36a14f3680865a126238b8fce1d06f5ca4a8c8e398e33ddf2ce1a7314d292b`。
- ELF、原始载荷、基线版本和详细执行记录保存在 `.private/phase2/`。载荷链接地址 `0x70000000`、分派地址 `0x0FF00000`、控制地址 `0x71000000` 均为模拟器专用夹具地址，未作为实机内存保留方案。

未连接相机、未刷机、未写出 Nikon 更新镜像。原厂文件不会被构建器或回放框架写回；分支注入仅发生在 Unicorn 的内存副本中。

## 框内目标写回验证

[目标写回测试](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase2/test_target_writeback.py)的 **18 个测试方法全部通过**。

实际执行链包括：Z6 适配器 → 原厂中心计算／点在矩形内判断 → 原厂 AF builder → 原厂返回点。预览和拍摄两条 caller 路径均已进入 builder，验证 ROI 参数、目标输出和 SP 恢复。结果检查直接读取目标结构的矩形与计数，没有以显示框作为写回成功的依据。

通过的行为：

- 首候选中心在区域内时，将其 XYXY 写入目标 `+4`，目标数与主体数 `+0x28C/+0x2AC` 置为 1。
- 框外、部分相交但中心在框外、空候选、无效状态、无效区域被拒绝。
- 边界包含策略与原厂几何 helper 一致。
- a4 关闭、非 Wide-L 或消费时模式改变时，进入适当原厂路径。
- 完整 builder 执行到返回后仍保持上述结果。
- 同一模拟器先启用接受第一帧，再关闭功能处理第二帧，与从同一帧后状态复制的未修改原厂基准相比，目标结构、16MiB 建模 RAM、寄存器和外部接口调用序列一致。

完整 builder 的外部模拟边界仅为两个互斥锁接口和 PID `0x1400` 标量属性读取；原厂队列查询、几何判断、内存复制和目标写入执行真实 ARM 指令。候选数据由测试夹具提供，未运行传感器识别器。

## 关闭功能后的原厂回退验证

[独立差分测试](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase2/test_fallback.py)完成 **2,160 个场景，全部通过**：45 种原厂分支／数据组合 × 16 种条件标志组合 × 3 种关闭／未激活状态。

基准执行原厂 Z6 指令；受测侧执行真正的 ARM gate，再回放被覆盖的原指令。每项到达原厂正常续执行点、分支目标或被调函数入口。比较：

- `r0–r12`、`SP`、`LR`、APSR 的 NZCV/Q/GE；
- 原厂 PUSH 后的有效栈、调用者栈、对象数据与全局写入；
- PC-relative literal 解析与原厂分支目的地址；
- 终端 BL 的原始返回 LR 和调用参数。

差分不使用 Python 函数 stub。仅排除已释放、位于最终 SP 以下的 gate 临时栈槽；所有有效栈写入均参与比较。还确认受测入口确实进入分派代码，没有在 gate 入口提前停止。

该结果证明测试分派下的原厂窗口回退等价；实机加载器、缓存一致性、卡模块生命周期和真实多线程调度尚未实现或验证。

## CV 区域链回放

[CV 测试](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase2/test_cv_roi.py)的 **8 个测试方法全部通过**，覆盖六个 CV 入口的启用行为：

- 动物作业、视频窗口、主体保留和候选晋升的区域／a4／CV-enable 条件。
- 原厂检测窗口函数实际执行，适配器替换中心，窗口尺寸保持原厂结果，并按图像尺寸裁剪。
- ROI 中心计算与两次原厂尺寸缩放实际执行，结果正确写入请求 `+0x11/+0x12/+0x1A`，调度参数保持。
- 无效模式、禁用 CV、无效 ROI 或零尺寸输入不添加 ROI。

提交测试将不透明的裁切／旋转服务固定为恒等变换，并用捕获参数的调度器边界替代真实异步提交；未据此认定真实裁切、旋转或任务生命周期已验证。原厂窗口计算测试没有这些服务替代。

## 发现并修复的问题

纯地址移植基线复现了上游缺失的候选有效性检查：5 种零面积／反向候选会被错误写为目标，空候选指针会在原厂中心函数产生无效读取。失败断言和基线日志已保留。

最小修复是在 `af_subject_inside_roi` 中，保存有效 ROI 后，对候选指针及 signed XYXY 正面积再做一次检查，通过后才调用原厂几何函数。早退发生在临时栈分配之前；正常路径最大栈深与 8 字节对齐保持。正常输入、非法候选、完整 builder 与调用路径均复测通过。

另补齐 Thumb 函数符号元数据与显式 ELF 入口，消除链接警告。源码和构建清单记录这些变更；没有新增多候选选择算法。

## 已确认的限制

- 功能仍限原厂标准 **Wide-L**。
- 当前仅筛选**首个候选的中心**。首候选在框外而第二候选在框内时，仍拒绝本次主体选择；测试明确记录此行为。
- 候选 kind 没有被误当作物种标签；尚未证明人／动物模式切换时所有陈旧帧都能排除。
- 未验证识别器真实输出、镜头合焦、AF-C 并发、真实帧率、全部 padding 消费者或实机启动。
- 13 个入口的关闭回退均已覆盖；本轮启用路径的主要验收集中在 CV 接口和 AF 目标写回，未宣称完成 LCD／EVF 图形输出的完整集成验证。

下一阶段可继续处理多候选选择策略、异步帧一致性及 Z6 实机加载器／内存布局；这些事项完成前，当前产物继续用于离线实验。

## 结果文件与复现

- [统一机器结果](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase2/results/test-results.json)
- [统一测试日志](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase2/results/tests.log)
- [目标写回报告](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase2/results/target-writeback-report.md)
- [回退差分报告](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase2/results/fallback-report.md)
- [独立交叉审查](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase2/results/independent-target-review.md)
- [许可与来源](C:/Users/Jevin/Desktop/ai/maintenance/nikon-z6-af-assessment-20261211/phase2/ATTRIBUTION.md)

在项目根目录运行：

```powershell
.\phase1\.venv\Scripts\python.exe phase2/build_adapter.py
.\phase1\.venv\Scripts\python.exe phase2/run_suite.py
```

依赖版本固定在 `phase2/requirements.txt`。构建只生成模拟器载荷；测试只修改模拟器内存。统一结果记录 adapter、源码、测试、工具版本和未改变的原厂输入哈希，全部测试缺失依赖或缺少构建时会失败，不会静默跳过。
