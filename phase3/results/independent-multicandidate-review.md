# 多候选区域筛选：独立 ARM 回归与交叉审查

最终载荷：1,276 字节；SHA-256 `18ba081ed6216f073780aca6a4e8472f7f6d20ab20f12d01f3783b1f21bd285c`。

独立测试文件 `phase3/test_multicandidate.py` 的 **16 个测试方法全部通过**；原 13 个 hook 的 **2,160 个关闭／未激活差分子场景仍全部通过**。可复现命令：

```powershell
phase1/.venv/Scripts/python.exe phase3/test_multicandidate.py
phase1/.venv/Scripts/python.exe phase3/test_fallback.py
```

## 独立期望与内存约束

Host oracle 独立表达需求：有效 signed XYXY、中心向零截断、ROI 边界包含、原顺序首个有效框内候选。覆盖首外后二／三内、前项非法后项有效、多项有效保持顺序、全外、零宽／高／反向框、负坐标、signed 极值、64 组固定种子的列表。

候选上界为已审计的 **81 条存储布局**：列表从 record `+38` 起，每条 8 字节，第 81 条结束于 `+2BF`；`+2C0` 是独立 selected box，不属于列表。这不是检测器能识别 81 个主体的能力声明。

- helper 每次使用末尾贴着未映射下一页的 record；增加 read hook 检查逻辑列表边界。
- count 为 0、82、`7FFFFFFF`、`80000000`、`FFFFFFFF` 时，候选数组本身位于未映射页，确保在读候选前拒绝。
- 最大 count 81 时分别测试末项命中和全部拒绝，没有第 82 条读取。
- 每次断言完整 record/header/list 及 ROI 只读、r4–r11 和 SP 保持、调用者栈 canary 不变。
- helper 没有外部 Python stub；原厂 center/point-in-box 指令实际执行。

## 真实消费者一致性

以相同候选列表运行原厂 builder `1016A326` 和原厂 getter `1016E552` 至真实返回，比较结果计数、选中 XYXY 和输入列表。范围包含第 2／3 条及第 81 条命中、首项优先；a4=1/2/3、record kind=1/2，未给各候选虚构 species。

Getter 逐项验证 16 字节输出：mode=4、kind、state=0、aux=7、720×480 空间与同一选中矩形；r4–r11/SP 恢复。全外、count0、count82 和 FFFFFFFF 走回退后，输出和返回值与未安装分派的原厂 Wide-L getter 相同。

完整消费者只 stub 三个外部服务边界：mutex lock、mutex unlock、PID1400 scalar getter；候选查找、几何计算、目标写入、getter 的原厂 memcpy/unlock 尾部都运行真实指令。

## 显示数据一致性与一次夹具修正

原厂 builder 的真实输出放于 packet `+9C`，其目标矩形自然位于 `+A0`。随后执行实际 `af_display_subject` 与原厂分类函数，确认显示适配器返回 `packet+A0`，内容与 builder/getter 选框一致。

初次测试失败的原因是夹具遗漏原厂 caller 预先拷入的坐标空间尺寸，令 `+9C/+9E=0`。第一阶段已证明 caller 先复制 `2B8` 字节工作区再调用 builder；builder 写计数和矩形，保留原空间头。修正是在调用 builder **之前**提供该头，没有放宽断言或修改实现。修正后的显示回归通过。

此项覆盖显示数据与分类入口，未回放完整 LCD 像素绘制，也没有进行镜头或相机测试。

## 实现审查

`af_find_subject_in_roi` 在 count=0 或 unsigned count>81 时拒绝，循环在每次失败后推进 8 字节并递减，结束前不读取下一条；callee-saved 寄存器和栈成对保存恢复。select 直接复制 helper 返回地址的矩形；publish 保留 record 级 metadata，并将返回地址交给原厂 memcpy。两条调用链均不把被选项写回列表首项，避免修改原厂候选缓存。

本轮未发现需修改实现的问题。尚未验证识别模型输出、候选列表的异步生命周期、真实调度竞争或光学合焦。
