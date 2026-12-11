# Z6 C3.80 第三阶段：有界多候选区域筛选

2026-12-11。第三阶段离线实现与回归已完成：首个候选在框外时，按原厂顺序查找后续候选，选取第一个有效且中心位于ROI内的矩形。原始候选列表保持只读。没有连接相机、刷机或生成尼康安装固件。

## 最终结果

| 检查 | 结果 |
|---|---|
| 完整测试套件 | 44项测试通过，失败/错误/跳过均为0 |
| 子场景 | 2,359项通过 |
| ARM执行 | 4,563次回放，125,513条指令 |
| 原厂回退差分 | 全部13个hook，共2,160组通过；包含在上述子场景中 |
| 独立多候选测试 | 16项通过；包含在上述44项中 |
| 原厂Z6/Z7 C3.80文件 | 四份原始封装/MAIN哈希均未改变 |
| 第二阶段基线 | 原源文件与载荷哈希均未改变 |
| 多代理交叉审查 | 原厂布局/ABI审查、实现审查、独立测试及测试互审通过 |

最终载荷为1,276字节，仅供Unicorn，链接地址`0x70000000`。SHA-256：
`18ba081ed6216f073780aca6a4e8472f7f6d20ab20f12d01f3783b1f21bd285c`。

完整计数、逐测试结果、原始固件及源码哈希见[机器可读测试结果](results/test-results.json)，执行日志见[tests.log](results/tests.log)。载荷、ELF、构建manifest与详细ARM轨迹留在项目私有目录`.private/phase3`。

## 实现变化

新增共享函数`af_find_subject_in_roi(r0=ROI,r1=record)`，返回选中矩形指针或0。它依次检查候选，跳过零面积、反向及中心在框外的矩形；多个框同时合格时保留原厂候选排序，采用第一个命中。区域判断继续执行原厂中心计算和点在框内判断，边界包含。

record的count位于`+0x2C`，数组从`+0x38`开始、每项8字节。`+0x2C0`为独立选中/跟踪框，因此81是此次遍历的结构防越界上限；它不表示相机能识别81个主体。count为0或大于81时拒绝筛选，保留回退路径。

修改两条消费路径：

- `af_select_subject`：将helper返回的矩形写入目标`+4`，目标数和主体数均为1。
- `af_publish_subject`：将同一选择策略得到的矩形交给原厂memcpy尾部，避免原来的发布代码再次固定读取首候选。record的kind/state/aux和坐标空间照原值输出。

新增发布续执行映射为Z7 Thumb `0x1016E097` → Z6 Thumb `0x1016E619`。构建器验证两份MAIN哈希、对应16字节窗口与独立审计证据，并将它单独列入`additional_native_references`。原13个hook和38项映射继续保留。

Wide-L的a4门控延续第二阶段；选择路径仍接受kind1..3，发布路径仍接受kind1/2，Auto路径保留原厂逻辑。kind是record级字段，本阶段没有将数值解释为独立候选的物种标签。

## 回放证明了什么

先使用第二阶段载荷复现原问题：第一候选框外、第二候选框内时，目标数仍为0。失败日志保存在`.private/phase3/multi-baseline.log`，最终manifest记录其哈希。第三阶段同一回归通过。

覆盖第二/第三/第81候选命中、首个合格项优先、前项非法、全部框外、负坐标、包含边界、signed极值、64组独立几何oracle，以及count0/81/82/超大unsigned值。未映射guard页和内存读取检查验证遍历边界；同时检查列表只读、r4–r11/SP和调用者栈canary。

完整消费者测试从原厂builder和getter入口运行到真实返回，验证目标写入、输出元数据和后续候选矩形一致；显示测试将实际builder结果送入显示资格函数和原厂分类器，验证读取同一矩形。初次显示测试遗漏原厂caller预填的空间头，已依据原厂复制链在执行前补齐输入；实现及断言保持不变。

完整builder/getter中的mutex与PID1400属性查询是明确声明的外部服务stub；几何、筛选、写入和原厂memcpy实际执行ARM指令。原厂回退差分没有Python callee stub，在原厂续执行点或callee入口比较寄存器、APSR及活跃内存写入。

“先启用并选择后续候选，再在同一模拟器关闭功能”的回归，将下一次原厂builder执行的输出、映射的16MiB原厂RAM、寄存器和外部调用与未打补丁实例逐项比较，结果一致。无命中及异常计数的getter输出也与原厂普通区域回退一致。

## 验证边界与后续工作

输入候选来自离线夹具；没有执行识别模型、传感器和镜头。显示验证覆盖数据传递及分类入口，尚未覆盖完整LCD绘制。builder与getter在同一record/ROI输入下选择一致；不同帧、ROI变化或并发更新的候选生命周期尚未验证，本阶段没有加入跨帧共享选中状态。

下一项实质工作应是候选生产者/队列生命周期、模式切换时序和显示完整调用链的离线验证。当前结果只支持这份离线适配器的上述行为，未给出可刷机结论。

## 复现与文件

在项目根目录运行：

```powershell
.\phase1\.venv\Scripts\python.exe phase3\build_adapter.py
.\phase1\.venv\Scripts\python.exe phase3\run_suite.py
```

构建所需原厂MAIN、固定上游和工具链已保存在本地；生成器及测试均不写入原厂文件。

- [ARM适配器](src/wide_area_af_z6.S)、[构建器](build_adapter.py)、[实现与ABI说明](MULTI_CANDIDATE_IMPLEMENTATION.md)
- [独立多候选测试](test_multicandidate.py)、[目标写回与关闭回归](test_target_writeback.py)
- [原厂布局和实现审查](results/candidate-layout-review.md)
- [独立ARM验证](results/independent-multicandidate-review.md)、[测试互审](results/test-review.md)
- [来源与许可](ATTRIBUTION.md)
