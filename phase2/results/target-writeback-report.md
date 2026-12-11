# Z6 目标写回离线回放结果

日期：2026-12-11。

## 结果

最终 adapter 独立复跑 **18个 unittest 测试方法全部通过**（含参数化子场景），耗时1.230秒。

- adapter：1,192 B，SHA-256 `9f36a14f3680865a126238b8fce1d06f5ca4a8c8e398e33ddf2ce1a7314d292b`。
- 测试文件：`phase2/test_target_writeback.py`，SHA-256 `d6519e1d10c50c644fa2b7f497d8ccfd06a959b4523da1aea15a0f6fe8da3ab2`。
- 原始失败记录：`.private/phase2/target-original-tests.log`。
- 最终记录：`.private/phase2/target-final-tests.log`。
- 复现：项目根执行 `phase1/.venv/Scripts/python.exe -m unittest discover -s phase2 -p test_target_writeback.py -v`。

## 实际执行范围

测试执行了真实生成的 Thumb adapter、真实 Z6 C3.80 几何函数、原厂 AF builder、空队列结果记录选择器及内存复制代码。Python提供夹具与期望值，没有用Python函数代替候选框筛选或目标写入。

覆盖：

1. a4值1/2/3与候选kind值1/2/3组合下，首候选中心在ROI内时发布1个目标。
2. 框外、部分重叠但中心在框外、边界包含、null/零面积/反向ROI、空候选、无效状态与kind。
3. a4关闭、非Wide-L，以及候选生成后实时AF-area/a4变化回到原厂路径。
4. feature关闭和inactive状态的实际 ARM gate 回放，与未patch原厂窗口逐寄存器及目标内存比较。
5. 完整原厂builder执行到return，验证接受、拒绝、a4关闭与原厂回退。
6. preview/frame caller adapter实际传ROI给原厂builder，返回真实续执行点，并保持SP。
7. **同一模拟器先开启接受第一帧，再写 `0x71000004=0`，重新执行原厂builder处理第二帧**。第二帧使用框外候选，原厂行为接受该候选。与从第一帧后状态克隆的未patch原厂实例比较：目标结构、全部16MiB建模RAM、寄存器和stub调用序列完全相同。
8. 非法candidate：null指针、零宽、零高、横向/纵向/双向反向框均被拒绝。

第7项保留了第一帧后原生RAM和夹具状态，没有通过重建新受测实例来模拟开关。未patch实例只作为同输入状态的对照。

## 发现与最小修复审查

未修复版原始回放17个方法中：
- 非法candidate矩形的5个子场景错误发布1个目标。
- null candidate在真实 `0x10163F24` box-center入口触发未映射读取。
- 其余正常行为、原厂回退、完整builder和caller路径均通过。

修复在 `af_subject_inside_roi` 中增加对candidate的同一正面积/非空检查，发生在原生几何调用之前。未新增多候选选择算法。

栈审查：
- 入口依旧 `push {r4, lr}`，8B。
- 新candidate检查位于 `sub sp,#8` 之前；早退直接 `pop {r4,pc}`，没有额外待释放临时空间。
- 有效路径仍分配8B中心临时值，再 `add sp,#8` 与 `pop {r4,pc}`，总栈深保持16B并满足8B对齐。
- null helper测试明确验证SP与r4恢复；非法candidate、完整builder及preview/frame caller测试也验证SP。
- 原有正常输入测试全部继续通过。

## Stub 边界

完整builder与caller测试仅模拟以下接口：

| 地址 | 模拟行为 | 未验证内容 |
|---|---|---|
| `0x10170E06` | 互斥锁成功返回 | 线程竞争与调度 |
| `0x10170DEA` | 解锁成功返回 | RTOS时序 |
| `0x10164BFA` | 仅允许PID1400，返回当前AF-area值；其他PID请求使测试失败 | 完整属性消息系统 |

默认结果队列以真实空链表哨兵初始化，原生队列查询仍执行。候选记录由夹具填入，没有模拟传感器/检测器生产过程。

## 结果边界

- 这些测试证明离线 ARM 路径下目标写回、输入防御与关闭回退成立。
- 当前继承逻辑只检查首候选；后续框内候选不会覆盖首个框外候选，这一行为有明确测试。
- candidate kind未直接当作物种标签。测试没有宣称已经排除人/动物切换时所有陈旧检测结果，也没有覆盖真实多线程跨帧竞争。
- 没有相机连接、物理镜头、真实识别率/合焦率、帧率或刷机测试。
- adapter是Unicorn专用独立payload；原厂固件文件没有被修改，也未生成可供相机更新的镜像。

