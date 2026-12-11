# 多候选布局与发布链审计

日期：2026-12-11。仅静态读取已校验的原厂 Z6/Z7 C3.80 MAIN；本文件不包含固件字节。原始反汇编、窗口证据保留在 `.private/phase3`。

## 结论

候选遍历可以限制在 **81个8B矩形槽** 内，并保留输入record只读。这个数是已核对的结构布局防越界上限，不是相机能检测81个主体的能力声明。超过81应拒绝整个输入，不应截断后继续猜测。

选择第二个或后续候选后，publisher不能再跳入原来固定读取 `record+0x38` 的路径。Wide-L命中应填好原有输出header/尺寸，携带选中的矩形指针进入新核实的 `0x1016E619` Thumb续执行点，复用原厂memcpy、解锁和返回。Auto保留原厂路径。

## 候选记录

原厂代码证据：

| 内容 | 布局 | 指令证据 |
|---|---|---|
| 候选数 | u32 `+0x2C` | `0x1016A44A` 读取，随后写入输出的两个计数 |
| 矩形数组 | `+0x38`，stride=8 | `0x1016E6EA..0x1016E700` 的移位索引与8B复制循环 |
| 独立选中框 | 8B `+0x2C0` | `0x1016A574`、`0x1016E610` 等独立访问 |
| 共享状态 | u8 `+0x20/+0x21/+0x22/+0x23` | `0x1016E6A8..0x1016E6C4` 在循环外各复制一次 |
| 其他共享字段 | u32 `+0x24/+0x28/+0x30` | `0x1016E6C8..0x1016E6DA`，语义未命名 |
| 坐标空间尺寸 | 两u16 `+0x34/+0x36` | publisher `0x1016E5DE..0x1016E5EA` |

容量计算：`(0x2C0 - 0x38) / 8 = 81`。索引80覆盖 `+0x2B8..+0x2BF`；索引81将越入独立选中框。输出目标结构也有 `+4..+0x28B` 的81个槽，后接 `+0x28C` count字段，为另一个布局交叉检查。

copy路径在矩形循环之后单独复制 `+0x2C0`（`0x1016E702..0x1016E70A`）。已审计的builder、record-copy和publisher路径未访问独立的per-candidate元数据；kind明确是record级 `+0x21`。不得把kind数值自行命名为某一物种，也不得为了选择第N个框而整体平移record指针或重排原数组。

完整记录还被 `0x1016E736..0x1016E73E` 以0x610B复制入队，说明它包含更多状态。此次不解释全部检测器生产数据；选中框、焦点索引等后续区域应保持不变。

## Publisher精确ABI

函数入口 `0x1016E552`：r0为16B输出缓冲，随后r5保持该地址；压栈24B。原厂从空队列回退到 `0xC235318C` 默认record，并从 `0xC23510E4+0x74` 复制12B普通区域资料到栈；`sp+4` 是ROI。

原路径：
- `0x1016E5AA..0x1016E5C0` 将record的kind/state/aux写入out+1/+2/+3。
- state=0、kind=1/2分支到 `0x1016E5DE`。
- **`0x1016E5E4` 无条件令r1=record+0x38，重新取第一个矩形。**
- state=1的另一分支可读取record+0x2C0，属于独立选中/跟踪框路径，本次Wide-L选择器应继续排除该状态。

Wide-L命中后进入新续执行点前必须满足：

| 项目 | 值 |
|---|---|
| out+0 | 原厂已经写好的AF-area=4 |
| out+1/+2/+3 | 原record +0x21/+0x20/+0x22 |
| out+4..7 | 原record +0x34..37的尺寸 |
| r1 | helper返回的所选8B矩形指针 |
| r2 | 8 |
| r3 | out+8 |
| r4/r5 | 保持原record/out指针 |
| SP | 保持原厂publisher栈帧，没有遗留新增分配 |

新映射：Z7 Thumb `0x1016E097` → Z6 Thumb `0x1016E619`。两份原厂各16B/6条指令已核对，地址标准化后相同：
`mov r0,r3 → 原厂memcpy → 载入mutex → +0x24 → unlock → pop返回`。

原始16B窗口和各自输入哈希在 `.private/phase3/publish-continuation-evidence.json`。这必须作为**新增显式native reference**校验并记录，不能冒充第一阶段已有38项映射之一。

## 另一处固定首框消费者

`0x1016D664` 位于外围函数 `0x1016D55A`，也读取record+0x38，但对当前Wide-L路径不会到达：

1. `0x1016D5CA..0x1016D5D2` 读取真实PID1400 AF-area。
2. `0x1016D5F8..0x1016D602` 将area、record state、kind传给分类函数 `0x101701DE`。
3. 分类函数先比较area与6；任何非Auto模式直接返回4，尚未读取state/kind分支。
4. `0x1016D610` 的五项TBB目标依次为 D634、D660、D66E、D67C、D68A；返回4进入普通ROI处理 D68A。
5. 只有Auto + state0 + kind1才进入class1的D660/D664首框复制。

因此，保持live AF-area=4的本补丁不必为了此消费者修改record。Auto仍按原厂取首框，符合原厂回退要求。此结论范围是明确的属性分支和本地控制流，不涵盖所有调度器/回调图或物理输出路径。

## 标准显示链与一致性要求

原builder将选中的矩形写入target+4，也就是display packet+0xA0；target的两个计数对应packet+0x328/+0x348。原生中心更新函数 `0x1016A17C` 在subject状态下从target+4计算中心，不重新读取record首框。

建议独立ARM用例同时比较：
- builder目标框；
- 标准display packet框/中心；
- publisher输出框；
- 原record全部内容保持原样。

三个入口使用同一record与ROI时，按原顺序找“第一个有效且中心在ROI内”的策略应得到同一框。不同帧/不同ROI输入可能产生不同选择；本阶段不加入跨帧共享选中状态。

## 审计产物

- `phase3/results/candidate-layout-review.json`：结构、容量边界、publisher ABI和局部分支证据。
- `phase3/audit_candidate_layout.py`：只读可复现审计，固定两份MAIN哈希。
- `.private/phase3/publish-continuation-evidence.json`：新续执行点原始窗口。
- `.private/phase3/candidate-native-audit.txt`：私有反汇编检索材料。

本次没有编辑adapter或测试文件。

## 实现交叉审查（已完成）

审查源码：`phase3/src/wide_area_af_z6.S`，SHA-256 `06c7f7f2a1f7c57a89a119261ae4f68085247fcc7ded1f2bbb9ba13de8085b7a`。对应独立payload 1,276B，SHA-256 `18ba081ed6216f073780aca6a4e8472f7f6d20ab20f12d01f3783b1f21bd285c`。

未发现需要修改的实现问题，核查范围：

- helper（源码551行起）先检查record非空、ROI有效、count非零，再以**无符号** `bhi` 拒绝count>81；零值和0xFFFFFFFF均不会进入遍历。
- 循环只对 `record+0x38+8*i` 读取矩形；保留producer顺序，遇到第一个正面积且中心在ROI内的框即返回。没有改写record或selected-box。
- helper保存r4/r5/r6/LR共16B；r7-r11不使用。嵌套旧helper最多再用16B，最大新增调用栈32B，始终8B对齐；每个退出分支均对称pop，r4-r11和SP保留。
- select（265行起）将返回指针暂存r2；后续元数据读取不覆盖r2，最终从该指针复制8B到目标+4；计数仍为1，使用record共享kind。
- publisher（305行起）保持r4原record指针，选择成功后只填out header/尺寸；selectedptr保存在r1，后续只使用r0读取元数据，不会覆盖该指针。r2=8、r3=out+8，SP没有新增未释放分配，符合E619原生tail ABI。
- Auto分支仍直接进入E5AB；未命中仍进入原普通区域路径。共享helper之外的CV、显示函数源内容与第二阶段保持一致。
- generator对每个替换点要求唯一命中；检查原38项reference与13hook，允许新增地址集合仅多E619，并用两份MAIN固定哈希、各16B原窗口及独立证据文件进行校验。新reference单独写入 `additional_native_references`。
- 输入record级的kind/state/aux没有被伪造为每候选物种信息。

此部分是静态交叉审查；ARM回归与三条输出的一致性由独立测试套件报告。


