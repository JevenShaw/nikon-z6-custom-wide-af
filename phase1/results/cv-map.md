# Z6 C3.80 CV 六处 hook 原厂映射

六个 CV hook 与三个核心依赖取得高置信静态对应。本轮只读原厂 MAIN，没有修改固件、生成刷机文件或执行实机/仿真。全部定量记录在 `cv-map.json`；详细反汇编保留于 `.private/analysis/cv-verified-*.txt`。

## Hook 与全部续执行地址

Hook 使用偶数指令地址；resume 保留 Thumb 位。全部六处是 4 字节窗口；各原始字节及 resume 首指令核对见 JSON。提交 BL 编码不同，实际调用目标已另行核对。

| Hook | Z7 | Z6 | Z7 → Z6 resume |
|---|---|---|---|
| cv_wide_animal_stage | 10073CFE | 10073B82 | 10073D1F→10073BA3；10073D03→10073B87 |
| cv_submit_wide_roi | 10073F96 | 10073E1A | 10073F9B→10073E1F |
| cv_wide_video_window | 100B734A | 100B759A | 100B734F→100B759F；100B7353→100B75A3 |
| cv_wide_detection_window | 100B8F12 | 100B9162 | 100B8F17→100B9167 |
| cv_keep_wide_subject | 100BB242 | 100BB492 | 100BB25B→100BB4AB；100BB247→100BB497 |
| cv_route_wide_subject | 100BB310 | 100BB560 | 100BB315→100BB565；100BB2BD→100BB50D |

三处续执行地址已通过原厂分支交叉复核：Z6 `100BB494` 的 BEQ 实际目标是 `100BB4AA`；`100BB496` 是原厂 `ldr r2,[r2,#0xF4C]`；`100BB562` 的 BNE 实际目标是 `100BB50C`。上表对应 Thumb 地址分别为 `100BB4AB`、`100BB497`、`100BB50D`。

## 核心依赖与比较范围

候选来自多个非重定位指令块的精确匹配，再对有界指令范围比较。仅规范化 branch/call 绝对目标及 PC literal 位移；寄存器、常数、结构偏移保留比较。内部跳转偏移、真实调用目的地址和 literal 值另行记录。TBB 表按数据排除。

| 范围 | Z7 起点 | Z6 起点 | 字节长度 | 指令数 | 结果 |
|---|---|---|---|---|---|
| map_cv_center 完整函数 | 100731C0 | 10073044 | E0 | 78/78 | 规范化一致 |
| detection_window 完整函数 | 100B8DC6 | 100B9016 | 110 | 102/102 | 规范化一致；排除6B表 |
| submit_cv 主体 | 101E9218 | 101EB01C | EA | 99/99 | 规范化一致 |
| submit共享epilogue | 101E9040 | 101EAE44 | 4 | 1/1 | 完全一致 |
| 动物门控块 | 10073C88 | 10073B0C | 9E | 63/63 | 仅相邻全局字段+78→+7C |
| CV提交块 | 10073F84 | 10073E08 | 2A | 19/19 | 规范化一致 |
| 公共initializer完整函数 | 100B722E | 100B747E | 1B8 | 135/135 | 规范化一致；排除26B表 |
| 预览请求清零块 | 10073B2C | 100739B0 | 18 | 8/8 | 规范化一致 |
| 检测窗口调用块 | 100B8ED6 | 100B9126 | B2 | 68/68 | 规范化一致 |
| 保留候选门控块 | 100BB210 | 100BB460 | 4A | 30/30 | 规范化一致 |
| 候选晋升块 | 100BB2FC | 100BB54C | 60 | 38/38 | 规范化一致 |
| frame+EC原生consumer | 10073968 | 100737EC | 3E | 21/21 | 规范化一致 |
| 坐标缩放完整函数 | 10163D20 | 10164188 | 38A | 354/354 | 规范化一致 |

所有比较区域的内部直接跳转目标相对位置一致。规范化相同不表示所有下游硬件操作已经验证。

调用地址应带 Thumb 位：`map_cv_center 100731C1→10073045`，`submit_cv 101E9219→101EB01D`，`detection_window 100B8DC7→100B9017`。公共 initializer 为 `100B722F→100B747F`，预览请求生产者为 `10073B2D→100739B1`。

### 调用图与 literal 证据

- map_cv_center 四处调用对应 `10164166→101645CE`、`10163D20→10164188`（两次）、`100BA5FA→100BA84A`；两个原厂调用点 `10073AEE→10073972`、`10073F6A→10073DEE` 都指向该函数。
- map_cv_center 的 PC-relative load `10073242→100730C6` 分别读取 literal 池 `10073448→100732CC`，其值是 **CV state `A255B0C4→C252ADA0`**，随后两机同样写入 `+F78/+F7A`。
- CV state 在两份 MAIN 各有5处相同角色的 literal：Z7 `10073448,10073A80,10073EAC,10075690,100767A8`；Z6 `100732CC,10073904,10073D30,10075514,1007662C`。
- detection_window 两处原厂全局 literal 为 `A238FA88→C237A608` 和 `A238FFD8→C237AB58`；窗口常数、作业编号 `201/203/206` 和裁切顺序保持。
- 七个原厂作业 `0x200..0x206` 的描述符都保留 `0x1290` 大小并指向公共 initializer。动物作业 `0x206` 的 Z7 initializer 指针槽 `11F589CC` 对应 Z6 `11F516B4`，值为 `100B722F→100B747F`。完整七组记录见 JSON。
- 邻近全局对象 `A18D1B98→C18D1DB0` 的状态字段有 `+78→+7C`：发生于 `10073CDC/10073CE2→10073B60/10073B66`。六个 CV adapter 不直接访问这两条字段，继续执行 Z6 原厂路径即可；无需把该字段按 Z7 偏移写入。它说明不能采用统一地址/结构平移。

## CV request 与 frame 布局

清零和拷贝证明的范围是本次预览生产者及公共 initializer：

1. `10073B2C→100739B0` 函数入口把 `sp+8` 起 `0x2C` 字节清零；Z6 清零函数为 `10170F2C`，可见其 r2 置零后按块写入。
2. `10073F84→10073E08` 的提交块把同一个 `sp+8` 放入 r2，交给 `101E9218→101EB01C`。
3. `100B722E→100B747E` initializer 以长度 `0x2C` 将请求复制到 `job+0x180`；完整135条指令匹配，七个作业描述符均引用该入口。
4. 本生产者写入的原厂 `request+10/+18` 是字节字段；扩展占用的 `+11/+12/+1A` 初值因整块清零而为零，随完整拷贝成为 `job+191/+192/+19A`。尚未证明所有其他 callback 永远不读取这些 padding，不能外推整个异步生命周期。

| 对象 | 已核对字段 | 证据边界 |
|---|---|---|
| Frame context | +130 frame-state；+74 picture descriptor；+8提交参数 | 原厂指针链及提交调用吻合 |
| Frame-state | +20 AF区域；+38 a4 | 生产者、动物门控和initializer原厂读取一致 |
| Frame-state ROI | +E0/+E2尺寸；+E4..+EA signed XYXY | AF侧独立核对：frame+E0的12B→packet+90；即frame+E4框→packet+94 |
| Frame-state另一空间 | **+EC/+EE尺寸对，已映射** | 原生consumer从context+130后取+EC word，坐标缩放函数拆成两个halfword并分别用于两轴除法；它和E0/E2是两组字段，不应混用 |
| Picture descriptor | +22/+24尺寸对 | initializer从context+74拷48B到job+98；native window传job+BA，即descriptor+22 |
| 原厂request/job | 长2C，job+180；job+180/+184上下文；+198原厂字节 | 清零/复制/读取均有实在指令对应 |
| CV state | +F6C enable，+F70 area，+F74转换状态，+F78/+F7A尺寸 | 已检查链中相对偏移保留，绝对基址必须换为C252ADA0 |
| Candidate task | +C主体状态，+10候选结果，+1C frame context，再+130 frame-state | keep/promote原厂指针链吻合 |

## 移植修改与未决项

- 用表内 Z6 地址替换六hook、全部resume、三个调用入口及CV state。六个短窗口的近端跳板、resident dispatch和RAM保留仍要单独设计。
- 当前确认的请求长度、job偏移、图片描述符及主要状态字段可作移植依据。frame+E4矩形已有AF侧交叉证据；frame+EC/+EE已由原生consumer与完整缩放函数确认偏移和尺寸语义。
- 功能仍是原厂窗口平移中心、保留尺寸，再筛选首候选的中心。没有新增任意宽高ROI识别。
- 这轮没有验证所有传递callee、padding全部消费者、任务并发、真实画面坐标、sensor/CV执行或镜头闭环；frame+EC/+EE的上游具体取值生成和生命周期留给执行回放。高置信静态映射不等于补丁已经可运行。

### frame+EC/+EE 的闭合证据

原生consumer范围为Z7 `10073968..100739A6`、Z6 `100737EC..1007382A`（末地址不含），21条指令规范化一致。Z7 `10073992/10073996` 对应Z6 `10073816/1007381A`，依次读取context+130、frame+EC，将该word存到sp+8；r1指向sp+8后调用缩放函数。

缩放完整函数为Z7 `10163D20..101640AA`、Z6 `10164188..10164512`，长度`0x38A`，354条指令规范化完全一致，所有内部直接跳转相对目标一致。它在Z7 `10163D4A/10163D50`（Z6 `101641B2/101641B8`）以`ldrsh`读取`[r1]`、`[r1+2]`，随后Z7 `10163DB6/10163DBC`（Z6 `1016421E/10164224`）分别用这两维进行缩放除法。这确认+EC/+EE的相对布局和坐标尺寸用途，不依赖猜测或统一地址差。

上述结论确认字段映射；没有声称已追完全部上游producer或全部模式下的实际值。私有证据为`cv-verified-frame_ec_native_consumer.txt`及`cv-verified-coordinate_dimension_scaling.txt`。

复核脚本：`phase1/tools/cv_map.py`、`cv_verify.py`、`cv_probe.py`、`cv_report.py`。输入散列、调用目标及literal逐项记录见 `cv-map.json`。
