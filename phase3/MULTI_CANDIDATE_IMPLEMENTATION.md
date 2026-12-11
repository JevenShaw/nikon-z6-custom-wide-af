# 有界多候选区域筛选实现

实现只改第三阶段离线适配器，不改原厂文件或第二阶段基线。

## 共享 helper ABI

`af_find_subject_in_roi(r0=ROI, r1=record)` 返回首个命中矩形的地址，未命中返回0。

- ROI和候选均为4个signed 16-bit的XYXY，必须满足x0<x1、y0<y1。候选零面积或反向时跳过。
- null ROI、null record、无效ROI、count为0或count>81时返回0。
- count来自record+0x2C，矩形从+0x38开始，stride为8。索引80结束于+0x2BF；+0x2C0是独立选中框，不能作为第82个候选。81是布局防越界界限。
- 顺序不变，首次有效且中心位于ROI内立即返回；中心计算和边界判断继续调用原厂几何函数。
- 保持r4–r11与SP；r0–r3/r12/LR/APSR属于调用者易失状态。helper不读取模式、a4、record状态或kind，模式门控由两个调用者负责。
- 仅读取候选数组。数组是内嵌矩形而非指针列表；全零项属于零面积矩形，并无独立的NULL元素指针。

## 选择与发布保持一致

`af_select_subject` 保留Wide-L、合法a4、state=0、kind1..3的现有门控。它调用共享helper，将返回矩形复制到目标+4，设置target_count/subject_count为1，记录共享kind。没有命中则走原有回退。

`af_publish_subject` 保留Auto原路径及Wide-L的既有state/kind门控（state=0、kind1/2）。Wide-L调用同一个helper，不再让原厂路径重新选择record+0x38。

命中后的发布ABI：

| 项目 | 值 |
|---|---|
| out+0 | 原厂入口已写入的AF区域值，保持不变 |
| out+1/+2/+3 | record+0x21/+0x20/+0x22：共享kind/state/aux |
| out+4/+6 | record+0x34/+0x36：主体坐标空间 |
| r1 | helper返回的矩形指针 |
| r2 | 8 |
| r3 | out+8 |
| r4/r5 | 原record/out，保持 |
| SP | 原publisher栈帧，无新增保留分配 |
| continuation | Z6 Thumb 0x1016E619；原厂mov r0,r3→memcpy→unlock→pop |

新增续执行对应Z7 0x1016E097。构建器检查两MAIN的已知SHA-256和各自16B原始窗口，并与独立`.private/phase3/publish-continuation-evidence.json`核对。manifest记录额外映射及证据散列。

候选kind/aux在已审核结构中属于整份record，未发现每个矩形独立的metadata；实现不会猜测额外标签。

## 生成与后续验证

生成器从固定上游文件、第一阶段地址profile与第二阶段候选矩形校验生成本实现；仅允许识别过的基线或第二阶段源码受控升级，拒绝其他手改。

本笔记描述实现，不代替ARM测试结果。重点回归为后续命中、按原序优先、无效项跳过、边界81/82、列表只读、寄存器/栈契约，以及原厂publisher尾部实际输出所选矩形。模式/状态并发和真实检测器生命周期仍属于后续验证范围。
