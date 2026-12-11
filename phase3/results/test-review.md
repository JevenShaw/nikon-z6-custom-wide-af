# 第三阶段 ARM 回归独立互审

结论：新增测试实际执行ARM helper、原厂builder及getter尾部，没有用host oracle代替被测代码。此前提出的getter回退与调用约定覆盖缺口已补齐；本次离线实现无需进一步修改。

## 多候选与边界

`test_multicandidate.py` 的Python oracle只计算期望索引。helper测试没有函数stub，运行已编译载荷及原厂几何函数，检查返回指针、r4–r11、SP、调用者栈、ROI和原record字节。

guard页与内存读hook同时检查逻辑列表边界。count0、82、极大unsigned值不能读取候选区；第81项命中及81项全未命中均覆盖。零面积、反向、signed极值、中心舍入、包含边界和64组固定随机向量覆盖几何规则。列表只读断言可发现原地排序或篡改。

## Builder、getter与显示

- 真实builder执行至返回，检查目标数量及所选后续矩形；getter从原厂`0x1016E552`执行，经publish hook、实际memcpy、unlock至原厂返回。
- 仅mutex和scalar属性查询为声明的stub。没有替代候选筛选、坐标判断或memcpy。
- 新增检查覆盖out+0区域、+1 kind、+2 state、+3 aux、+4/+6尺寸，以及r4–r11/SP恢复。
- 全框外、count0、82及0xFFFFFFFF分别与未安装分派的原厂Wide-L getter作输出和返回值差分，避免对回退中的保留字段作错误假定。
- 第81项不仅在helper测试，还经过真实builder及getter完整路径。
- 显示fixture在builder执行前设置输出空间尺寸，符合原厂frame caller先复制工作区的契约；没有在执行后写入期望矩形。实际builder生成的矩形再进入显示资格适配器和原厂classifier。该检查覆盖数据传递，范围没有扩张成LCD像素或镜头验证。

## 原厂回退

`test_fallback.py` 的2,160场景对全部13hook比较寄存器/APSR及活跃内存写入，无Python callee stub；终点是原厂续执行点或真实callee入口。`test_target_writeback.py` 的“先选后续候选，再关闭功能”场景与原厂builder比较完整输出、整片映射RAM、寄存器及外部服务调用，能发现残留候选排序/改写影响。

## 执行记录及版本

已复核`.private/phase3/multicandidate-independent.log`：16项测试通过；`fallback-report.json`记录同一载荷的2,160场景通过。整体套件最终结果由根任务在冻结测试后重新汇总；本记录不将较早的aggregate结果充当最终结果。

- adapter SHA-256：`18ba081ed6216f073780aca6a4e8472f7f6d20ab20f12d01f3783b1f21bd285c`
- test_multicandidate.py：`38b335248baeb35845725b9939d0d3fa9d49abe7337e53f0171498b830ed5d56`
- test_target_writeback.py：`9fac64bd3f7361932a88c38bb63ab09e887b7a5c1a7c01e21ec35986bdabe38e`
- test_fallback.py：`8297d82c5940576414aa65bf5eb1b41517a5bbd32cd54005bee0d2e42400c00e`

候选生成、真实RTOS交错、模式切换时的生产者生命周期、物理镜头和相机执行仍未由这些离线测试验证。审查期间未修改源码、测试或原厂固件。
