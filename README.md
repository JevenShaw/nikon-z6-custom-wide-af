# Nikon Z6 (Gen 1, C 3.80) Custom Wide-Area AF Firmware Patch

[English](README.en.md)

本仓库是面向 **初代尼康 Z6（C 3.80 固件）** 的独立开源研究项目。

本仓库**不包含任何尼康原厂固件或修改后的 `.BIN` 二进制文件**。用户须自行从尼康官网下载原厂 `Z_6_0380.bin`，在本地运行本仓库提供的补丁工具（或从源码构建），校验原厂固件 SHA-256 后本地生成可刷机的 `EG162080.BIN`。

**实验性固件可能存在数据丢失、死机、失去官方质保或相机无法启动等风险。如果您选择接受并使用本地生成的固件，出现的任何问题开发者不负任何责任。** 详见 [风险说明 (RISK_NOTICE.md)](RISK_NOTICE.md)。

---

## 核心功能

基于初代 Z6 C 3.80 固件，在严格不修改 NVRAM / EEPROM / 菜单表 / Scatter 表的前提下，通过 ROM 空洞常驻代码实现两项核心增强：

1. **宽区域 AF（L）人脸 / 人眼 / 动物侦测**（Phase 4，实机已验证）
   - 在 `Wide-area AF (L)` 模式下启用与原厂 `a4` 一致的人物（人脸/人眼）与动物主体侦测，保留原厂主/副框绘制与切换逻辑。
2. **自定义宽区域 AF（L）对焦框大小**（Phase 5，实机已验证）
   - 在 **Live View + 宽区域 AF（L）** 模式下：
     - **按住 `OK` 键 + 转动主指令拨盘**：调整对焦框奇数宽度 `W ∈ {1, 3, ..., 21}`；
     - **按住 `OK` 键 + 转动副指令拨盘**：调整对焦框奇数高度 `H ∈ {1, 3, ..., 13}`（同时兼容竖拍手柄主/副拨盘）；
   - **安全上限**：严格约束 `W × H ≤ 50`（共 35 种安全奇数尺寸，永不越界原厂 50 点 PDAF 候选缓冲区）；
   - **拨盘防穿透**：按住 `OK` 调框时在上游统一分发点（`0x1008FE84`）拦截拨盘增量，避免同步改动光圈或快门速度；
   - **挥发性状态**：自定义尺寸仅保存在启动清零的 RAM 槽位（`0xC1900F80`），关机重启自动恢复原厂默认 `5×5`，零持久存储写入。

---

## 快速使用（本地打补丁，无需编译环境）

### 方式 A：图形界面工具（Windows / macOS / Linux，Python 3.10+ 标准库即可）

1. 前往 [尼康下载中心](https://downloadcenter.nikonimglib.com/zh-cn/products/492/Z_6.html) 下载初代 Z6 **C 3.80** 原厂固件 `Z_6_0380.bin`。
2. 运行图形界面补丁器：
   ```bash
   python tools/z6_patch_gui.py
   ```
   （若从 GitHub Release 下载了打包好的 Windows 免安装版 `Z6_CustomWideAF_Patch_v1.0.exe`，直接双击运行即可，无需安装 Python。）
3. 选择原厂 `Z_6_0380.bin` 与输出目录，阅读并确认风险提示，程序会自动校验原厂 SHA-256、应用差分补丁并校验生成文件的 SHA-256 与 CRC-16 后保存为 `EG162080.BIN`。

### 方式 B：命令行工具（跨平台，零第三方依赖）

```bash
python tools/z6_patch_cli.py --source /path/to/Z_6_0380.bin --output ./out
```

---

## 刷写步骤与安全注意事项

刷写实验性固件存在变砖风险，目前尚无经过验证的应急恢复方案，请务必先阅读 [RISK_NOTICE.md](RISK_NOTICE.md)。

1. 确认机身为 **初代尼康 Z6**，当前版本为 **C 3.80**，且**未安装付费 RAW 视频升级**。
2. 使用充满电的原厂电池，**仅安装尼康原厂 Z 卡口镜头或不装镜头（严禁连接副厂镜头或转接环升级）**。
3. 核对本地生成的 `EG162080.BIN` 的 SHA-256 与下方参考值完全一致：

| 文件 | 大小 | 参考 SHA-256 | CRC-16/XMODEM |
| --- | --- | --- | --- |
| 原厂 `Z_6_0380.bin` | `34,923,366 B` | `ff978ffdf77c58c0b861a06e16d432d5886969f3cdd05d62f6c8e82e8a4cea54` | — |
| 生成的 `EG162080.BIN` | `33,502,842 B` | `de473a1c951ed9ddbbd62e02762807f0a51b977415523b45896c9995059e1460` | `0xf73b`（余数 `0`） |

4. 将 `EG162080.BIN` 复制到已备份数据的存储卡根目录，安全弹出后在关机状态下插卡开机。
5. 进入「设定菜单 → 固件版本 → 更新」，确认目标版本显示为 `3.80` 后执行更新；更新完成前切勿断电、操作按键或拔卡。
6. 如需随时恢复原厂，直接刷回官网下载的官方 `Z_6_0380.bin` 即可。

---

## 从源码构建与验证（开发者）

将官网下载的原厂 `Z_6_0380.bin` 放入 `.private/firmware/Z_6_0380.bin`（该目录已被 `.gitignore` 排除），准备 Python 虚拟环境（`capstone`、`unicorn`、`ziglang`）：

```bash
# 1. 编译 Phase 4 + Phase 5 固件
python phase5/build_z6_custom_af_firmware.py

# 2. 运行 Unicorn ARM E2E 测试（6/6，含曝光任务队列 0 泄漏验证）
python phase5/test_custom_af_e2e.py

# 3. 运行 4 阶段自动化安全验证（二进制完整性 + Phase 4 20/20 零回归 + 630 轮模糊测试 + 105 项原厂 PDAF 校验）
python phase5/verify_phase5_safety.py
```

如需打包 Windows 单文件免安装工具（用于 GitHub Release，不包含任何原厂固件）：

```powershell
python -m pip install PyInstaller
python tools/package_windows.py
```

产物默认输出到 `.private/dist/z6-custom-wide-af/Z6_CustomWideAF_Patch_v1.0.exe`。

---

## 致谢与许可

本项目源码采用 [MIT License](LICENSE)，上游致谢与第三方许可详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 与 [licenses/](licenses/)。
