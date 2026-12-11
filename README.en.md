# Nikon Z6 (Gen 1, C 3.80) Custom Wide-Area AF Firmware Patch

[中文](README.md)

This repository is an independent open-source research project targeting the **original Nikon Z6 (Gen 1, firmware C 3.80)**.

**This repository does NOT contain or redistribute any Nikon stock firmware or modified `.BIN` files.** Users must obtain the official `Z_6_0380.bin` directly from Nikon's Download Center and run the included local patching tool (or build from source) to generate a verified `EG162080.BIN` locally.

**EXPERIMENTAL FIRMWARE CARRIES RISK OF DATA LOSS, FREEZES, VOIDED WARRANTY, OR PERMANENTLY BRICKING YOUR CAMERA. USE ENTIRELY AT YOUR OWN RISK.** See [RISK_NOTICE.md](RISK_NOTICE.md).

---

## Features

Implemented as resident Thumb-2 ROM-cave patches on Nikon Z6 C 3.80 with **zero NVRAM / EEPROM / menu-table / scatter-table modifications**:

1. **Wide-Area AF (L) Face / Eye / Animal Subject Detection** (Phase 4, hardware-verified)
   - Enables native `a4` human (face/eye) and animal subject detection inside `Wide-area AF (L)`, preserving native primary/secondary subject boxes and switching behavior.
2. **Custom Wide-Area AF (L) Box Size** (Phase 5, hardware-verified)
   - In **Live View + Wide-area AF (L)**:
     - **Hold `OK` + Main Command Dial**: adjust odd Width `W ∈ {1, 3, ..., 21}`;
     - **Hold `OK` + Sub Command Dial**: adjust odd Height `H ∈ {1, 3, ..., 13}` (vertical-grip main/sub dials also supported);
   - **Hard Safety Cap**: strictly enforces `W × H ≤ 50` (35 safe odd shapes), staying strictly within the native 50-entry PDAF candidate buffers (`0x1018A7B2`) with zero overflow risk;
   - **Dial Isolation**: intercepts dial deltas upstream at the unified dispatcher (`0x1008FE84`) while holding `OK` in Wide-L so aperture and shutter speed do not change simultaneously;
   - **Volatile RAM State**: custom dimensions live only in boot-zeroed RAM (`0xC1900F80`); power-cycling always restores stock `5×5` Wide-L with zero persistent writes.

---

## Quick Start (Local Patcher — No Compiler Needed)

### Option A: GUI Patcher (Windows / macOS / Linux, Python 3.10+ stdlib only)

1. Download the official Nikon Z6 **C 3.80** firmware (`Z_6_0380.bin`) from [Nikon Download Center](https://downloadcenter.nikonimglib.com/en/products/492/Z_6.html).
2. Run the local GUI patcher:
   ```bash
   python tools/z6_patch_gui.py
   ```
   (Or run the packaged single-file `Z6_CustomWideAF_Patch_v1.0.exe` on Windows if provided in Releases.)
3. Select your official `Z_6_0380.bin` and an output folder, review and accept the risk notice, and let the tool verify stock SHA-256, apply the delta patch, and verify the output SHA-256 and CRC-16/XMODEM before saving `EG162080.BIN`.

### Option B: CLI Patcher (Cross-Platform, Zero External Dependencies)

```bash
python tools/z6_patch_cli.py --source /path/to/Z_6_0380.bin --output ./out
```

---

## Flashing Instructions & Safety Checklist

Flashing modified firmware can permanently brick your camera and there is no verified emergency recovery procedure. Read [RISK_NOTICE.md](RISK_NOTICE.md) first.

1. Confirm your camera is an **original Nikon Z6 (Gen 1)** currently running **C 3.80**, **without** the paid RAW video upgrade.
2. Use a fully charged genuine battery and attach either a **native Nikon Z lens or no lens** (**never flash with third-party lenses or adapters attached**).
3. Verify that your locally generated `EG162080.BIN` matches the exact reference SHA-256 below:

| File | Size | Reference SHA-256 | CRC-16/XMODEM |
| --- | --- | --- | --- |
| Stock `Z_6_0380.bin` | `34,923,366 B` | `ff978ffdf77c58c0b861a06e16d432d5886969f3cdd05d62f6c8e82e8a4cea54` | — |
| Generated `EG162080.BIN` | `33,502,842 B` | `de473a1c951ed9ddbbd62e02762807f0a51b977415523b45896c9995059e1460` | `0xf73b` (rem `0`) |

4. Copy `EG162080.BIN` to the root of a backed-up memory card, safely eject it, and insert it into the powered-off camera.
5. Power on, open **Setup Menu → Firmware version → Update**, confirm the target version displays `3.80`, and start the update. Do not power off, press buttons, or remove the card until prompted.
6. To revert to stock firmware at any time, simply flash the official `Z_6_0380.bin` from Nikon.

---

## Building & Verification from Source (Developers)

Place your official `Z_6_0380.bin` at `.private/firmware/Z_6_0380.bin` (ignored by `.gitignore`), and set up a Python environment with `capstone`, `unicorn`, and `ziglang`:

```bash
# 1. Build Phase 4 + Phase 5 firmware
python phase5/build_z6_custom_af_firmware.py

# 2. Run Unicorn ARM E2E tests (6/6, incl. 0 dial leak to Exposure Task)
python phase5/test_custom_af_e2e.py

# 3. Run 4-stage automated safety suite (binary integrity, Phase 4 20/20 zero-regression, 630 fuzz trials, 105 native PDAF checks)
python phase5/verify_phase5_safety.py
```

To package a standalone Windows x64 patcher executable (contains only the delta patch & verifier, zero Nikon firmware):

```powershell
python -m pip install PyInstaller
python tools/package_windows.py
```

---

## License & Attribution

Original code in this repository is licensed under the [MIT License](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [licenses/](licenses/) for upstream acknowledgements and licenses.
