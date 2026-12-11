"""Standalone Windows/Tkinter local patcher GUI for Nikon Z6 (Gen 1, C 3.80) Custom Wide-Area AF."""
from __future__ import annotations

import binascii
import hashlib
import json
from pathlib import Path
from queue import Empty, Queue
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import tkinter as tk
from tkinter import filedialog, font, messagebox, ttk
import webbrowser

if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    ASSETS = Path(sys._MEIPASS)
else:
    ASSETS = Path(__file__).resolve().parent

from z6_delta import apply_delta  # noqa: E402

VERSION = "v1.0"
TITLE = f"Nikon Z6 C3.80 自定义宽区域 AF 固件工具 {VERSION}"
NIKON_URL = "https://downloadcenter.nikonimglib.com/zh-cn/products/492/Z_6.html"
PROJECT_URL = "https://github.com/JevenShaw/nikon-z6-custom-wide-af"
WARNING = (
    "实验性固件可能存在数据丢失、死机、失去官方质保或相机无法启动等风险。"
    "仅适用于初代尼康 Z6（C 3.80，未安装付费 RAW 视频升级）。"
    "如果您选择接受并使用本地生成的固件，出现的任何问题开发者不负任何责任。"
)
OUTPUT_NAME = "EG162080.BIN"
DELTA_NAME = "z6-c380-custom-wide-af-delta.json"


def generate_firmware(source: Path, folder: Path) -> tuple[Path, str]:
    destination = folder / OUTPUT_NAME
    if destination.exists():
        raise FileExistsError(f"此位置已有 {OUTPUT_NAME}，请选择其他保存位置。")

    delta = json.loads((ASSETS / DELTA_NAME).read_text(encoding="utf-8"))
    expected, eg = apply_delta(source, delta)

    with TemporaryDirectory(prefix=".z6-patch-", dir=folder) as temporary:
        candidate = Path(temporary) / OUTPUT_NAME
        candidate.write_bytes(eg)
        saved = candidate.read_bytes()
        digest = hashlib.sha256(saved).hexdigest()
        if digest != expected or binascii.crc_hqx(saved, 0) != 0:
            raise ValueError("生成的固件未通过 SHA-256 或 CRC-16 校验。")
        candidate.rename(destination)
    return destination, digest


class FirmwareApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        root.title(TITLE)
        root.configure(background="#f5f6f8")
        root.resizable(True, False)
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.busy = False
        self.source = tk.StringVar(root)
        self.folder = tk.StringVar(root)
        self.status = tk.StringVar(root)
        self.result: Queue = Queue()
        self.fields: list = []

        family = "Microsoft YaHei UI"
        base_font = font.nametofont("TkDefaultFont")
        base_font.configure(family=family, size=10)
        heading = (family, 18, "bold")
        label = (family, 10, "bold")

        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure("TFrame", background="#f5f6f8")
        style.configure("TLabel", background="#f5f6f8", foreground="#192231")
        style.configure("TEntry", padding=(9, 7), fieldbackground="#ffffff", bordercolor="#aeb9c8")
        style.configure("TButton", padding=(13, 7), background="#ffffff", foreground="#192231")
        style.map("TButton", background=[("active", "#e7edf5")])
        style.configure("Primary.TButton", background="#274e7a", foreground="#ffffff", font=label)
        style.map("Primary.TButton", background=[("disabled", "#626e7c"), ("active", "#1d3d63")])
        style.configure(
            "Link.TButton",
            padding=0,
            relief="flat",
            borderwidth=0,
            background="#f5f6f8",
            foreground="#24548b",
            font=(family, 10, "underline"),
        )
        style.map("Link.TButton", foreground=[("active", "#173a61")])

        panel = ttk.Frame(root, padding=(30, 23, 30, 20))
        panel.grid(sticky="nsew")
        root.columnconfigure(0, weight=1)
        panel.columnconfigure(0, weight=1)

        ttk.Label(panel, text=TITLE, font=heading).grid(row=0, column=0, sticky="w", pady=(0, 20))
        source_label = ttk.Frame(panel)
        source_label.grid(row=1, column=0, sticky="w")
        ttk.Label(source_label, text="原厂固件 (Z_6_0380.bin)", font=label).pack(side="left", padx=(0, 9))
        ttk.Button(
            source_label,
            text="尼康下载中心",
            style="Link.TButton",
            command=lambda: webbrowser.open(NIKON_URL),
        ).pack(side="left")

        self.add_path(panel, 2, self.source, "选择文件", self.pick_source)
        ttk.Label(panel, text="输出目录", font=label).grid(row=3, column=0, sticky="w")
        self.add_path(panel, 4, self.folder, "选择位置", self.pick_folder)

        action = ttk.Frame(panel)
        action.grid(row=5, column=0, columnspan=2, sticky="ew", pady=(2, 15))
        self.generate = ttk.Button(
            action,
            text=f"生成 {VERSION} 固件",
            style="Primary.TButton",
            command=self.confirm,
        )
        self.generate.pack(side="left")
        ttk.Label(action, textvariable=self.status).pack(side="left", padx=12)

        ttk.Separator(panel).grid(row=6, column=0, columnspan=2, sticky="ew")
        ttk.Label(
            panel,
            text="功能：宽区域 AF (L) 人脸/人眼/动物侦测 + 按住 OK + 主/副拨盘自定义对焦框尺寸 (W×H ≤ 50)。\n"
            "仅适用于初代 Nikon Z6 C 3.80；刷机风险自负，严禁连接副厂镜头或转接环升级。",
            foreground="#4a5667",
            justify="left",
            wraplength=600,
        ).grid(row=7, column=0, columnspan=2, sticky="w", pady=(12, 6))
        ttk.Button(
            panel,
            text="GitHub 主页",
            style="Link.TButton",
            command=lambda: webbrowser.open(PROJECT_URL),
        ).grid(row=8, column=0, sticky="w")

        root.update_idletasks()
        root.minsize(max(root.winfo_reqwidth(), 670), root.winfo_reqheight())
        self.fields[0].focus_set()

    def add_path(self, panel, row: int, value: tk.StringVar, caption: str, command) -> None:
        entry = ttk.Entry(panel, textvariable=value)
        entry.grid(row=row, column=0, sticky="ew", pady=(6, 18))
        button = ttk.Button(panel, text=caption, command=command)
        button.grid(row=row, column=1, padx=(10, 0), pady=(6, 18))
        self.fields.extend([entry, button])

    def pick_source(self) -> None:
        source = filedialog.askopenfilename(
            parent=self.root,
            title="选择尼康原厂固件 Z_6_0380.bin",
            filetypes=[("固件文件", "*.bin;*.bi"), ("所有文件", "*.*")],
        )
        if source:
            self.source.set(source)

    def pick_folder(self) -> None:
        folder = filedialog.askdirectory(parent=self.root, title="选择输出目录", mustexist=True)
        if folder:
            self.folder.set(folder)

    def close(self) -> None:
        if not self.busy:
            self.root.destroy()

    def modal(self, title: str):
        dialog = tk.Toplevel(self.root)
        dialog.title(title)
        dialog.transient(self.root)
        dialog.resizable(False, False)
        dialog.bind("<Escape>", lambda _event: dialog.destroy())
        panel = ttk.Frame(dialog, padding=(25, 23))
        panel.pack(fill="both", expand=True)
        return dialog, panel

    def show_modal(self, dialog: tk.Toplevel, focus) -> None:
        dialog.update_idletasks()
        x = self.root.winfo_rootx() + (self.root.winfo_width() - dialog.winfo_reqwidth()) // 2
        y = self.root.winfo_rooty() + (self.root.winfo_height() - dialog.winfo_reqheight()) // 2
        dialog.geometry(f"+{max(0, x)}+{max(0, y)}")
        dialog.grab_set()
        focus.focus_set()

    def confirm(self) -> None:
        dialog, panel = self.modal("生成固件确认")
        ttk.Label(
            panel,
            text=WARNING,
            font=("Microsoft YaHei UI", 11, "bold"),
            wraplength=480,
            justify="left",
        ).pack(anchor="w", pady=(0, 21))
        buttons = ttk.Frame(panel)
        buttons.pack(fill="x")
        decline = ttk.Button(buttons, text="不同意并退出", command=self.close)
        decline.pack(side="left")

        def accept() -> None:
            dialog.destroy()
            self.start_build()

        ttk.Button(buttons, text="同意并生成固件", style="Primary.TButton", command=accept).pack(side="right")
        self.show_modal(dialog, decline)

    def show_success(self, path: Path, digest: str) -> None:
        dialog, panel = self.modal("生成成功")
        for caption, value in (("保存路径", str(path)), ("SHA-256", digest)):
            ttk.Label(panel, text=caption).pack(anchor="w")
            field = ttk.Entry(panel, width=68, font=("Consolas", 10))
            field.insert(0, value)
            field.state(["readonly"])
            field.pack(fill="x", pady=(5, 13))
        ttk.Label(
            panel,
            text="请将 EG162080.BIN 复制到存储卡根目录，核对 SHA-256 后在相机菜单中执行固件更新。",
        ).pack(anchor="w", pady=(0, 10))
        close = ttk.Button(panel, text="确定", style="Primary.TButton", command=dialog.destroy)
        close.pack(anchor="e")
        dialog.bind("<Return>", lambda _event: dialog.destroy())
        self.show_modal(dialog, close)

    def start_build(self) -> None:
        source_text = self.source.get().strip().strip('"')
        folder_text = self.folder.get().strip().strip('"')
        if not source_text or not Path(source_text).is_file():
            messagebox.showerror("请选择原厂固件", "请选择有效的原厂 Z_6_0380.bin 文件。", parent=self.root)
            return
        if not folder_text or not Path(folder_text).is_dir():
            messagebox.showerror("请选择输出目录", "请选择已存在的保存目录。", parent=self.root)
            return
        self.set_busy(True)
        self.status.set("正在校验原厂固件并生成补丁…")
        Thread(target=self.build_in_background, args=(Path(source_text), Path(folder_text)), daemon=True).start()
        self.root.after(100, self.check_result)

    def set_busy(self, busy: bool) -> None:
        self.busy = busy
        state = ["disabled"] if busy else ["!disabled"]
        for widget in [*self.fields, self.generate]:
            widget.state(state)

    def build_in_background(self, source: Path, folder: Path) -> None:
        try:
            self.result.put(generate_firmware(source, folder))
        except Exception as error:
            self.result.put(error)

    def check_result(self) -> None:
        try:
            result = self.result.get_nowait()
        except Empty:
            self.root.after(100, self.check_result)
            return
        self.set_busy(False)
        if isinstance(result, Exception):
            self.status.set("生成失败")
            messagebox.showerror("生成失败", str(result), parent=self.root)
        else:
            destination, digest = result
            self.status.set("已生成并通过 SHA-256 / CRC 校验")
            self.show_success(destination, digest)


if __name__ == "__main__":
    app = tk.Tk()
    FirmwareApp(app)
    app.mainloop()
