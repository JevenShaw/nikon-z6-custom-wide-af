"""Package the Z6 C 3.80 local patcher GUI as a standalone Windows x64 executable (no Nikon ROM included)."""
from __future__ import annotations

import argparse
from importlib.metadata import distribution
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
NAME = "Z6_CustomWideAF_Patch_v1.0"
DELTA_PATH = ROOT / "tools" / "z6-c380-custom-wide-af-delta.json"
ZERO_SAMPLES = ROOT / "phase1" / "tools" / "z6-vendor" / "z6_c380_zero_samples.json"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / ".private" / "dist" / "z6-custom-wide-af",
        help="New output directory for the standalone EXE",
    )
    args = parser.parse_args()

    if sys.platform != "win32" or platform.machine().lower() not in {"amd64", "x86_64"} or sys.maxsize <= 2**32:
        parser.error("Packaging requires 64-bit Python on Windows.")
    if not DELTA_PATH.is_file():
        parser.error(f"Missing delta file: {DELTA_PATH}")

    output = args.output.resolve()
    if output.exists():
        parser.error(f"--output already exists: {output}")

    private = ROOT / ".private"
    private.mkdir(exist_ok=True)
    with TemporaryDirectory(prefix="package-z6-", dir=private) as temporary:
        work = Path(temporary)
        licenses = work / "licenses"
        shutil.copytree(ROOT / "licenses", licenses)
        for name in ("LICENSE", "THIRD_PARTY_NOTICES.md", "RISK_NOTICE.md"):
            shutil.copyfile(ROOT / name, licenses / name)

        pyinstaller = distribution("PyInstaller")
        for file in pyinstaller.files or ():
            if file.name.lower() in {"license.txt", "copying.txt"}:
                shutil.copyfile(pyinstaller.locate_file(file), licenses / f"PyInstaller-{file.name}")

        python = Path(sys.base_prefix)
        for file in (python / "LICENSE.txt", python / "tcl" / "tk8.6" / "license.terms"):
            if file.is_file():
                shutil.copyfile(file, licenses / file.name)

        env = dict(os.environ, PYINSTALLER_CONFIG_DIR=str(work / "cache"))
        for variable, name in (("TCL_LIBRARY", "tcl8.6"), ("TK_LIBRARY", "tk8.6")):
            path = python / "tcl" / name
            if path.is_dir():
                env.setdefault(variable, path.as_posix())

        subprocess.run([sys.executable, "-c", "import tkinter; tkinter.Tcl()"], env=env, check=True)
        subprocess.run(
            [
                sys.executable,
                "-m",
                "PyInstaller",
                "--onefile",
                "--windowed",
                "--noupx",
                "--name",
                NAME,
                "--distpath",
                str(output),
                "--workpath",
                str(work / "build"),
                "--specpath",
                str(work),
                "--paths",
                str(ROOT / "tools"),
                "--paths",
                str(ROOT / "phase1" / "tools" / "z6-vendor"),
                "--add-data",
                f"{DELTA_PATH}:.",
                "--add-data",
                f"{ZERO_SAMPLES}:.",
                "--add-data",
                f"{licenses}:licenses",
                str(ROOT / "tools" / "z6_patch_gui.py"),
            ],
            cwd=ROOT,
            env=env,
            check=True,
        )

    print(output / f"{NAME}.exe")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
