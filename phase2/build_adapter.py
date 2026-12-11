"""Build a standalone Thumb payload for Unicorn at 0x70000000.

No firmware input is read or written. Output has no Nikon installation header.
Transforms are the pinned native-address mapping and explicitly audited changes.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = ROOT / "z7-source/src/z7_extensions/features/wide_area_af_z7.S"
PROFILE = ROOT / "phase1/z6-af-port-profile.json"
SOURCE = ROOT / "phase2/src/wide_area_af_z6.S"
OUT = ROOT / ".private/phase2"
LOAD_ADDRESS = 0x70000000
UPSTREAM_COMMIT = "2f61604fccf77598248c55c9d4c5424b7e6befc3"
UPSTREAM_SHA256 = "aa649893d57d125748280d89eb30b7a60971b52917742d3998709ad81721d72b"
HELPERS = ("af_subject_inside_roi", "af_display_subject", "wide_subject_enabled",
           "af_validate_roi", "af_append_outline")
ADDRESS = re.compile(r"0x[0-9a-fA-F]{8}\b")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def render_source(*, upstream_only: bool = False) -> tuple[str, dict, dict]:
    original = UPSTREAM.read_bytes()
    if sha256(original) != UPSTREAM_SHA256:
        raise ValueError("Pinned upstream assembly has changed")
    profile_bytes = PROFILE.read_bytes()
    profile = json.loads(profile_bytes)
    if profile.get("upstream_commit") != UPSTREAM_COMMIT or not profile.get("static_mapping_completed"):
        raise ValueError("Unexpected phase-one mapping profile")
    mapping = {int(r["z7"], 0): int(r["z6"], 0) for r in profile["native_references"]}
    original_text = original.decode("utf-8").replace("\r\n", "\n")
    found = {int(x, 0) for x in ADDRESS.findall(original_text)}
    if found != set(mapping):
        raise ValueError(f"Native reference set differs from profile: {found ^ set(mapping)}")
    if len(mapping) != 38 or len(profile["hooks"]) != 13:
        raise ValueError("Unexpected reference/hook counts")
    for row in profile["native_references"]:
        if row["type"] == "code" and not row.get("normalized_equal"):
            raise ValueError("Unverified native code reference")
    replacements = []

    def replace(match: re.Match[str]) -> str:
        old = int(match.group(), 0)
        new = mapping[old]
        replacements.append({"z7": hex(old), "z6": hex(new)})
        return f"0x{new:08x}"

    body = ADDRESS.sub(replace, original_text)
    body = body.replace("Z7 C 3.80 Thumb adapters", "Z6 C 3.80 Thumb adapters")
    body = re.sub(r"\bz7_", "z6_", body)
    changes = []
    if not upstream_only:
        before = """    sub sp, #8
    mov r4, r0
    mov r0, r1
    mov r1, sp
    call z6_box_center
"""
        after = """    mov r4, r0
    mov r0, r1
    bl af_validate_roi
    cbz r0, .Loutside_roi
    sub sp, #8
    mov r1, sp
    call z6_box_center
"""
        if body.count(before) != 1:
            raise ValueError("Audited candidate-validation site is no longer unique")
        body = body.replace(before, after)
        changes.append(dict(id="reject-invalid-candidate-rectangle", function="af_subject_inside_roi",
                            reason="Baseline ARM replay accepted degenerate/reversed candidates and dereferenced a null candidate",
                            behavior="Reject null, zero-area, or reversed candidate rectangles before native geometry calls; preserve stack balance"))
        for name in ("af_display_subject", "wide_subject_enabled", "af_validate_roi"):
            label = f"\n{name}:\n"
            if body.count(label) != 1:
                raise ValueError(f"Unexpected helper label: {name}")
            body = body.replace(label, f"\n.type {name}, %function\n.thumb_func\n{name}:\n")
    behavior = "behavior retained" if upstream_only else "audited candidate validation added"
    header = f"""/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 WonderLantern
 * Derived from WonderLantern/wonder-lantern-z7
 * Upstream commit: {UPSTREAM_COMMIT}
 * Upstream file SHA-256: {UPSTREAM_SHA256}
 * Phase-one profile SHA-256: {sha256(profile_bytes)}
 * Native addresses relocated for Nikon Z6 C 3.80; {behavior}.
 * OFFLINE UNICORN PAYLOAD ONLY. This file is not a camera firmware image.
 * License and inherited attribution: ../LICENSE-WonderLantern.txt and
 * ../LICENSE-Firmware-Extensions-MIT.txt; see ../ATTRIBUTION.md.
 */
"""
    aliases = """
/* Export existing helpers for isolated ARM replay; no added instructions. */
.global af_display_subject
.global wide_subject_enabled
.global af_validate_roi
.global af_append_outline
.set af_append_outline, .Lappend_outline
"""
    if not upstream_only:
        aliases = aliases.replace(".set af_append_outline, .Lappend_outline",
                                  ".type af_append_outline, %function\n.thumb_set af_append_outline, .Lappend_outline")
    provenance = dict(upstream_commit=UPSTREAM_COMMIT, upstream_sha256=UPSTREAM_SHA256,
                      profile_sha256=sha256(profile_bytes), native_reference_count=len(mapping),
                      replacement_occurrences=replacements, behavior_changes=changes,
                      metadata_changes=[] if upstream_only else ["Mark replay helpers as Thumb functions", "Set explicit ELF entry"])
    return header + body + aliases, profile, provenance


def prepare_source() -> tuple[dict, dict]:
    generated, profile, provenance = render_source()
    SOURCE.parent.mkdir(parents=True, exist_ok=True)
    baseline = render_source(upstream_only=True)[0]
    provenance["recognized_baseline_source_sha256"] = sha256(baseline.encode("utf-8"))
    if SOURCE.exists():
        current = SOURCE.read_text(encoding="utf-8")
        if current not in (generated, baseline):
            raise ValueError("Unrecognized adapter edit; only the audited pure-relocation baseline may be upgraded")
    SOURCE.write_text(generated, encoding="utf-8", newline="\n")
    return profile, provenance


def extract_elf(path: Path, required: set[str]) -> tuple[bytes, dict, dict]:
    data = path.read_bytes()
    if data[:7] != b"\x7fELF\x01\x01\x01":
        raise ValueError("Expected little-endian ELF32")
    fields = struct.unpack_from("<16sHHIIIIIHHHHHH", data)
    _, kind, machine, _, entry, _, shoff, _, _, _, _, shentsize, shnum, shstridx = fields
    if kind != 2 or machine != 40 or shentsize != 40:
        raise ValueError("Expected linked ARM ELF32 executable")
    sections = [struct.unpack_from("<10I", data, shoff + i * shentsize) for i in range(shnum)]
    names_section = sections[shstridx]
    strings = data[names_section[4]:names_section[4] + names_section[5]]

    def string(table: bytes, at: int) -> str:
        end = table.find(b"\0", at)
        if end < 0:
            raise ValueError("Unterminated ELF string")
        return table[at:end].decode("utf-8")

    section_names = [string(strings, section[0]) for section in sections]
    index = section_names.index(".text")
    text = sections[index]
    if text[3] != LOAD_ADDRESS or text[1] != 1 or not text[5]:
        raise ValueError("Unexpected payload section layout")
    for i, section in enumerate(sections):
        if i != index and section[2] & 2 and section[5]:
            raise ValueError(f"Unexpected allocated section: {section_names[i]}")
    payload = data[text[4]:text[4] + text[5]]
    symbols = {}
    for section in sections:
        if section[1] != 2:
            continue
        string_section = sections[section[6]]
        symbol_strings = data[string_section[4]:string_section[4] + string_section[5]]
        if section[9] != 16:
            raise ValueError("Unexpected ELF32 symbol size")
        for at in range(section[4], section[4] + section[5], 16):
            name, value, size, info, other, shndx = struct.unpack_from("<IIIBBH", data, at)
            name = string(symbol_strings, name)
            if name and shndx == 0 and info >> 4:
                raise ValueError(f"Undefined external symbol: {name}")
            if shndx == index and name and not name.startswith("$"):
                address = value & ~1
                if LOAD_ADDRESS <= address < LOAD_ADDRESS + len(payload):
                    symbols[name] = address
    missing = required - set(symbols)
    if missing:
        raise ValueError(f"Required payload symbols are missing: {sorted(missing)}")
    return payload, dict(sorted(symbols.items())), dict(entry=entry, text_size=len(payload),
                                                      text_file_offset=text[4])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare-only", action="store_true", help="Only materialize the audited source")
    args = parser.parse_args()
    profile, provenance = prepare_source()
    if args.prepare_only:
        print(f"Prepared {SOURCE}")
        return
    OUT.mkdir(parents=True, exist_ok=True)
    for name in ("cache-global", "cache-local", "tmp"):
        (OUT / name).mkdir(exist_ok=True)
    env = os.environ.copy()
    env.update(ZIG_GLOBAL_CACHE_DIR=str(OUT / "cache-global"),
               ZIG_LOCAL_CACHE_DIR=str(OUT / "cache-local"),
               TMP=str(OUT / "tmp"), TEMP=str(OUT / "tmp"), PYTHONDONTWRITEBYTECODE="1")
    linker = OUT / "adapter.ld"
    linker.write_text("""ENTRY(cv_submit_wide_roi)
SECTIONS {
 . = 0x70000000;
 .text : ALIGN(4) { *(.text .text.*) . = ALIGN(4); }
 /DISCARD/ : { *(.ARM.attributes) *(.comment) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
""", encoding="ascii")
    elf = OUT / "adapter.elf"
    command = [sys.executable, "-m", "ziglang", "cc", "-target", "arm-freestanding-eabi",
               "-mcpu=cortex_a15", "-mthumb", "-nostdlib", "-x", "assembler-with-cpp",
               str(SOURCE), f"-Wl,-T,{linker}", "-Wl,-e,cv_submit_wide_roi",
               "-Wl,--build-id=none", "-Wl,--no-undefined",
               "-o", str(elf)]
    subprocess.run(command, check=True, cwd=OUT, env=env)
    required = {row["name"] for row in profile["hooks"]} | set(HELPERS)
    payload, symbols, elf_info = extract_elf(elf, required)
    binary = OUT / "adapter.bin"
    binary.write_bytes(payload)
    report = dict(format="nikon-z6-offline-af-adapter-v1", scope="Unicorn replay only; not flashable",
                  camera_firmware_image=False, load_address=LOAD_ADDRESS, symbols=symbols,
                  sha256=sha256(payload), elf_sha256=sha256(elf.read_bytes()),
                  source_sha256=sha256(SOURCE.read_bytes()), byte_length=len(payload),
                  compiler=dict(package="ziglang", version=importlib.metadata.version("ziglang")),
                  command=command, provenance=provenance, elf=elf_info,
                  files=dict(source=str(SOURCE), elf=str(elf), binary=str(binary)))
    (OUT / "build.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(dict(load_address=hex(LOAD_ADDRESS), byte_length=len(payload),
                         symbol_count=len(symbols), sha256=report["sha256"], build=str(OUT / "build.json"))))


if __name__ == "__main__":
    main()
