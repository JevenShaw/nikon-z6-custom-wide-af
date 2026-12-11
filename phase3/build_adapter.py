"""Build a standalone Thumb payload for Unicorn at 0x70000000.

Original firmware is read only to verify the new continuation; never written.
Output has no Nikon installation header.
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
SOURCE = ROOT / "phase3/src/wide_area_af_z6.S"
OUT = ROOT / ".private/phase3"
LOAD_ADDRESS = 0x70000000
UPSTREAM_COMMIT = "2f61604fccf77598248c55c9d4c5424b7e6befc3"
UPSTREAM_SHA256 = "aa649893d57d125748280d89eb30b7a60971b52917742d3998709ad81721d72b"
HELPERS = ("af_subject_inside_roi", "af_display_subject", "wide_subject_enabled",
           "af_validate_roi", "af_append_outline", "af_find_subject_in_roi")
MAX_CANDIDATES = 81  # Storage boundary: +0x38 + 81*8 == independent box +0x2C0.
ADDRESS = re.compile(r"0x[0-9a-fA-F]{8}\b")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def audited_publish_continuation(profile: dict) -> dict:
    evidence_path = ROOT / ".private/phase3/publish-continuation-evidence.json"
    evidence_bytes = evidence_path.read_bytes()
    evidence = json.loads(evidence_bytes)
    if not evidence.get("normalized_equal") or evidence.get("window_length") != 16:
        raise ValueError("Unverified independent publisher-continuation evidence")
    windows = {
        "z7": (0x1016E097, "184602f01ced5748243002f04dfc3ebd"),
        "z6": (0x1016E619, "184602f0b2ec5848243002f0e2fb3ebd"),
    }
    records = {}
    for model, (entry, expected) in windows.items():
        original = (ROOT / f".private/firmware/{model}-main.bin").read_bytes()
        digest = sha256(original)
        if digest != profile["inputs"]["main_sha256"][model]:
            raise ValueError(f"Unexpected original {model} MAIN digest")
        offset = (entry & ~1) - int(profile["inputs"]["base"], 0)
        actual = original[offset:offset + len(bytes.fromhex(expected))]
        if actual.hex() != expected:
            raise ValueError(f"Changed {model} result-copy continuation")
        if (int(evidence[model]["address"], 0) != entry or evidence[model]["original"] != expected
                or evidence["inputs"][model] != digest):
            raise ValueError(f"Independent {model} continuation evidence differs")
        records[model] = dict(thumb_address=hex(entry), original_bytes=expected, main_sha256=digest)
    return dict(name="publish_selected_rectangle_copy", **records,
                contract="r1=selected rectangle pointer,r2=8,r3=output+8; native mov r0,r3,memcpy,unlock,pop",
                evidence_file=str(evidence_path.relative_to(ROOT)), evidence_sha256=sha256(evidence_bytes),
                evidence="Original Z7/Z6 publisher tails and independent phase-three candidate-layout audit")


def install_multi_candidate(body: str) -> str:
    replacements = [(
        """    ldr r0, [r6, #0x2c]
    cbz r0, .Lselect_fallback
    ldr r0, [sp, #0x30]
    add.w r1, r6, #0x38
    bl af_subject_inside_roi
    cbz r0, .Lselect_fallback

    movs r0, #1
""",
        """    ldr r0, [sp, #0x30]
    mov r1, r6
    bl af_find_subject_in_roi
    cbz r0, .Lselect_fallback
    mov r2, r0

    movs r0, #1
"""), (
        "    ldrd r0, r1, [r6, #0x38]\n",
        "    ldrd r0, r1, [r2]\n"), (
        """    ldr r0, [r4, #0x2c]
    cbz r0, .Lpublish_area
    add r0, sp, #4
    add.w r1, r4, #0x38
    bl af_subject_inside_roi
    cbz r0, .Lpublish_area
.Lpublish_subject:
""",
        """    add r0, sp, #4
    mov r1, r4
    bl af_find_subject_in_roi
    cbz r0, .Lpublish_area
    mov r1, r0
    /* Preserve the record-wide metadata; only the rectangle pointer changes. */
    ldrb.w r0, [r4, #0x21]
    strb r0, [r5, #1]
    ldrb.w r0, [r4, #0x20]
    strb r0, [r5, #2]
    ldrb.w r0, [r4, #0x22]
    strb r0, [r5, #3]
    ldrh.w r0, [r4, #0x34]
    strh r0, [r5, #4]
    ldrh.w r0, [r4, #0x36]
    strh r0, [r5, #6]
    add.w r3, r5, #8
    movs r2, #8
    resume 0x1016e619
.Lpublish_subject:
""")]
    for before, after in replacements:
        if body.count(before) != 1:
            raise ValueError("Multi-candidate edit site is no longer unique")
        body = body.replace(before, after)
    helper = f"""
/* r0=ROI, r1=record; return the first matching rectangle pointer or zero.
 * Record fields are shared by all rectangles. Never alter the source list.
 * +0x2C0 is a separate selected box, so count>{MAX_CANDIDATES} is rejected.
 * Mode/state/kind gating belongs to the select and publish callers.
 */
.p2align 2
.global af_find_subject_in_roi
.type af_find_subject_in_roi, %function
.thumb_func
af_find_subject_in_roi:
    push {{r4, r5, r6, lr}}
    mov r5, r1
    cbz r5, .Lfind_none
    bl af_validate_roi
    cbz r0, .Lfind_none
    mov r4, r0
    ldr r6, [r5, #0x2c]
    cbz r6, .Lfind_none
    cmp r6, #{MAX_CANDIDATES}
    bhi .Lfind_none
    adds r5, #0x38
.Lfind_next:
    mov r0, r4
    mov r1, r5
    bl af_subject_inside_roi
    cbnz r0, .Lfind_match
    adds r5, #8
    subs r6, #1
    bne .Lfind_next
.Lfind_none:
    movs r0, #0
    pop {{r4, r5, r6, pc}}
.Lfind_match:
    mov r0, r5
    pop {{r4, r5, r6, pc}}

"""
    anchor = "/* r0 = selected AF rectangle, r1 = first subject rectangle (signed XYXY). */"
    if body.count(anchor) != 1:
        raise ValueError("Multi-candidate helper placement is no longer unique")
    return body.replace(anchor, helper + anchor.replace("first subject", "candidate"))


def render_source(*, upstream_only: bool = False, multi_candidate: bool = True) -> tuple[str, dict, dict]:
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
    additional_references = []
    if not upstream_only and multi_candidate:
        additional_references.append(audited_publish_continuation(profile))
        body = install_multi_candidate(body)
        allowed_addresses = set(mapping.values()) | {0x1016E619}
        if {int(x, 0) for x in ADDRESS.findall(body)} != allowed_addresses:
            raise ValueError("Unexpected native reference introduced by phase three")
        behavior = "audited bounded multi-candidate selection added"
        changes.append(dict(id="first-valid-in-roi-candidate", function="af_find_subject_in_roi",
                            behavior="Select the first positive-area rectangle whose center is inside the ROI; keep original order and source bytes",
                            maximum_count=MAX_CANDIDATES, over_limit="reject entire record",
                            capacity_basis="record+0x38,8-byte stride,independent selected box starts +0x2C0; storage bound, not detector capability"))
        changes.append(dict(id="publish-selected-candidate", function="af_publish_subject",
                            behavior="Keep original record-wide metadata/space and publish the selected rectangle via verified native memcpy tail; auto-area unchanged"))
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
                      additional_native_references=additional_references,
                      metadata_changes=[] if upstream_only else ["Mark replay helpers as Thumb functions", "Set explicit ELF entry"])
    return header + body + aliases, profile, provenance


def prepare_source() -> tuple[dict, dict]:
    generated, profile, provenance = render_source()
    SOURCE.parent.mkdir(parents=True, exist_ok=True)
    baseline = render_source(upstream_only=True)[0]
    previous_stage = render_source(multi_candidate=False)[0]
    provenance["recognized_baseline_source_sha256"] = sha256(baseline.encode("utf-8"))
    provenance["recognized_phase2_source_sha256"] = sha256(previous_stage.encode("utf-8"))
    if SOURCE.exists():
        current = SOURCE.read_text(encoding="utf-8")
        if current not in (generated, baseline, previous_stage):
            raise ValueError("Unrecognized adapter edit; only audited baseline/phase-two source may be upgraded")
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
