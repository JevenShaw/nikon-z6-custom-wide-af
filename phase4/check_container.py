import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "phase1" / "tools" / "z6-vendor"))
import z6_c380_container as c

raw = Path(__file__).resolve().parents[1].joinpath(".private", "firmware", "Z_6_0380.bin").read_bytes()
print("Outer 32B hex:", raw[:32].hex())
print("Outer 32B repr:", repr(raw[:32]))
body, mods, masks = c.decode_c380_container(raw)
print("Body[:32]:", repr(body[:32]))
for m in mods:
    print(f"  mod {m['name']}: off={m['body_offset']} size={m['size']} sha={m['sha256'][:16]}")
reencoded = raw[:32] + c.apply_mask(body, masks)
print("Exact round-trip match:", reencoded == raw)
