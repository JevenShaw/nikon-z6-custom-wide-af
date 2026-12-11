# AF adapter provenance and licenses

`src/wide_area_af_z6.S` is derived from
[WonderLantern/wonder-lantern-z7](https://github.com/WonderLantern/wonder-lantern-z7),
`src/z7_extensions/features/wide_area_af_z7.S`, commit
`2f61604fccf77598248c55c9d4c5424b7e6befc3`.

Copyright (c) 2026 WonderLantern. The upstream MIT license is preserved in
`LICENSE-WonderLantern.txt`. The upstream inherited MIT attribution for
Z30 Firmware Extensions contributors is preserved in
`LICENSE-Firmware-Extensions-MIT.txt`.

This port replaces native addresses covered by the phase-one mapping,
renames the native Z7 constant identifiers to Z6, and exports existing helper
labels with Thumb metadata for offline replay. The phase-two behavior change
rejects null, zero-area, and reversed candidate rectangles before native
geometry calls; baseline ARM replay demonstrated the missing validation.
Phase three scans the original candidate order for the first valid rectangle
whose center lies inside the ROI and publishes that same rectangle. The list
is never reordered or modified. A count above the audited storage bound of
81 is rejected; this is not a claim that the detector supports 81 subjects.
The build manifest records changes, source and mapping digests, the recognized
phase-two source, and an independently verified native publish continuation.
Unrecognized source edits are rejected. Phase two is left unchanged.
Original MAIN files are read only to verify that continuation's bytes and
provenance. Nikon firmware is not included in this adapter and is not
relicensed by these files.

The standalone ELF/raw text payload is linked at virtual address `0x70000000`
for Unicorn only. It has no Nikon installation header and is not a camera
firmware image. Build products and caches remain in `.private/phase3`.
