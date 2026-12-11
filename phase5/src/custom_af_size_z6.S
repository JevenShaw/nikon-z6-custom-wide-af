/*
 * Phase 5: Nikon Z6 (Gen 1, C 3.80) Custom Wide-Area AF (L) Size Module
 *
 * Resident in verified zero-filled, zero-reference ROM Cave 2 [0x1002D884, 0x1002E018).
 * Works alongside the unmodified Phase 4 Wide-Area AF (L) face/eye/animal adapter in Cave 1.
 *
 * Controls (Zero-Bricking, Volatile RAM-Only State):
 *   - Active ONLY when: Live View screen category == 2, AF display active, af_area == 4 (Wide-L).
 *   - Hold OK (SW1 bit 0x00000001) + Main Command Dial (+0x54): adjust odd Width  W in [1..21].
 *   - Hold OK (SW1 bit 0x00000001) + Sub Command Dial  (+0x58): adjust odd Height H in [1..13].
 *   - Strictly enforces W * H <= 50 (35 safe odd shapes) to stay strictly within the native
 *     50-entry PDAF candidate buffers in 0x1018A7B2 with ZERO buffer overflow risk.
 *   - State lives in boot-zeroed .data padding at 0xC1900F80 (0 ROM refs); cold boot always
 *     restores 100% stock Wide-L (5x5). Zero NVRAM/EEPROM/menu-table writes.
 */

.syntax unified
.cpu cortex-a15
.thumb

/* Verified Z6 C 3.80 RAM addresses */
.equ Z6_CUSTOM_STATE,       0xC1900F80  /* +0: u16 W, +2: u16 H, +4: u8 crop_slot */
.equ Z6_AF_AREA_RAM,        0xC24DE910  /* u8: 4 = Wide-area AF (L) */
.equ Z6_AF_DISPLAY_STATE,   0xC181B7D8  /* +0x6C: u32 AF display active */
.equ Z6_PDAF_WIDE_L_W,      0xC1884E6A  /* u16: native Wide-L PDAF width  (stock 5) */
.equ Z6_PDAF_WIDE_L_H,      0xC1884E6C  /* u16: native Wide-L PDAF height (stock 5) */
.equ Z6_AF_GRID_TABLE,      0xC235195C  /* 8 modes x 9 crops x 28 bytes */
.equ Z6_LIVE_AF_BOX,        0xC235115C  /* 0xC23510E4 + 0x78: int16 x0, y0, x1, y1 */

/* Verified Z6 C 3.80 ROM call/return targets (Thumb bit 0 = 1; ARM memcpy bit 0 = 0) */
.equ Z6_EXP_DISPATCH_THUMB, 0x10130517  /* bl #0x10130516 (Exposure Task dispatch) */
.equ Z6_INPUT_RESUME_THUMB, 0x1008FE89  /* ldr r0, [pc, #0x1dc] right after 0x1008FE84 */
.equ Z6_OSD_STOCK_THUMB,    0x103679D3  /* bl #0x103679d2 */
.equ Z6_OSD_RESUME_THUMB,   0x10367BA5  /* add r2, sp, #0x1c */
.equ Z6_MEMCPY_ARM,         0x10170EC8  /* blx #0x10170ec8 (ARM mode!) */
.equ Z6_RELOAD_RESUME_THUMB,0x10168583  /* ldr r1, [pc, #0x28] */

.equ OK_BUTTON_MASK,        0x00000001  /* SW1 (+0x18) OK_Button (id 0x15) */
.equ MAX_PDAF_POINTS,       50          /* Hard native 0x1018A7B2 buffer capacity */

.text
.align 2

/* =========================================================================
 * Hook 1: custom_input_hook @ 0x1008FE84 (4-byte window: B.W)
 * Universal upstream input entry inside 0x1008FE80 BEFORE BOTH:
 *   [1] Exposure Task dispatch: 0x10130516 -> 0x10090406 -> 0x1012C7D6 -> 0x10130EC2/0x1012B8FC (Shutter/Aperture)
 *   [2] UI / Live View dispatch: 0x1008FCA2 -> 0x10335D2A/0x1026B594 -> 0x1033413E (Key Ring)
 * Displaced: bl #0x10130516 (4 bytes, a0f047fb)
 * Live regs: r0 = r5 = 0x150-byte hw packet ptr (MUST preserve r0, r4..r11, sp; lr is dead)
 * ========================================================================= */
.global custom_input_hook
.thumb_func
custom_input_hook:
    cmp     r0, #0
    beq     .Linput_stock

    /* Gate 1: Live View AF display active (per 0x10368318 & 0x10368404):
     *   [0xC181B7D8 + 0x00] == 2 (AF display state active)
     *   [0xC181B7D8 + 0x28] != 0 (LCD/EVF/HDMI AF overlay enabled; 0 in Menu/Playback/Updater)
     *   [0xC181B7D8 + 0x6C] != 0 (display_packet valid)
     * Note: use ONLY r1, r2, r3, r12 so r0 (hw packet ptr) & r4..r11 stay intact for .Linput_stock!
     */
    ldr     r3, .Laddr_af_display
    ldrb    r1, [r3, #0x00]
    cmp     r1, #2
    bne     .Linput_stock
    ldr     r1, [r3, #0x28]
    cmp     r1, #0
    beq     .Linput_stock
    ldr     r1, [r3, #0x6C]
    cmp     r1, #0
    beq     .Linput_stock

    /* Gate 2: Wide-area AF (L) active ([0xC24DE910] == 4) */
    ldr     r3, .Laddr_af_area
    ldrb    r1, [r3]
    cmp     r1, #4
    bne     .Linput_stock

    /* Gate 3: OK button currently held (SW1 +0x18 bit 0x00000001) */
    ldr     r1, [r0, #0x18]
    tst     r1, #OK_BUTTON_MASK
    beq     .Linput_stock

    /* Gate 4: Main Dial (+0x54/+0x5C) or Sub Dial (+0x58/+0x60) turned */
    ldr     r1, [r0, #0x54]             /* body main dial */
    ldr     r2, [r0, #0x58]             /* body sub  dial */
    ldr     r3, [r0, #0x5C]             /* vpos main dial */
    ldr     r12, [r0, #0x60]            /* vpos sub  dial */
    orr     r3, r3, r1
    orr     r3, r3, r2
    orrs    r3, r3, r12
    beq     .Linput_stock

    /* All gates passed: adjust custom (W, H) safely (24 B push = 8-byte SP aligned) */
    push.w  {r4, r5, r6, r7, r8, lr}
    mov     r5, r0                      /* r5 = hw packet ptr            */
    ldr     r3, [r5, #0x5C]
    add     r4, r1, r3                  /* r4 = main dial delta (Width)  */
    add     r6, r2, r12                 /* r6 = sub  dial delta (Height) */

    ldr     r7, .Laddr_custom_state
    ldrh    r0, [r7, #0]                /* r0 = W */
    ldrh    r1, [r7, #2]                /* r1 = H */
    cmp     r0, #0
    beq     .Linit_default_wh
    cmp     r1, #0
    bne     .Lhave_wh
.Linit_default_wh:
    movs    r0, #5
    movs    r1, #5
.Lhave_wh:
    /* Defensively clamp and ensure odd baseline */
    cmp     r0, #21
    ble     .Lbase_w_ok
    movs    r0, #21
.Lbase_w_ok:
    cmp     r1, #13
    ble     .Lbase_h_ok
    movs    r1, #13
.Lbase_h_ok:
    orr     r0, r0, #1
    orr     r1, r1, #1

    /* Main dial -> Width W in odd [1..21], auto-shrink H if W*H > 50 */
    cmp     r4, #0
    beq     .Lcheck_sub_dial
    blt     .Lw_dec
    adds    r0, r0, #2
    cmp     r0, #21
    ble     .Lw_fit_h
    movs    r0, #21
.Lw_fit_h:
    mul     r2, r0, r1
    cmp     r2, #MAX_PDAF_POINTS
    ble     .Lcheck_sub_dial
    cmp     r1, #1
    ble     .Lcheck_sub_dial
    subs    r1, r1, #2
    b       .Lw_fit_h
.Lw_dec:
    subs    r0, r0, #2
    cmp     r0, #1
    bge     .Lcheck_sub_dial
    movs    r0, #1

.Lcheck_sub_dial:
    /* Sub dial -> Height H in odd [1..13], auto-shrink W if W*H > 50 */
    cmp     r6, #0
    beq     .Lstore_wh
    blt     .Lh_dec
    adds    r1, r1, #2
    cmp     r1, #13
    ble     .Lh_fit_w
    movs    r1, #13
.Lh_fit_w:
    mul     r2, r0, r1
    cmp     r2, #MAX_PDAF_POINTS
    ble     .Lstore_wh
    cmp     r0, #1
    ble     .Lstore_wh
    subs    r0, r0, #2
    b       .Lh_fit_w
.Lh_dec:
    subs    r1, r1, #2
    cmp     r1, #1
    bge     .Lstore_wh
    movs    r1, #1

.Lstore_wh:
    strh    r0, [r7, #0]
    strh    r1, [r7, #2]

    /* Synchronize all 3 layers: grid table, real PDAF RAM, and live box */
    bl      custom_apply_all_crops
    ldrb    r0, [r7, #4]                /* active crop_slot (0..8) */
    bl      custom_sync_pdaf_dims
    ldrb    r0, [r7, #4]
    bl      custom_resize_live_box

    /* Suppress all 4 dial deltas (+0x54/+0x58/+0x5C/+0x60) BEFORE Exposure Task (0x10130516)
     * and UI Task (0x1008FCA2 -> 0x1033413E), then tail-call stock 0x10130516(r5)! */
    movs    r0, #0
    str     r0, [r5, #0x54]
    str     r0, [r5, #0x58]
    str     r0, [r5, #0x5C]
    str     r0, [r5, #0x60]
    mov     r0, r5                      /* restore r0 = hw packet ptr for 0x10130516 */
    pop.w   {r4, r5, r6, r7, r8, lr}

.Linput_stock:
    ldr     r3, .Laddr_exp_dispatch
    ldr     lr, .Laddr_input_resume
    bx      r3


/* =========================================================================
 * Hook 2: custom_osd_size @ 0x10367BA0 (4-byte window: B.W)
 * Displaced: bl #0x103679d2
 * Live regs:
 *   r0 = r5 ([r5+4] = af_area)
 *   r1 = sp+0x34 (u16 vw, u16 vh)
 *   r2 = sp+0x1C (out: u16 w, u16 h)
 *   r3 = r4 (display_packet, [r3+0x3DA] = crop_slot)
 *   [sp+0x14] = projected screen rect (int16 x0, y0, x1, y1)
 * ========================================================================= */
.global custom_osd_size
.thumb_func
custom_osd_size:
    push    {r4, r5, r6, r7, r8, lr}    /* +24 B (8-byte SP aligned): orig sp+0x14 is now sp+0x2C */

    /* Track current crop_slot from [display_packet + 0x3DA] */
    ldrb    r4, [r3, #0x3DA]
    cmp     r4, #9
    bhs     .Losd_crop_done
    ldr     r5, .Laddr_custom_state
    ldrb    r6, [r5, #4]
    cmp     r4, r6
    beq     .Losd_crop_done
    strb    r4, [r5, #4]
    /* If custom size active, re-sync PDAF dims for the newly active crop */
    ldrh    r6, [r5, #0]
    cbz     r6, .Losd_crop_done
    push    {r0, r1, r2, r3}
    mov     r0, r4
    bl      custom_sync_pdaf_dims
    pop     {r0, r1, r2, r3}
.Losd_crop_done:

    /* Only override OSD box size when af_area == 4 (Wide-L) and custom W,H != 0 */
    ldrb    r4, [r0, #4]
    cmp     r4, #4
    bne     .Losd_stock
    ldr     r5, .Laddr_custom_state
    ldrh    r6, [r5, #0]
    cbz     r6, .Losd_stock
    ldrh    r6, [r5, #2]
    cbz     r6, .Losd_stock

    /* Compute projected width/height from original [sp+0x14..+0x1A] (= [sp+0x2C..+0x32]) */
    ldrsh   r5, [sp, #0x2C]             /* x0 */
    ldrsh   r4, [sp, #0x30]             /* x1 */
    subs    r4, r4, r5                  /* w = x1 - x0 */
    ldrsh   r5, [sp, #0x2E]             /* y0 */
    ldrsh   r6, [sp, #0x32]             /* y1 */
    subs    r5, r6, r5                  /* h = y1 - y0 */

    /* Clamp w to [6, vw] and h to [6, vh], even */
    ldrh    r6, [r1, #0]                /* vw */
    ldrh    r7, [r1, #2]                /* vh */
    cmp     r4, #6
    bge     .Losd_w_hi
    movs    r4, #6
.Losd_w_hi:
    cmp     r4, r6
    ble     .Losd_w_even
    mov     r4, r6
.Losd_w_even:
    bic     r4, r4, #1
    cmp     r4, #6
    bge     .Losd_h_lo
    movs    r4, #6

.Losd_h_lo:
    cmp     r5, #6
    bge     .Losd_h_hi
    movs    r5, #6
.Losd_h_hi:
    cmp     r5, r7
    ble     .Losd_h_even
    mov     r5, r7
.Losd_h_even:
    bic     r5, r5, #1
    cmp     r5, #6
    bge     .Losd_write
    movs    r5, #6

.Losd_write:
    strh    r4, [r2, #0]
    strh    r5, [r2, #2]
    pop     {r4, r5, r6, r7, r8, lr}
    ldr     r3, .Laddr_osd_resume
    bx      r3

.Losd_stock:
    ldr     r12, .Laddr_osd_stock
    blx     r12
    pop     {r4, r5, r6, r7, r8, lr}
    ldr     r3, .Laddr_osd_resume
    bx      r3


/* =========================================================================
 * Hook 3: custom_grid_reload @ 0x1016857E (4-byte window: B.W)
 * Displaced: blx #0x10170ec8 (ARM memcpy(0xC235195C, src, 0x7E0))
 * ========================================================================= */
.global custom_grid_reload
.thumb_func
custom_grid_reload:
    push    {r4, lr}
    ldr     r3, .Laddr_memcpy_arm
    blx     r3                          /* run stock memcpy into 0xC235195C */
    ldr     r4, .Laddr_custom_state
    ldrh    r0, [r4, #0]
    cbz     r0, .Lreload_done
    ldrh    r0, [r4, #2]
    cbz     r0, .Lreload_done
    bl      custom_apply_all_crops
    ldrb    r0, [r4, #4]
    bl      custom_sync_pdaf_dims
.Lreload_done:
    pop     {r4, lr}
    ldr     r3, .Laddr_reload_resume
    bx      r3


/* =========================================================================
 * Helper: custom_apply_all_crops()
 * Rewrites mode 4 (Wide-L) crop slots 0..8 in 0xC235195C from mode 1 (Single)
 * ========================================================================= */
.global custom_apply_all_crops
.thumb_func
custom_apply_all_crops:
    push    {r4, r5, r6, r7, r8, r9, r10, r11, lr}
    ldr     r4, .Laddr_custom_state
    ldrh    r8, [r4, #0]                /* r8 = custom_w */
    ldrh    r9, [r4, #2]                /* r9 = custom_h */
    cmp     r8, #0
    beq     .Lcrops_ret
    cmp     r9, #0
    beq     .Lcrops_ret

    ldr     r4, .Laddr_grid_table
    add.w   r5, r4, #252                /* r5 = mode 1 slot 0 */
    add.w   r6, r4, #1008               /* r6 = mode 4 slot 0 */
    movs    r7, #0                      /* crop index 0..8 */

.Lcrop_loop:
    ldr     r10, [r5, #0x14]            /* S.cols */
    ldr     r11, [r5, #0x18]            /* S.rows */
    cmp     r10, #0
    beq     .Lcrop_next
    cmp     r11, #0
    beq     .Lcrop_next

    /* eff_w = min(custom_w, S.cols), odd, >= 1 */
    mov     r0, r8
    cmp     r0, r10
    ble     .Lc_w_odd
    mov     r0, r10
.Lc_w_odd:
    tst     r0, #1
    bne     .Lc_w_ok
    cmp     r0, #1
    ble     .Lc_w_one
    subs    r0, r0, #1
    b       .Lc_w_ok
.Lc_w_one:
    movs    r0, #1
.Lc_w_ok:

    /* eff_h = min(custom_h, S.rows), odd, >= 1 */
    mov     r1, r9
    cmp     r1, r11
    ble     .Lc_h_odd
    mov     r1, r11
.Lc_h_odd:
    tst     r1, #1
    bne     .Lc_h_ok
    cmp     r1, #1
    ble     .Lc_h_one
    subs    r1, r1, #1
    b       .Lc_h_ok
.Lc_h_one:
    movs    r1, #1
.Lc_h_ok:

    /* Copy min_x, min_y, max_x, max_y (8 bytes at +0x00..+0x07) */
    ldr     r2, [r5, #0]
    ldr     r3, [r5, #4]
    str     r2, [r6, #0]
    str     r3, [r6, #4]

    /* Compute custom box_w = S.box_w + (eff_w - 1) * S.step_x, clamped <= max_x - min_x */
    ldrh    r2, [r5, #0x08]             /* S.box_w */
    ldrh    r3, [r5, #0x10]             /* S.step_x */
    subs    r4, r0, #1
    mla     r2, r4, r3, r2              /* bw */
    ldrsh   r4, [r5, #0x04]             /* max_x */
    ldrsh   r12, [r5, #0x00]            /* min_x */
    subs    r4, r4, r12
    cmp     r2, r4
    ble     .Lc_bw_ok
    mov     r2, r4
.Lc_bw_ok:
    strh    r2, [r6, #0x08]
    strh    r3, [r6, #0x10]

    /* Compute custom box_h = S.box_h + (eff_h - 1) * S.step_y, clamped <= max_y - min_y */
    ldrh    r2, [r5, #0x0A]             /* S.box_h */
    ldrh    r3, [r5, #0x12]             /* S.step_y */
    subs    r4, r1, #1
    mla     r2, r4, r3, r2              /* bh */
    ldrsh   r4, [r5, #0x06]             /* max_y */
    ldrsh   r12, [r5, #0x02]            /* min_y */
    subs    r4, r4, r12
    cmp     r2, r4
    ble     .Lc_bh_ok
    mov     r2, r4
.Lc_bh_ok:
    strh    r2, [r6, #0x0A]
    strh    r3, [r6, #0x12]

    /* cols = S.cols - eff_w + 1, rows = S.rows - eff_h + 1 */
    subs    r2, r10, r0
    adds    r2, r2, #1
    str     r2, [r6, #0x14]
    subs    r3, r11, r1
    adds    r3, r3, #1
    str     r3, [r6, #0x18]

.Lcrop_next:
    adds    r5, r5, #28
    adds    r6, r6, #28
    adds    r7, r7, #1
    cmp     r7, #9
    blt     .Lcrop_loop

.Lcrops_ret:
    pop     {r4, r5, r6, r7, r8, r9, r10, r11, pc}


/* =========================================================================
 * Helper: custom_sync_pdaf_dims(r0 = crop_slot)
 * Updates native Wide-L PDAF RAM 0xC1884E6A (W) and 0xC1884E6C (H),
 * strictly enforcing odd eff_w, eff_h and eff_w * eff_h <= 50.
 * ========================================================================= */
.global custom_sync_pdaf_dims
.thumb_func
custom_sync_pdaf_dims:
    push    {r4, r5, r6, lr}
    ldr     r4, .Laddr_custom_state
    ldrh    r1, [r4, #0]                /* custom_w */
    ldrh    r2, [r4, #2]                /* custom_h */
    cbz     r1, .Lpdaf_ret
    cbz     r2, .Lpdaf_ret

    cmp     r0, #9
    blo     .Lpdaf_slot_ok
    movs    r0, #0
.Lpdaf_slot_ok:
    ldr     r4, .Laddr_grid_table
    add.w   r4, r4, #252                /* mode 1 slot 0 */
    movs    r3, #28
    mla     r5, r0, r3, r4
    ldr     r6, [r5, #0x14]             /* S.cols */
    ldr     r3, [r5, #0x18]             /* S.rows */
    cbnz    r6, .Lpdaf_have_entry
    mov     r5, r4                      /* fallback to crop 0 */
    ldr     r6, [r5, #0x14]
    ldr     r3, [r5, #0x18]
.Lpdaf_have_entry:
    cbz     r6, .Lpdaf_ret
    cbz     r3, .Lpdaf_ret
    /* Clamp W <= S.cols, odd, >= 1 */
    cmp     r1, r6
    ble     .Lpw_odd
    mov     r1, r6
.Lpw_odd:
    tst     r1, #1
    bne     .Lpw_ok
    cmp     r1, #1
    ble     .Lpw_one
    subs    r1, r1, #1
    b       .Lpw_ok
.Lpw_one:
    movs    r1, #1
.Lpw_ok:
    /* Clamp H <= S.rows, odd, >= 1 */
    cmp     r2, r3
    ble     .Lph_odd
    mov     r2, r3
.Lph_odd:
    tst     r2, #1
    bne     .Lph_ok
    cmp     r2, #1
    ble     .Lph_one
    subs    r2, r2, #1
    b       .Lph_ok
.Lph_one:
    movs    r2, #1
.Lph_ok:
    /* Defense-in-depth: guarantee W * H <= 50 */
.Lpdaf_cap_loop:
    mul     r0, r1, r2
    cmp     r0, #MAX_PDAF_POINTS
    ble     .Lpdaf_write
    cmp     r2, #1
    ble     .Lpdaf_write
    subs    r2, r2, #2
    b       .Lpdaf_cap_loop

.Lpdaf_write:
    ldr     r4, .Laddr_pdaf_w
    strh    r1, [r4, #0]                /* 0xC1884E6A = eff_w */
    strh    r2, [r4, #2]                /* 0xC1884E6C = eff_h */
.Lpdaf_ret:
    pop     {r4, r5, r6, pc}


/* =========================================================================
 * Helper: custom_resize_live_box(r0 = crop_slot)
 * Resizes live AF box [0xC235115C] around its current center using mode 4
 * table entry for crop_slot, strictly clamped inside [min_x..max_x, min_y..max_y].
 * ========================================================================= */
.global custom_resize_live_box
.thumb_func
custom_resize_live_box:
    push    {r4, r5, r6, r7, lr}
    cmp     r0, #9
    blo     .Lbox_slot_ok
    movs    r0, #0
.Lbox_slot_ok:
    ldr     r4, .Laddr_grid_table
    add.w   r4, r4, #1008               /* mode 4 slot 0 */
    movs    r1, #28
    mla     r5, r0, r1, r4
    ldr     r1, [r5, #0x14]
    cbnz    r1, .Lbox_have_entry
    mov     r5, r4                      /* fallback to crop 0 */
.Lbox_have_entry:
    ldrh    r6, [r5, #0x08]             /* bw */
    ldrh    r7, [r5, #0x0A]             /* bh */
    cbz     r6, .Lbox_ret
    cbz     r7, .Lbox_ret

    ldr     r4, .Laddr_live_box
    /* X axis: center = (x0 + x1) >> 1, nx0 = cx - (bw >> 1) */
    ldrsh   r0, [r4, #0]
    ldrsh   r1, [r4, #4]
    adds    r0, r0, r1
    asrs    r0, r0, #1                  /* cx */
    subs    r0, r0, r6, lsr #1          /* nx0 */
    ldrsh   r2, [r5, #0x00]             /* min_x */
    ldrsh   r3, [r5, #0x04]             /* max_x */
    cmp     r0, r2
    bge     .Lbx_hi
    mov     r0, r2
.Lbx_hi:
    adds    r1, r0, r6                  /* nx1 = nx0 + bw */
    cmp     r1, r3
    ble     .Lbx_store
    subs    r0, r3, r6
    cmp     r0, r2
    bge     .Lbx_re1
    mov     r0, r2
.Lbx_re1:
    adds    r1, r0, r6
.Lbx_store:
    strh    r0, [r4, #0]
    strh    r1, [r4, #4]

    /* Y axis: center = (y0 + y1) >> 1, ny0 = cy - (bh >> 1) */
    ldrsh   r0, [r4, #2]
    ldrsh   r1, [r4, #6]
    adds    r0, r0, r1
    asrs    r0, r0, #1                  /* cy */
    subs    r0, r0, r7, lsr #1          /* ny0 */
    ldrsh   r2, [r5, #0x02]             /* min_y */
    ldrsh   r3, [r5, #0x06]             /* max_y */
    cmp     r0, r2
    bge     .Lby_hi
    mov     r0, r2
.Lby_hi:
    adds    r1, r0, r7                  /* ny1 = ny0 + bh */
    cmp     r1, r3
    ble     .Lby_store
    subs    r0, r3, r7
    cmp     r0, r2
    bge     .Lby_re1
    mov     r0, r2
.Lby_re1:
    adds    r1, r0, r7
.Lby_store:
    strh    r0, [r4, #2]
    strh    r1, [r4, #6]

.Lbox_ret:
    pop     {r4, r5, r6, r7, pc}


.align 2
.Laddr_custom_state:    .word Z6_CUSTOM_STATE
.Laddr_af_area:         .word Z6_AF_AREA_RAM
.Laddr_af_display:      .word Z6_AF_DISPLAY_STATE
.Laddr_pdaf_w:          .word Z6_PDAF_WIDE_L_W
.Laddr_grid_table:      .word Z6_AF_GRID_TABLE
.Laddr_live_box:        .word Z6_LIVE_AF_BOX
.Laddr_exp_dispatch:    .word Z6_EXP_DISPATCH_THUMB
.Laddr_input_resume:    .word Z6_INPUT_RESUME_THUMB
.Laddr_osd_stock:       .word Z6_OSD_STOCK_THUMB
.Laddr_osd_resume:      .word Z6_OSD_RESUME_THUMB
.Laddr_memcpy_arm:      .word Z6_MEMCPY_ARM
.Laddr_reload_resume:   .word Z6_RELOAD_RESUME_THUMB
