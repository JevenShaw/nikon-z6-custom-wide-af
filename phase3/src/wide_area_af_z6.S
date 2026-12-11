/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 WonderLantern
 * Derived from WonderLantern/wonder-lantern-z7
 * Upstream commit: 2f61604fccf77598248c55c9d4c5424b7e6befc3
 * Upstream file SHA-256: aa649893d57d125748280d89eb30b7a60971b52917742d3998709ad81721d72b
 * Phase-one profile SHA-256: f41d58403fea2ad89b75b46e2d003dba53c9e02f6e03d4e14d6d1c9bbd015689
 * Native addresses relocated for Nikon Z6 C 3.80; audited bounded multi-candidate selection added.
 * OFFLINE UNICORN PAYLOAD ONLY. This file is not a camera firmware image.
 * License and inherited attribution: ../LICENSE-WonderLantern.txt and
 * ../LICENSE-Firmware-Extensions-MIT.txt; see ../ATTRIBUTION.md.
 */
/* Z6 C 3.80 Thumb adapters for wide-area subject detection and AF. */
.syntax unified
.thumb
.text

.equ af_area, 0xc24de910
.equ a4_detection, 0xc24dc334
.equ z6_box_center, 0x10163f25
.equ z6_point_in_box, 0x10164149
.equ z6_build_af_targets, 0x1016a327
.equ z6_map_cv_center, 0x10073045
.equ z6_submit_cv, 0x101eb01d
.equ z6_detection_window, 0x100b9017
.equ z6_cv_state, 0xc252ada0
.equ z6_af_display, 0xc181b7d8
.equ z6_prepare_focus_geometry, 0x10367b27
.equ z6_clip_focus_rectangles, 0x10465d59
.equ z6_focus_palette_entry, 0x1048b53b
.equ z6_add_focus_outline, 0x105282c5
.equ af_wide_l, 4
.equ af_auto, 6
.equ a4_face, 1
.equ a4_animal, 3

/* Native AF display packet assembled by 0x1016b6c0. */
.equ display_mode, 0x44
.equ display_focus_result, 0x4c
.equ display_focus_valid, 0x7c
.equ display_tracking, 0x55
.equ display_subject_status, 0x56
.equ display_a4, 0x5c
.equ display_subject_space, 0x9c
.equ display_subject_box, 0xa0
.equ display_targets, 0x328
.equ display_subjects, 0x348

/* The request has unused bytes after its byte fields at +0x10 and +0x18.
 * The native job initializer copies the whole request to job +0x180.
 */
.equ cv_request_base, 0x180
.equ cv_roi_valid, 0x11
.equ cv_roi_x, 0x12
.equ cv_roi_y, 0x1a

.macro call address
    ldr r12, =\address
    blx r12
.endm

.macro resume address
    ldr.w pc, 1f
    .p2align 2
1:  .word \address
.endm

.macro require_subject_mode reg, fallback
    sub.w \reg, \reg, #a4_face
    cmp \reg, #(a4_animal - a4_face)
    bhi \fallback
.endm

/* At the native preview submit call, map the same frame's L rectangle
 * center through the stock AF-to-CV transform. Record the point on the
 * request before the scheduler takes its private copy.
 */
.p2align 2
.global cv_submit_wide_roi
.thumb_func
cv_submit_wide_roi:
    push.w {r4, r5, r6, r7, r8, lr}
    sub sp, #8
    mov r5, r2
    mov r7, r3
    mov r8, r6
    ldr.w r6, [r4, #0x130]
    ldrb.w r0, [r6, #0x20]
    cmp r0, #af_wide_l
    bne .Lcv_submit
    ldrb.w r0, [r6, #0x38]
    require_subject_mode r0, .Lcv_submit
    ldr r0, =z6_cv_state
    ldr.w r0, [r0, #0xf6c]
    cbz r0, .Lcv_submit
    add.w r0, r6, #0xe4
    bl af_validate_roi
    cbz r0, .Lcv_submit
    add.w r1, r6, #0xec
    ldrh r0, [r1]
    cbz r0, .Lcv_submit
    ldrh r0, [r1, #2]
    cbz r0, .Lcv_submit
    ldr r3, [r4, #0x74]
    cbz r3, .Lcv_submit
    ldrh r0, [r3, #0x22]
    cbz r0, .Lcv_submit
    ldrh r0, [r3, #0x24]
    cbz r0, .Lcv_submit
    add.w r0, r6, #0xe4
    add r1, sp, #4
    call z6_box_center
    add r0, sp, #4
    str r0, [sp]
    mov r2, r0
    mov r0, r4
    add.w r1, r6, #0xec
    ldr r3, [r4, #0x74]
    adds r3, #0x22
    call z6_map_cv_center
    ldrh.w r0, [sp, #4]
    ldrh.w r1, [sp, #6]
    strh r0, [r5, #cv_roi_x]
    strh r1, [r5, #cv_roi_y]
    movs r0, #1
    strb r0, [r5, #cv_roi_valid]
.Lcv_submit:
    mov r0, r8
    ldr r1, [r4, #8]
    mov r2, r5
    mov r3, r7
    call z6_submit_cv
    add sp, #8
    pop.w {r4, r5, r6, r7, r8, lr}
    resume 0x10073e1f

/* This site is reached only when the frame a4 mode is animal. Let wide L
 * select native CV job 0x206 when CV processing is enabled for the frame.
 */
.p2align 2
.global cv_wide_animal_stage
.thumb_func
cv_wide_animal_stage:
    cmp r0, #af_auto
    beq .Lcv_animal_stage
    cmp r0, #af_wide_l
    bne .Lcv_animal_original
    ldr.w r12, [r5, #0xf6c]
    cmp r12, #0
    beq .Lcv_animal_original
.Lcv_animal_stage:
    resume 0x10073ba3
.Lcv_animal_original:
    resume 0x10073b87

/* Keep the native size and replace the center before calculating the
 * buffer subwindow. Requests without a point use the stock center.
 */
.p2align 2
.global cv_wide_detection_window
.thumb_func
cv_wide_detection_window:
    push {r0, r1, r2, r3, r4, lr}
    call z6_detection_window
    ldr r0, [sp]
    ldrb.w r1, [r0, #(cv_request_base + cv_roi_valid)]
    cmp r1, #1
    bne .Lcv_window_return
    ldr r2, [sp, #8]
    ldrh.w r1, [r0, #(cv_request_base + cv_roi_x)]
    strh r1, [r2]
    ldrh.w r1, [r0, #(cv_request_base + cv_roi_y)]
    strh r1, [r2, #2]
.Lcv_window_return:
    pop.w {r0, r1, r2, r3, r4, lr}
    resume 0x100b9167

/* Include wide-area subject detection in the native video window-size decision. */
.p2align 2
.global cv_wide_video_window
.thumb_func
cv_wide_video_window:
    cmp r1, #af_auto
    beq .Lcv_video_subject
    cmp r1, #af_wide_l
    bne .Lcv_video_normal
    ldrb.w r12, [r0, #0x38]
    require_subject_mode r12, .Lcv_video_normal
.Lcv_video_subject:
    resume 0x100b759f
.Lcv_video_normal:
    resume 0x100b75a3

/* Preserve native subject processing across successive wide-area frames. */
.p2align 2
.global cv_keep_wide_subject
.thumb_func
cv_keep_wide_subject:
    cmp r5, #af_auto
    beq .Lcv_keep_subject
    cmp r5, #af_wide_l
    bne .Lcv_reset_subject
    ldr.w r12, [r2, #0xf6c]
    cmp r12, #0
    beq .Lcv_reset_subject
    ldr.w r12, [r0, #0x1c]
    ldr.w r12, [r12, #0x130]
    ldrb.w r12, [r12, #0x38]
    require_subject_mode r12, .Lcv_reset_subject
.Lcv_keep_subject:
    resume 0x100bb4ab
.Lcv_reset_subject:
    resume 0x100bb497

/* The native candidate promotion already checked the CV enable bit. */
.p2align 2
.global cv_route_wide_subject
.thumb_func
cv_route_wide_subject:
    cmp r0, #af_auto
    beq .Lcv_route_subject
    cmp r0, #af_wide_l
    bne .Lcv_route_background
    ldr.w r12, [r5, #0x1c]
    ldr.w r12, [r12, #0x130]
    ldrb.w r12, [r12, #0x38]
    require_subject_mode r12, .Lcv_route_background
.Lcv_route_subject:
    resume 0x100bb565
.Lcv_route_background:
    resume 0x100bb50d

/* Supply the native frame's ROI in the first stack argument. */
.p2align 2
.global af_preview_job
.thumb_func
af_preview_job:
    add.w r0, r4, #0x80
    movs r1, #0
    mov r6, r0
    add.w r3, r4, #0x78
    sub sp, #8
    str r3, [sp]
    call z6_build_af_targets
    add sp, #8
    resume 0x1016a613

.p2align 2
.global af_frame_job
.thumb_func
af_frame_job:
    ldr r0, [r5]
    movw r1, #0x2970
    add r1, r0
    mov r0, r8
    add.w r3, r4, #0x94
    sub sp, #8
    str r3, [sp]
    call z6_build_af_targets
    add sp, #8
    resume 0x1016b7eb

.p2align 2
.global af_select_subject
.thumb_func
af_select_subject:
    /* Reconstruct the native values consumed by the common continuation. */
    ldr r10, =0xc235318c
    mov.w r11, #1
    bl wide_subject_enabled
    cbz r0, .Lselect_original

    ldrb.w r0, [r6, #0x20]
    cbnz r0, .Lselect_fallback
    ldrb.w r0, [r6, #0x21]
    subs r0, #1
    cmp r0, #2
    bhi .Lselect_fallback
    ldr r0, [sp, #0x30]
    mov r1, r6
    bl af_find_subject_in_roi
    cbz r0, .Lselect_fallback
    mov r2, r0

    movs r0, #1
    str.w r0, [r4, #0x28c]
    str.w r0, [r4, #0x2ac]
    ldrb.w r0, [r6, #0x21]
    strb.w r0, [r4, #0x2a9]
    ldrd r0, r1, [r2]
    strd r0, r1, [r4, #4]
    resume 0x1016a591

.Lselect_fallback:
    str.w r5, [r4, #0x28c]
    resume 0x1016a591

.Lselect_original:
    ldrb.w r0, [r6, #0x20]
    resume 0x1016a3c3

/* Expose the accepted rectangle through the original AF result getter. */
.p2align 2
.global af_publish_subject
.thumb_func
af_publish_subject:
    cmp r0, #af_auto
    beq .Lpublish_subject
    cmp r0, #af_wide_l
    bne .Lpublish_area
    bl wide_subject_enabled
    cbz r0, .Lpublish_area
    ldrb.w r0, [r4, #0x20]
    cbnz r0, .Lpublish_area
    ldrb.w r0, [r4, #0x21]
    subs r0, #1
    cmp r0, #1
    bhi .Lpublish_area
    add r0, sp, #4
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
    resume 0x1016e5ab
.Lpublish_area:
    movs r1, #3
    strb r1, [r5, #1]
    movs r0, #0
    resume 0x1016e5a7

/* Classify the accepted L candidate with the stock auto-area subject styles.
 * The native frame and live AF-area property keep their original mode.
 */
.p2align 2
.global af_display_mode
.thumb_func
af_display_mode:
    push {r4, r5, r6, lr}
    mov r5, r0
    bl af_display_subject
    cmp r0, #0
    mov r0, r5
    mov.w r4, #0
    bne .Ldisplay_subject_style
    ldrb.w r1, [r0, #display_mode]
    cmp r1, #7
    resume 0x1036888b
.Ldisplay_subject_style:
    resume 0x103688a9

/* Keep the classifier's choice when the native fixed-area display would
 * otherwise draw the centered L rectangle.
 */
.p2align 2
.global af_display_position
.thumb_func
af_display_position:
    ldr r1, [r4, #0x6c]
    ldrb.w r3, [r1, #display_mode]
    cmp r3, #af_auto
    beq .Ldisplay_subject_position
    cmp r3, #af_wide_l
    bne .Ldisplay_stock_position
    ldrb r3, [r4, #2]
    subs r3, #5
    cmp r3, #1
    bls .Ldisplay_subject_position
.Ldisplay_stock_position:
    resume 0x10368363
.Ldisplay_subject_position:
    resume 0x10368375

/* Append the ordinary L outline to the same native draw command, after the
 * subject strokes have been generated and before the command is submitted.
 */
.p2align 2
.global af_draw_wide_outline
.thumb_func
af_draw_wide_outline:
    push.w {r4, r5, r6, r7, r8, lr}
    mov r0, r8
    mov r1, r11
    mov r2, r7
    ldr.w r12, [r8, #4]
    sub sp, #8
    str.w r10, [sp]
    blx r12
    add sp, #8
    cbnz r0, .Loutline_done

    ldr r1, =z6_af_display
    ldr r0, [r1, #0x6c]
    cbz r0, .Loutline_skip
    ldrb r2, [r0, #display_mode]
    cmp r2, #af_wide_l
    bne .Loutline_skip
    ldrb r2, [r5, #4]
    subs r2, #5
    cmp r2, #1
    bhi .Loutline_skip
    ldrh r2, [r7, #0x18]
    cmp r2, #42             /* Native retained line capacity. */
    bhs .Loutline_skip
    bl .Lappend_outline
.Loutline_skip:
    movs r0, #0
.Loutline_done:
    pop.w {r4, r5, r6, r7, r8, lr}
    ldr.w r4, [r8, #4]
    resume 0x104394ed

/* Reuse the local geometry work area for the rectangle and screen transform. */
.Lappend_outline:
    push.w {r4, r5, r6, r7, r8, lr}
    sub.w sp, #0x260
    mov r8, r0
    add r5, sp, #8
    mov r0, r5
    movw r1, #0x258
    call 0x10170f2d
    movs r0, #4
    strb r0, [r5, #4]
    ldr r0, =z6_af_display
    ldr r0, [r0, #0x40]
    cmp r0, #0
    it ne
    movne r0, #1
    strb.w r0, [r5, #0x1d0]
    mov r0, r5
    mov r1, r8
    mov r2, r10
    call z6_prepare_focus_geometry
    ldrh r0, [r5, #6]
    ldrh r1, [r5, #8]
    cbz r0, .Loutline_return
    cbz r1, .Loutline_return
    strh r0, [r5, #4]
    strh r1, [r5, #6]
    mov r0, r4
    /* The retained-line palette uses 1 for red and 2 for green. The
     * subject's detection status alone does not confirm focus. */
    movs r1, #1
    ldrb r2, [r8, #display_focus_result]
    cmp r2, #2
    bne .Loutline_color
    ldr r2, [r8, #display_focus_valid]
    cbz r2, .Loutline_color
    movs r1, #2
.Loutline_color:
    call z6_focus_palette_entry
    strb r0, [r5, #8]

    /* Use the same screen bounds and offset as the subject. */
    add.w r1, r11, #0x1f8
    add.w r0, r5, #0x1f8
    ldm r1, {r1, r2, r3, r12}
    stm.w r0, {r1, r2, r3, r12}
    mov r0, r5
    movs r1, #1
    call z6_clip_focus_rectangles
    cbz r0, .Loutline_return
    /* Use a single native outline record. The subject's retained line layer
     * uses an inner and outer rectangle, so the outline needs a stroke width. */
    mov r1, r5
    mov r2, r7
    add.w r3, r7, #0x18
    call z6_add_focus_outline
.Loutline_return:
    add.w sp, #0x260
    pop.w {r4, r5, r6, r7, r8, pc}

/* These fields describe the same frame; the live settings also have to agree
 * when a frame is consumed just after a4 or the AF area has changed.
 */
.type af_display_subject, %function
.thumb_func
af_display_subject:
    ldrb r2, [r0, #display_mode]
    cmp r2, #af_wide_l
    bne .Ldisplay_no_subject
    ldr r2, =af_area
    ldr r2, [r2]
    cmp r2, #af_wide_l
    bne .Ldisplay_no_subject
    ldr r2, =a4_detection
    ldr r2, [r2]
    ldrb r3, [r0, #display_a4]
    cmp r2, r3
    bne .Ldisplay_no_subject
    require_subject_mode r2, .Ldisplay_no_subject
    ldrb r2, [r0, #display_tracking]
    cbnz r2, .Ldisplay_no_subject
    ldrb r2, [r0, #display_subject_status]
    require_subject_mode r2, .Ldisplay_no_subject
    ldr.w r2, [r0, #display_targets]
    cmp r2, #1
    bne .Ldisplay_no_subject
    ldr.w r2, [r0, #display_subjects]
    cmp r2, #1
    bne .Ldisplay_no_subject
    ldrh.w r2, [r0, #display_subject_space]
    cbz r2, .Ldisplay_no_subject
    ldrh.w r2, [r0, #(display_subject_space + 2)]
    cbz r2, .Ldisplay_no_subject
    add.w r0, r0, #display_subject_box
    b af_validate_roi
.Ldisplay_no_subject:
    movs r0, #0
    bx lr

.type wide_subject_enabled, %function
.thumb_func
wide_subject_enabled:
    ldr r0, =af_area
    ldr r0, [r0]
    cmp r0, #af_wide_l
    bne .Ldisabled
    ldr r0, =a4_detection
    ldr r0, [r0]
    require_subject_mode r0, .Ldisabled
    movs r0, #1
    bx lr
.Ldisabled:
    movs r0, #0
    bx lr


/* r0=ROI, r1=record; return the first matching rectangle pointer or zero.
 * Record fields are shared by all rectangles. Never alter the source list.
 * +0x2C0 is a separate selected box, so count>81 is rejected.
 * Mode/state/kind gating belongs to the select and publish callers.
 */
.p2align 2
.global af_find_subject_in_roi
.type af_find_subject_in_roi, %function
.thumb_func
af_find_subject_in_roi:
    push {r4, r5, r6, lr}
    mov r5, r1
    cbz r5, .Lfind_none
    bl af_validate_roi
    cbz r0, .Lfind_none
    mov r4, r0
    ldr r6, [r5, #0x2c]
    cbz r6, .Lfind_none
    cmp r6, #81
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
    pop {r4, r5, r6, pc}
.Lfind_match:
    mov r0, r5
    pop {r4, r5, r6, pc}

/* r0 = selected AF rectangle, r1 = candidate rectangle (signed XYXY). */
.p2align 2
.global af_subject_inside_roi
.thumb_func
af_subject_inside_roi:
    push {r4, lr}
    bl af_validate_roi
    cbz r0, .Loutside_roi
    mov r4, r0
    mov r0, r1
    bl af_validate_roi
    cbz r0, .Loutside_roi
    sub sp, #8
    mov r1, sp
    call z6_box_center
    mov r0, r4
    mov r1, sp
    call z6_point_in_box
    add sp, #8
.Loutside_roi:
    pop {r4, pc}

/* Return the input pointer if the native signed XYXY rectangle has area. */
.type af_validate_roi, %function
.thumb_func
af_validate_roi:
    cbz r0, .Linvalid_roi
    ldrsh.w r2, [r0]
    ldrsh.w r3, [r0, #4]
    cmp r2, r3
    bge .Linvalid_roi
    ldrsh.w r2, [r0, #2]
    ldrsh.w r3, [r0, #6]
    cmp r2, r3
    bge .Linvalid_roi
    bx lr
.Linvalid_roi:
    movs r0, #0
    bx lr
.ltorg

/* Export existing helpers for isolated ARM replay; no added instructions. */
.global af_display_subject
.global wide_subject_enabled
.global af_validate_roi
.global af_append_outline
.type af_append_outline, %function
.thumb_set af_append_outline, .Lappend_outline
