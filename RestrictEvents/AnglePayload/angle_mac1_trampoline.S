/*
 *  angle_mac1_trampoline.S
 *  RestrictEvents
 *
 *  Copyright © 2026 cook0001. All rights reserved.
 *  SPDX-License-Identifier: BSD-3-Clause
 */

.text
.globl _angle_trampoline
.private_extern _angle_trampoline
.globl _angle_desc
.private_extern _angle_desc

_angle_trampoline:
    pushq %rdi
    pushq %rsi
    pushq %rdx
    call  _angle_mac1_init
    popq  %rdx
    popq  %rsi
    popq  %rdi
    /* 6-byte displaced prologue slot at offset 0x0b */
    nop
    nop
    nop
    nop
    nop
    nop
    /* 5-byte jmp rel32 back to hook_site + hook_len at offset 0x11 (disp32 at 0x12) */
    .byte 0xe9, 0x00, 0x00, 0x00, 0x00
    .balign 4, 0xcc

/* 16-byte AngleDriverDesc at offset 0x18 */
_angle_desc:
    .long 0
    .long 0
    .long 0
    .long 0
