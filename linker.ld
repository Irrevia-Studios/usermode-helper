/* Copyright (c) 2026 Irrevia Studios */
/* SPDX-License-Identifier: BlueOak-1.0.0 OR MIT */

/* Discard toolchain identification strings while using the normal ELF layout. */
SECTIONS
{
    /DISCARD/ : { *(.comment) }
}
INSERT AFTER .text;
