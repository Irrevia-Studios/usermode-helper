/* Discard toolchain identification strings while using the normal ELF layout. */
SECTIONS
{
    /DISCARD/ : { *(.comment) }
}
INSERT AFTER .text;
