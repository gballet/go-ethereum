/* TinyGo on the ZisK zkVM: the memory map of zisk/core/src/mem.rs.
 *
 *   0xA800_0000  ROM: code and read-only data, up to the ZisK library at 0xAFE0_0000
 *   0xC000_0000  RAM: the stack ZisK reserves (4MB)
 *   0xC040_0000  RAM: system area (registers, UART, CSRs), public output and the RAM
 *                of the ZisK libraries: not ours
 *   0xC047_0000  RAM: .data, .bss, heap, up to the end of the 512MB that the
 *                executors reserve, 0xE000_0000
 */
MEMORY
{
    FLASH_TEXT (rx) : ORIGIN = 0xA8000000, LENGTH = 0x07E00000
    STACK (rw)      : ORIGIN = 0xC0000000, LENGTH = 0x00400000
    RAM (rw)        : ORIGIN = 0xC0470000, LENGTH = 0x1FB90000
}

/* ZisK wants the code in a segment of its own, executable and not readable. */
PHDRS
{
    text   PT_LOAD FLAGS(1);
    rodata PT_LOAD FLAGS(4);
    data   PT_LOAD FLAGS(6);
}

SECTIONS
{
    .text :
    {
        . = ALIGN(4);
        KEEP(*(.init))
        . = ALIGN(4);
        *(.text.handleInterruptASM)
        *(.text)
        *(.text.*)
        . = ALIGN(8);
    } >FLASH_TEXT :text

    .rodata :
    {
        *(.rodata)
        *(.rodata.*)
        *(.srodata)
        *(.srodata.*)
        . = ALIGN(8);
    } >FLASH_TEXT :rodata

    /* ZisK loads writable segments where they live: nothing to copy at startup. */
    .data :
    {
        . = ALIGN(8);
        PROVIDE( __global_pointer$ = . + (4K / 2) );
        _sdata = .;
        *(.sdata)
        *(.sdata.*)
        *(.data .data.*)
        . = ALIGN(8);
        _edata = .;
    } >RAM :data
    _sidata = LOADADDR(.data);

    .bss (NOLOAD) :
    {
        . = ALIGN(8);
        _sbss = .;
        *(.sbss)
        *(.sbss.*)
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(8);
        _ebss = .;
    } >RAM :data

    /DISCARD/ :
    {
        *(.eh_frame)
    }
}

_stack_top = ORIGIN(STACK) + LENGTH(STACK);

/* For the memory allocator. */
_heap_start = ALIGN(_ebss, 16);
_heap_end = ORIGIN(RAM) + LENGTH(RAM);
_globals_start = _sdata;
_globals_end = _ebss;
