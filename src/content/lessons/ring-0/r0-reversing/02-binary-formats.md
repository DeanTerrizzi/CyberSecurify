---
id: binary-formats
title: Executable Formats: ELF, PE and Mach-O
summary: How programs are laid out on disk and loaded into memory, what headers, sections, imports and dynamic linking reveal to an analyst, and writing your own checksec.
minutes: 21
xp: 140
tags: elf, pe, mach-o, reverse engineering, binary analysis, malware analysis
---

Before you disassemble anything, the executable's structure already tells you a lot: what it imports, how it's protected, whether it's packed, when it claims to have been built. Each operating system has its own format, but the ideas are shared.

## ELF (Linux and most Unix systems)

- The **ELF header** starts with `7F 45 4C 46` ("\x7fELF"), then says 32 or 64-bit, endianness, the type (executable, shared object, core dump) and the entry point.
- **Program headers** (segments) tell the loader what to map into memory and with which permissions. Security-relevant ones: `PT_GNU_STACK` (is the stack executable?) and `PT_GNU_RELRO` (which tables become read-only after relocation).
- **Section headers** describe the linker's view: `.text` (code), `.rodata` (constants and strings), `.data` and `.bss` (variables), `.plt`/`.got` (dynamic linking), `.symtab`/`.dynsym` (symbols). Stripped binaries drop the full symbol table.
- **Dynamic linking**: calls to library functions go through the PLT and GOT. With full RELRO the GOT is read-only, closing a classic exploitation target.
- **PIE** executables have type `ET_DYN` (like shared libraries), so they can be loaded at a random address.

## PE (Windows)

- Starts with the DOS header (`MZ`), then a pointer to the `PE\0\0` signature, the COFF header (machine, timestamp, characteristics) and the **optional header** (entry point, preferred image base, and `DllCharacteristics` flags: `DYNAMIC_BASE` for ASLR, `NX_COMPAT` for DEP, `GUARD_CF` for Control Flow Guard).
- Sections such as `.text`, `.rdata`, `.data`, `.rsrc` (resources) and `.reloc`.
- The **import table** lists DLLs and functions the program uses, a gift to analysts: `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` together strongly suggest process injection.

## Mach-O (macOS and iOS)

Load commands describe segments, linked libraries, the entry point and the **code signature**. "Universal" binaries bundle several architectures (such as arm64 and x86_64) in one file.

## Triage tells

- **High-entropy sections**, few imports and odd section names (`UPX0`) suggest **packing**: the real code is compressed or encrypted and unpacked at runtime.
- **Timestamps** in PE headers can be faked, but inconsistent ones are interesting.
- **Strings**: URLs, file paths, registry keys, error messages, mutex names.
- Tools: `file`, `readelf`, `objdump`, `checksec`, `pefile`, PE-bear, Detect It Easy, `otool`.

:::exercise
id: elf-checksec
title: Write your own checksec
--- prompt
Write `checksec(elf)` for a 64-bit little-endian ELF file given as bytes. Raise `ValueError` if it doesn't start with `\x7fELF` followed by class byte 2 (64-bit) and data byte 1 (little-endian). Read `e_type` (2 bytes at offset 16), `e_phoff` (8 bytes at 32), `e_phentsize` and `e_phnum` (2 bytes each at 54 and 56). Each program header starts with `p_type` and `p_flags` (4 bytes each). Return `{"pie": e_type == 3, "nx": ..., "relro": ...}` where `nx` is `True` only if a `PT_GNU_STACK` (`0x6474E551`) header exists **without** the execute flag (`PF_X = 1`), and `relro` is `True` if a `PT_GNU_RELRO` (`0x6474E552`) header exists.
--- starter
import struct

def checksec(elf: bytes) -> dict:
    pass
--- solution
import struct

PT_GNU_STACK, PT_GNU_RELRO, PF_X = 0x6474E551, 0x6474E552, 1

def checksec(elf: bytes) -> dict:
    if elf[:4] != b"\x7fELF" or len(elf) < 64 or elf[4] != 2 or elf[5] != 1:
        raise ValueError("not a 64-bit little-endian ELF file")
    e_type = struct.unpack_from("<H", elf, 16)[0]
    phoff = struct.unpack_from("<Q", elf, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", elf, 54)
    nx = relro = False
    for i in range(phnum):
        p_type, p_flags = struct.unpack_from("<II", elf, phoff + i * phentsize)
        if p_type == PT_GNU_STACK:
            nx = not (p_flags & PF_X)
        elif p_type == PT_GNU_RELRO:
            relro = True
    return {"pie": e_type == 3, "nx": nx, "relro": relro}
--- tests
import struct
def make_elf(e_type, phdrs):
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = ident + struct.pack("<HHIQQQIHHHHHH", e_type, 0x3E, 1, 0x1040, 64, 0, 0, 64, 56, len(phdrs), 64, 0, 0)
    return header + b"".join(struct.pack("<IIQQQQQQ", t, f, 0, 0, 0, 0, 0, 0x1000) for t, f in phdrs)
PT_LOAD, R, W, X = 1, 4, 2, 1
hardened = make_elf(3, [(PT_LOAD, R | X), (PT_LOAD, R | W), (0x6474E551, R | W), (0x6474E552, R)])
assert checksec(hardened) == {"pie": True, "nx": True, "relro": True}, "A modern default build"
legacy = make_elf(2, [(PT_LOAD, R | X), (0x6474E551, R | W | X)])
assert checksec(legacy) == {"pie": False, "nx": False, "relro": False}, "Fixed address, executable stack, no RELRO"
assert checksec(make_elf(2, [(PT_LOAD, R | X)]))["nx"] is False, "No GNU_STACK header: assume executable, like checksec"
try:
    checksec(b"MZ\x90\x00" + b"\x00" * 60)
    raise AssertionError("A PE file must be rejected")
except ValueError:
    pass
--- hint
`struct.unpack_from(fmt, data, offset)` reads fields at an offset. Loop over `e_phnum` program headers, each `e_phentsize` bytes apart starting at `e_phoff`.
:::

:::quiz
Q: A Windows executable imports VirtualAllocEx, WriteProcessMemory and CreateRemoteThread. What does that suggest?
+ It may inject code into other processes
- It's a text editor
- It uses the network
- Nothing at all
E: That trio is the textbook remote-thread injection pattern (though debuggers and some legitimate tools use it too).

Q: What does a PT_GNU_STACK program header with the X flag mean?
+ The stack will be mapped executable, disabling NX protection for it
- The binary is a PIE
- The binary is stripped
- The binary uses RELRO
E: Modern toolchains emit GNU_STACK without X unless something forces an executable stack.

Q: Why do packed executables often show very high entropy in one section and few imports?
+ The real code is compressed or encrypted, and the small unpacking stub resolves imports itself at runtime
- They're written in Rust
- They contain images
- Entropy measures code quality
E: Packing hides code from static analysis until it runs.
:::
