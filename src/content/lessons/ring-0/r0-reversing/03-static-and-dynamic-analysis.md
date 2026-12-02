---
id: static-and-dynamic-analysis
title: Static and Dynamic Analysis
summary: Disassemblers, decompilers, debuggers and instrumentation; how analysts combine reading and running code, defeat anti-analysis tricks, and pull strings out of binaries.
minutes: 20
xp: 140
tags: reverse engineering, ghidra, debugging, frida, malware analysis
---

Reverse engineering combines two complementary approaches: **static analysis** (reading the code without running it) and **dynamic analysis** (running it and watching). Good analysts move between them constantly.

## Static analysis

- **Disassemblers and decompilers** turn machine code back into assembly and approximate C: **Ghidra** (free, released by the NSA in 2019), IDA Pro, Binary Ninja, radare2 and Cutter.
- Key views: the **function list**, **strings**, **imports and exports**, **cross-references** (who calls this function, who uses this string) and the **control-flow graph**.
- Library code recognition (signatures for common libraries) separates the program's own logic from boilerplate.
- Work iteratively: rename functions and variables as you understand them, add comments, define structures. The decompiler's output improves as you teach it.

Static analysis sees everything, including paths that never run in a sandbox, but packed, encrypted or heavily obfuscated code resists it.

## Dynamic analysis

- **Debuggers** (gdb with pwndbg or GEF, x64dbg, WinDbg, lldb): breakpoints, single-stepping, inspecting registers and memory.
- **Tracing**: system calls (`strace`), library calls (`ltrace`), file, registry and process activity (Process Monitor), network traffic (Wireshark, a fake DNS server or proxy).
- **Instrumentation**: **Frida** injects JavaScript into running processes to hook functions, log arguments and change return values, which is invaluable for mobile apps; DynamoRIO and Pin for heavier tracing.
- **Emulation** (Unicorn, Qiling) runs code fragments without the full program or operating system.

Dynamic analysis cuts through packing and obfuscation (the code must eventually decrypt itself to run), but only shows paths that actually execute.

## Anti-analysis

Malware and protected software fight back: detecting debuggers (`IsDebuggerPresent`, timing checks), virtual machines and sandboxes (VM-specific drivers, MAC prefixes, too little RAM, no user activity), obfuscation (opaque predicates, control-flow flattening, string encryption) and packing. Analysts patch the checks, hide the debugger, make sandboxes look lived-in, or skip straight to the moment the code unpacks itself.

Symbolic execution tools such as **angr** sit in between: they explore paths mathematically to find inputs that reach a given point, which is handy for crackmes and input validation.

:::callout warning Legal and safety notes
Check the licence and the law before reverse engineering software: many jurisdictions allow it for security research and interoperability, but the rules vary. Analyse malware only in isolated virtual machines without access to real networks or data.
:::

:::exercise
id: strings-tool
title: Build a strings extractor
--- prompt
Write `extract_strings(data, min_len)` like the Unix `strings` tool, but aware of both encodings Windows programs use. Return a list of `(offset, text, encoding)` tuples sorted by offset, where:

- `"ascii"` strings are runs of at least `min_len` printable ASCII bytes (`0x20`–`0x7E`);
- `"utf-16le"` strings are runs of at least `min_len` characters where each is a printable ASCII byte followed by `0x00`.
--- starter
import re

def extract_strings(data: bytes, min_len: int) -> list:
    pass
--- solution
import re

def extract_strings(data: bytes, min_len: int) -> list:
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        out.append((m.start(), m.group().decode("ascii"), "ascii"))
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data):
        out.append((m.start(), m.group().decode("utf-16le"), "utf-16le"))
    return sorted(out)
--- tests
blob = b"\x00\x01MZ\x90\x00" + b"http://203.0.113.12/gate.php" + b"\x00\xff\xfe" + "Global\\LkdMutex".encode("utf-16le") + b"\x00\x00ab\x00cmd.exe /c del\x00"
found = extract_strings(blob, 4)
assert (6, "http://203.0.113.12/gate.php", "ascii") in found, "The C2 URL"
assert any(t == "Global\\LkdMutex" and e == "utf-16le" for _, t, e in found), "A UTF-16 mutex name"
assert any(t == "cmd.exe /c del" for _, t, _ in found), "A command line"
assert not any(t == "ab" for _, t, _ in found), "Too short"
assert [o for o, _, _ in found] == sorted(o for o, _, _ in found), "Sorted by offset"
--- hint
Use `re.finditer` on bytes: `rb"[\x20-\x7e]{4,}"` for ASCII and `rb"(?:[\x20-\x7e]\x00){4,}"` for UTF-16LE (build the count into the pattern with `%`).
:::

:::quiz
Q: Malware decrypts its configuration only at runtime. Which approach reveals it fastest?
+ Dynamic analysis: run it in an isolated sandbox or debugger and capture the decrypted data
- Reading the strings with static analysis only
- Checking the file hash
- Looking at the file size
E: The code must decrypt the configuration to use it, and that's when you catch it.

Q: What does Frida let you do?
+ Hook functions in a running process to log or change arguments and return values
- Compile code to WebAssembly
- Scan networks
- Write firewall rules
E: Dynamic instrumentation is especially powerful for mobile app analysis.

Q: A sample exits immediately in your VM but runs on a physical machine. What's likely?
+ It detects the virtual machine or sandbox and hides its behaviour
- It's broken
- It needs more RAM to compile
- It's legitimate software
E: Anti-VM checks are common; hide the VM's tells or patch the check.
:::
