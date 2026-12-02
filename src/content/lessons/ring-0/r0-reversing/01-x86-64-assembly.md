---
id: x86-64-assembly
title: Reading x86-64 Assembly
summary: Registers, flags and the instructions that matter, calling conventions on Linux and Windows, recognising compiled loops and branches, and building a tiny x86 interpreter.
minutes: 24
xp: 150
tags: assembly, x86-64, reverse engineering, calling conventions
---

Reverse engineers, exploit developers and malware analysts all read assembly, because that's what's left when the source code isn't available. You don't need to write it fluently; you need to recognise what compilers produce.

## Registers and flags

- General-purpose 64-bit registers: `rax rbx rcx rdx rsi rdi rbp rsp r8`–`r15`. Their lower parts have names too: `eax` (low 32 bits), `ax` (16), `al` (8). Writing a 32-bit register **zeroes the upper 32 bits**.
- `rip` is the instruction pointer; `rsp` the stack pointer; `rbp` often the frame pointer.
- **Flags** record results: **ZF** (zero), **SF** (sign), **CF** (unsigned carry), **OF** (signed overflow). Conditional jumps read them.

## The instructions that matter

| Instruction | Meaning |
|---|---|
| `mov dst, src` | Copy |
| `lea dst, [addr]` | Compute an address (often used for arithmetic) |
| `add`, `sub`, `imul`, `inc`, `dec` | Arithmetic |
| `and`, `or`, `xor`, `shl`, `shr` | Bitwise (`xor eax, eax` sets eax to zero) |
| `cmp a, b` | Compute a − b and set flags, discarding the result |
| `test a, b` | Compute a AND b and set flags (`test eax, eax` checks for zero) |
| `je/jz`, `jne/jnz`, `jg/jl` (signed), `ja/jb` (unsigned), `jmp` | Jumps |
| `call`, `ret`, `push`, `pop` | Calls and the stack |

## Calling conventions

- **System V AMD64** (Linux, macOS): the first six integer arguments go in `rdi, rsi, rdx, rcx, r8, r9`; the return value comes back in `rax`.
- **Microsoft x64** (Windows): first four in `rcx, rdx, r8, r9`, with 32 bytes of "shadow space" reserved on the stack by the caller.

So at a `call strcmp` on Linux, `rdi` and `rsi` hold the two strings being compared: often exactly where a password check gives itself away.

## Recognising compiled code

- **if/else**: `cmp` or `test`, then a conditional jump *around* the "then" block.
- **Loops**: a counter, a body, then `inc`/`add`, `cmp`, and a backward jump.
- **switch**: a bounds check, then an indirect jump through a table.
- Function **prologue** `push rbp; mov rbp, rsp; sub rsp, N` and **epilogue** `leave; ret`.

Step through a PIN check and reverse it to a valid PIN without guessing:

:::widget asm-stepper
:::

:::exercise
id: mini-x86
title: A tiny x86 interpreter
--- prompt
Write `run(program, regs)` that executes a small subset of x86 on 32-bit registers and returns the final `eax`. `program` is a list of lines; a line ending in `:` is a label. Support `mov`, `add`, `sub`, `imul`, `xor` (two operands: a register, and a register or an integer literal in decimal or `0x` hex), `inc` and `dec` (one register), `cmp` (set a zero flag if equal), `je`, `jne`, `jmp` (to a label) and `ret` (stop). Results wrap to 32 bits (`& 0xFFFFFFFF`). Comments start with `;`. `regs` gives initial values; missing registers start at 0.
--- starter
def run(program: list, regs: dict) -> int:
    pass
--- solution
def run(program: list, regs: dict) -> int:
    lines = [l.split(";")[0].strip() for l in program]
    lines = [l for l in lines if l]
    labels = {l[:-1]: i for i, l in enumerate(lines) if l.endswith(":")}
    r = {k: v & 0xFFFFFFFF for k, v in regs.items()}
    zf = False
    def val(x):
        x = x.strip()
        if x.lower().startswith("0x") or x.lstrip("-").isdigit():
            return int(x, 0) & 0xFFFFFFFF
        return r.get(x, 0)
    pc, steps = 0, 0
    while pc < len(lines) and steps < 100000:
        steps += 1
        line = lines[pc]
        pc += 1
        if line.endswith(":"):
            continue
        op, _, rest = line.partition(" ")
        args = [a.strip() for a in rest.split(",")] if rest else []
        if op == "ret":
            break
        if op in ("je", "jne", "jmp"):
            if op == "jmp" or (op == "je" and zf) or (op == "jne" and not zf):
                pc = labels[args[0]]
            continue
        if op in ("inc", "dec"):
            r[args[0]] = (r.get(args[0], 0) + (1 if op == "inc" else -1)) & 0xFFFFFFFF
            continue
        a, b = args
        if op == "cmp":
            zf = r.get(a, 0) == val(b)
        elif op == "mov":
            r[a] = val(b)
        elif op == "add":
            r[a] = (r.get(a, 0) + val(b)) & 0xFFFFFFFF
        elif op == "sub":
            r[a] = (r.get(a, 0) - val(b)) & 0xFFFFFFFF
        elif op == "imul":
            r[a] = (r.get(a, 0) * val(b)) & 0xFFFFFFFF
        elif op == "xor":
            r[a] = r.get(a, 0) ^ val(b)
    return r.get("eax", 0)
--- tests
check = """
check:
  mov eax, 0          ; total
  mov ecx, 4
loop:
  imul eax, 10
  add eax, ebx
  dec ecx
  cmp ecx, 0
  jne loop
  xor eax, 0x5A5A
  cmp eax, 0x443B
  jne fail
  mov eax, 1
  ret
fail:
  mov eax, 0
  ret
""".strip().splitlines()
assert run(check, {"ebx": 7}) == 1, "ebx = 7 builds 7777, and 7777 XOR 0x5A5A is 0x443B"
assert run(check, {"ebx": 3}) == 0, "3333 fails"
assert run(["mov eax, 0xFFFFFFFF", "add eax, 2", "ret"], {}) == 1, "Wraps at 32 bits"
assert run(["sub eax, 1", "ret"], {}) == 0xFFFFFFFF, "Underflow wraps too"
assert run(["mov eax, ebx", "ret"], {"ebx": 42}) == 42
--- hint
First strip comments and blank lines and record each label's index. Then loop with a program counter: jumps set it to the label's index; `cmp` only updates the zero flag; `ret` stops.
:::

:::quiz
Q: On Linux x86-64, which register holds the first argument to a function?
+ rdi
- rcx
- rax
- rsp
E: System V passes arguments in rdi, rsi, rdx, rcx, r8, r9. Windows x64 starts with rcx.

Q: What does `xor eax, eax` do?
+ Sets eax (and the whole of rax) to zero
- Swaps eax with itself
- Inverts eax
- Nothing
E: It's the classic compact way to zero a register; writing a 32-bit register also clears the upper half of rax.

Q: A function contains `cmp ecx, 4` followed by `jne` back to an earlier label. What is this?
+ A loop that runs until the counter reaches 4
- A function call
- A switch statement
- Error handling
E: Counter, compare, backward jump: the shape of a loop.
:::
