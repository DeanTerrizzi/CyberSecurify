---
id: stack-overflows
title: Stack Buffer Overflows
summary: How x86-64 stack frames work, how overflowing a buffer hijacks the return address, the history from the Morris worm to Slammer, and writing a length-checked parser in C.
minutes: 24
xp: 150
tags: memory corruption, stack overflow, x86-64, exploitation, c
---

The stack buffer overflow is the original memory-corruption exploit: it powered the 1988 Morris worm, Code Red in 2001 and SQL Slammer in 2003. Modern mitigations make it much harder, but understanding it precisely is the foundation for everything else in this track.

## The stack frame

On x86-64, each function call pushes a **return address** (where to continue afterwards) onto the stack, which grows towards lower addresses. The called function typically saves the caller's frame pointer (`rbp`) and reserves space for its local variables below it:

```
higher addresses
  ┌──────────────────────┐
  │ caller's frame        │
  ├──────────────────────┤
  │ return address        │  ← where `ret` will jump
  ├──────────────────────┤
  │ saved rbp             │
  ├──────────────────────┤
  │ (canary, if enabled)  │
  ├──────────────────────┤
  │ char buf[16]          │  ← writes go upwards from here
  └──────────────────────┘
lower addresses
```

Writes into `buf` move towards *higher* addresses. Write past its end, and you overwrite whatever sits above it: other locals, the saved `rbp`, then the **return address**. When the function returns, the CPU jumps wherever that address now points. That's control of the instruction pointer.

## From crash to control

Classic exploitation then chose where to jump:

1. **To injected shellcode** on the stack (the technique popularised by Aleph One's 1996 article "Smashing the Stack for Fun and Profit"), stopped by non-executable stacks.
2. **To existing code** ("return-to-libc"), such as `system("/bin/sh")`.
3. **Return-oriented programming (ROP)**: chaining short instruction sequences that end in `ret` ("gadgets") already present in the binary, to compute anything.

Try it with all protections off, then turn them on one by one:

:::widget stack-smash
:::

## Where the bugs come from

- Unbounded copies: `gets` (so dangerous it was removed from C11), `strcpy`, `strcat`, `sprintf`, `scanf("%s")`.
- **Trusting a length field** from input: copying `len` bytes because the packet *says* it contains `len` bytes. Heartbleed (2014) was the read version of this bug, leaking up to 64 KB of server memory per request.
- Off-by-one errors: `<=` instead of `<`, forgetting space for the terminating NUL.

:::widget c-sandbox
{"example": "overflow"}
:::

:::exercise
id: length-field
title: Never trust a length field
lang: c
--- prompt
A record is one length byte followed by that many bytes of data. The starter trusts the length byte, which over-reads the packet (like Heartbleed) or overflows `out`. Fix `read_field(pkt, pkt_len, out, out_sz)`: return `-1` if `pkt_len` is 0, if the declared length is more than the bytes actually present (`pkt_len - 1`), or if the field plus a terminating NUL doesn't fit in `out_sz`. Otherwise copy the field into `out`, NUL-terminate it, and return its length.
--- starter
#include <stdint.h>
#include <string.h>

int read_field(const uint8_t *pkt, size_t pkt_len, char *out, size_t out_sz) {
    size_t len = pkt[0];
    memcpy(out, pkt + 1, len);
    out[len] = '\0';
    return (int)len;
}
--- solution
#include <stdint.h>
#include <string.h>

int read_field(const uint8_t *pkt, size_t pkt_len, char *out, size_t out_sz) {
    if (pkt_len == 0) return -1;
    size_t len = pkt[0];
    if (len > pkt_len - 1) return -1;
    if (len + 1 > out_sz) return -1;
    memcpy(out, pkt + 1, len);
    out[len] = '\0';
    return (int)len;
}
--- tests
    char out[8];
    const uint8_t ok[] = {5, 'h', 'e', 'l', 'l', 'o'};
    CY_CHECK(read_field(ok, sizeof ok, out, sizeof out) == 5 && strcmp(out, "hello") == 0, "A valid field is copied and terminated");
    const uint8_t liar[] = {200, 'h', 'i', '!'};
    CY_CHECK(read_field(liar, sizeof liar, out, sizeof out) == -1, "A length beyond the packet is rejected (no over-read)");
    const uint8_t big[] = {8, 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A'};
    CY_CHECK(read_field(big, sizeof big, out, sizeof out) == -1, "8 bytes plus a NUL don't fit in 8");
    const uint8_t seven[] = {7, 'A', 'B', 'C', 'D', 'E', 'F', 'G'};
    CY_CHECK(read_field(seven, sizeof seven, out, sizeof out) == 7 && strcmp(out, "ABCDEFG") == 0, "7 bytes plus a NUL fit exactly");
    const uint8_t empty[] = {0};
    CY_CHECK(read_field(empty, sizeof empty, out, sizeof out) == 0 && out[0] == '\0', "An empty field is valid");
    CY_CHECK(read_field(empty, 0, out, sizeof out) == -1, "An empty packet has no length byte");
--- hint
Check, in order: is there a length byte at all, are there `len` bytes after it, and is `len + 1 <= out_sz`? Only then copy.
:::

:::quiz
Q: On x86-64, why can overflowing a local buffer change where a function returns?
+ The return address is stored on the stack above the function's locals, and writes past the buffer move towards it
- The return address is stored in the buffer
- Local variables are stored in registers
- The heap overwrites the stack
E: The stack grows down, but buffers are written upwards, towards the saved frame pointer and return address.

Q: What was Heartbleed's root cause?
+ Trusting a length field from the request and reading that many bytes, beyond the actual data
- Weak encryption keys
- A format string bug
- SQL injection
E: The heartbeat request claimed a payload length larger than it sent, and OpenSSL echoed back memory beyond it.

Q: What is return-oriented programming?
+ Chaining short existing instruction sequences that end in ret to perform arbitrary computation
- Writing shellcode on the stack
- A safe programming style
- Returning error codes from every function
E: ROP reuses code already in memory, which defeats non-executable stacks.
:::
