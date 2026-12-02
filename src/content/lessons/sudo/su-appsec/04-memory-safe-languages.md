---
id: memory-safe-languages
title: Memory Safety
summary: Why buffer overflows and use-after-free dominate serious vulnerabilities, how Rust and other memory-safe languages remove them, and how to harden the C and C++ that remains.
minutes: 20
xp: 120
tags: memory safety, c, rust, sanitizers, secure by design
---

For decades, the most serious vulnerabilities in browsers, operating systems and phones have come from one family of bugs: **memory-safety errors** in C and C++.

## The numbers

- Microsoft reported in 2019 that about **70%** of the vulnerabilities it fixed with CVEs over the previous decade were memory-safety issues.
- The Chromium project found a similar **70%** of its high and critical security bugs were memory-safety problems.
- Google reported that as Android wrote new code in memory-safe languages, memory-safety bugs fell from **76%** of Android vulnerabilities in 2019 to **24%** in 2024, without rewriting old code, because most bugs live in new code.

## The bug classes

- **Spatial** errors: reading or writing outside an object's bounds (buffer overflows and over-reads; Heartbleed was an over-read).
- **Temporal** errors: using memory after it's freed (use-after-free), freeing twice.
- **Uninitialised memory**: reading leftovers from earlier data.
- **Data races**: threads accessing the same memory unsafely.

C and C++ trust the programmer to get every one of these right, every time, forever.

:::widget c-sandbox
{"example": "overflow"}
:::

## Memory-safe languages

Languages such as **Rust, Go, Java, C#, Swift and Python** prevent these bugs by design, with bounds checks plus either garbage collection or, in Rust's case, compile-time **ownership and borrowing** rules, which give C-like speed without a garbage collector. Rust is now used in the Linux and Windows kernels, Android and major browsers. Code that must do unchecked things goes in clearly marked `unsafe` blocks, which concentrates review effort.

Governments are pushing in the same direction: US agencies including CISA and the NSA have urged software makers to publish **memory-safety roadmaps** and write new code in memory-safe languages.

## Hardening the C and C++ that remains

Billions of lines can't be rewritten soon, so defend them in layers:

- **Sanitizers** in testing: AddressSanitizer (bounds and lifetime errors) and UndefinedBehaviorSanitizer (the exercises here run with both).
- **Fuzzing** (the Ring 0 track covers it).
- Compiler hardening: stack protectors, `_FORTIFY_SOURCE`, bounds-checked standard library modes.
- Safer APIs: size-aware functions, and C++ containers and spans instead of raw pointers.
- Hardware help: ARM's Memory Tagging Extension, and CHERI capabilities in research and early products.

:::exercise
id: safe-copy
title: A bounded string copy in C
lang: c
--- prompt
The starter uses `strcpy`, which overflows when the source is longer than the buffer. Rewrite `safe_copy(dst, dstsz, src)` so it copies at most `dstsz - 1` characters, **always** NUL-terminates when `dstsz > 0`, never writes anything when `dstsz == 0`, and returns `strlen(src)` (so callers can detect truncation, like BSD's `strlcpy`). The tests run with AddressSanitizer, which catches any overflow.
--- starter
#include <string.h>

size_t safe_copy(char *dst, size_t dstsz, const char *src) {
    strcpy(dst, src);
    return strlen(src);
}
--- solution
#include <string.h>

size_t safe_copy(char *dst, size_t dstsz, const char *src) {
    size_t n = strlen(src);
    if (dstsz > 0) {
        size_t k = n < dstsz - 1 ? n : dstsz - 1;
        memcpy(dst, src, k);
        dst[k] = '\0';
    }
    return n;
}
--- tests
    char buf[8];
    CY_CHECK(safe_copy(buf, sizeof buf, "hi") == 2 && strcmp(buf, "hi") == 0, "Short strings copy normally");
    CY_CHECK(safe_copy(buf, sizeof buf, "overflowing!") == 12, "Return the full source length so callers can detect truncation");
    CY_CHECK(strcmp(buf, "overflo") == 0, "Truncate to 7 characters plus the terminator");
    CY_CHECK(safe_copy(buf, sizeof buf, "exactly") == 7 && strcmp(buf, "exactly") == 0, "Seven characters fit exactly");
    char one[1] = {'x'};
    CY_CHECK(safe_copy(one, 1, "abc") == 3 && one[0] == '\0', "A one-byte buffer holds only the terminator");
    char guard[4] = {'A', 'A', 'A', 'A'};
    CY_CHECK(safe_copy(guard, 0, "abc") == 3 && guard[0] == 'A', "Size zero must not write anything");
--- hint
Compute `n = strlen(src)`. If `dstsz > 0`, copy `min(n, dstsz - 1)` bytes with `memcpy` and put `'\0'` after them. Return `n` either way.
:::

:::quiz
Q: What share of Microsoft's CVE-assigned vulnerabilities over a decade were memory-safety issues, by its 2019 analysis?
+ About 70%
- About 10%
- About 30%
- Nearly 100%
E: Chromium reported a similar figure for its serious bugs.

Q: How does Rust prevent use-after-free without a garbage collector?
+ Compile-time ownership and borrowing rules
- It doesn't allow heap memory
- A runtime scanner
- Hardware memory tagging
E: The compiler rejects programs where a reference could outlive what it points to.

Q: Why did Android's share of memory-safety vulnerabilities fall so sharply without rewriting old code?
+ Most vulnerabilities are in new code, and new code was increasingly written in memory-safe languages
- Old code was deleted
- Attackers stopped targeting Android
- Sanitizers were turned on in production
E: Vulnerabilities decay with code age; shifting new development changes the totals fastest.
:::
