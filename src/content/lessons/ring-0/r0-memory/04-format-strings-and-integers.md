---
id: format-strings-and-integers
title: Format Strings and Integer Bugs
summary: How printf with user input leaks and writes memory, and how integer overflow, truncation and signedness turn size calculations into buffer overflows, with checked arithmetic in C.
minutes: 21
xp: 140
tags: format string, integer overflow, memory corruption, c, ubsan
---

Two quieter bug classes complete the memory-corruption toolkit. Both are easy to write, easy to miss in review, and both feed directly into the overflows from earlier lessons.

## Format string bugs

`printf(user_input)` treats the input as a **format string**. Conversion specifiers then read arguments that were never passed, which means reading whatever is in the registers and on the stack:

- `%p %p %p %p` leaks stack contents, including pointers that defeat ASLR and canaries.
- `%s` dereferences a stack value as a pointer and prints memory there (or crashes).
- `%n` **writes** the number of characters printed so far to an address taken from the stack, which turns the bug into an arbitrary write.

The fix is trivial: `printf("%s", user_input)`. Compilers warn (`-Wformat-security`), and modern C libraries restrict `%n`, but the bug still appears in logging wrappers that forward a message as the format.

:::widget c-sandbox
{"example": "format"}
:::

## Integer bugs

C integers have fixed sizes, and arithmetic quietly misbehaves at the edges:

- **Unsigned wraparound** is defined: `SIZE_MAX + 1 == 0`. So `malloc(count * size)` with a huge `count` can allocate a *tiny* buffer, which later code fills with `count` elements: a heap overflow. Many image and media parsing exploits (such as Android's 2015 Stagefright bugs) started like this.
- **Signed overflow** is *undefined behaviour*: the compiler may assume it never happens and delete your overflow check.
- **Truncation**: a 64-bit length stored in a 32-bit `int` loses its high bits.
- **Signedness**: a negative `int` length passed to `memcpy` becomes an enormous `size_t`.

Defences: check before you compute (`count > SIZE_MAX / size`), use checked builtins (`__builtin_mul_overflow`, `__builtin_add_overflow`, C23's `ckd_*`), `calloc` or `reallocarray` (which check the multiplication for you), consistent unsigned size types, and UndefinedBehaviorSanitizer in testing.

:::widget c-sandbox
{"example": "integer"}
:::

:::exercise
id: checked-sizes
title: Checked allocation and arithmetic
lang: c
--- prompt
Fix both functions. `alloc_array(count, size)` must return `NULL` (without allocating) if `count * size` would overflow `size_t`, and otherwise return `malloc(count * size)`. `checked_add(a, b, out)` must return `0` and leave `*out` untouched if `a + b` would overflow an `int`; otherwise store the sum and return `1`. The tests run with UndefinedBehaviorSanitizer, which reports signed overflow.
--- starter
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>

void *alloc_array(size_t count, size_t size) {
    return malloc(count * size);
}

int checked_add(int a, int b, int *out) {
    *out = a + b;
    return 1;
}
--- solution
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>

void *alloc_array(size_t count, size_t size) {
    if (size != 0 && count > SIZE_MAX / size) return NULL;
    return malloc(count * size);
}

int checked_add(int a, int b, int *out) {
    if ((b > 0 && a > INT_MAX - b) || (b < 0 && a < INT_MIN - b)) return 0;
    *out = a + b;
    return 1;
}
--- tests
    void *p = alloc_array(10, sizeof(int));
    CY_CHECK(p != NULL, "A normal allocation works");
    free(p);
    CY_CHECK(alloc_array(SIZE_MAX / 2 + 1, 4) == NULL, "count * size wraps around: refuse");
    CY_CHECK(alloc_array((SIZE_MAX / 16) + 1, 16) == NULL, "Just past the limit: refuse");
    void *z = alloc_array(0, 16);
    free(z);
    int r = 7;
    CY_CHECK(checked_add(2, 3, &r) == 1 && r == 5, "Normal addition");
    CY_CHECK(checked_add(INT_MAX, 1, &r) == 0 && r == 5, "Overflow is refused and the output untouched");
    CY_CHECK(checked_add(INT_MIN, -1, &r) == 0, "Underflow is refused");
    CY_CHECK(checked_add(INT_MAX, INT_MIN, &r) == 1 && r == -1, "Mixed signs can't overflow");
--- hint
For the multiplication, compare `count` with `SIZE_MAX / size` before multiplying. For the addition, compare with `INT_MAX - b` (when `b > 0`) or `INT_MIN - b` (when `b < 0`) before adding. (GCC and Clang's `__builtin_add_overflow` also works.)
:::

:::quiz
Q: What does the %n specifier do in a format string attack?
+ Writes the number of characters printed so far to an address taken from the arguments, giving an arbitrary write
- Prints a newline
- Leaks the canary only
- Nothing on modern systems
E: That's what turns a format string bug from a leak into code execution.

Q: Why can't you check for signed overflow with `if (a + b < a)` in C?
+ Signed overflow is undefined behaviour, so the compiler may assume it can't happen and remove the check
- It's too slow
- Integers can't overflow
- It works, but only on x86
E: Check before computing, or use the overflow builtins.

Q: `malloc(count * 4)` is called with count = 2^62 on a 64-bit system. What happens?
+ The multiplication wraps to 0 and a tiny buffer is allocated, leading to a heap overflow when it's filled
- malloc returns NULL
- The program crashes immediately
- It allocates 16 exabytes
E: 2^62 × 4 = 2^64, which wraps to 0 in 64-bit unsigned arithmetic.
:::
