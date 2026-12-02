---
id: heap-and-uaf
title: Heap Corruption and Use-After-Free
summary: How allocators reuse memory, why use-after-free dominates browser and kernel exploits, heap grooming, allocator hardening, and fixing a dangling pointer in C.
minutes: 22
xp: 150
tags: heap, use-after-free, memory corruption, exploitation, c, browsers
---

Stack overflows got harder; heap bugs took their place. **Use-after-free (UAF)** in particular has been among the most common root causes of exploited zero-days in browsers and operating systems for years.

## How the heap behaves

`malloc` hands out chunks from larger regions; `free` returns them to the allocator's free lists (in glibc: tcache, fastbins and other bins). Crucially for attackers, allocators **reuse freed memory quickly**, often handing the most recently freed chunk of a given size to the next request of that size. That's good for performance, and it makes exploitation predictable.

## Heap bug classes

- **Heap overflow**: writing past a heap buffer into the next chunk's data or the allocator's metadata.
- **Use-after-free**: code keeps using a pointer after the object was freed. If the attacker gets new data allocated in the same place, the old pointer now reads attacker-controlled bytes: a fake "is admin" flag, or a fake function pointer or C++ vtable.
- **Double free**: freeing the same chunk twice corrupts the allocator's lists.
- **Type confusion**: treating an object as a different type, common in JavaScript engines' JIT compilers.

Exploits **groom** the heap ("heap feng shui"): sequences of allocations and frees that arrange memory so the right object lands in the right place at the right moment.

:::widget heap-uaf
:::

## Defences

- **Allocator hardening**: glibc's double-free checks and **safe-linking** (since 2.32), which mangles free-list pointers; hardened allocators such as Scudo (Android) and PartitionAlloc (Chrome).
- **Quarantine and pointer protection**: Chrome's **MiraclePtr** (BackupRefPtr) keeps freed memory poisoned while dangling references exist, which neutralised a large share of exploitable UAFs in the browser process.
- **Memory tagging** (ARM MTE): pointer and memory carry tags that must match, catching many UAFs and overflows in hardware.
- **Language-level fixes**: garbage collection, or Rust's ownership rules, make UAF impossible in safe code; C++ smart pointers and clear ownership reduce it.
- **Discipline in C**: one clear owner per object, set pointers to `NULL` after freeing them, and never keep raw pointers in long-lived tables without invalidating them.

:::exercise
id: dangling-session
title: Fix the dangling session pointer
lang: c
--- prompt
`logout` frees a session but leaves a **dangling pointer** in `table`. A later allocation of the same size can then reuse the chunk, and `is_admin` reads attacker-controlled memory: a use-after-free that grants admin rights. Fix `logout` so it clears the slot (and so a second logout of the same slot is harmless). AddressSanitizer will report any use-after-free or double free.
--- starter
#include <stdlib.h>
#include <string.h>

typedef struct { char user[16]; int admin; } session_t;
static session_t *table[8];

int login(int slot, const char *user, int admin) {
    if (slot < 0 || slot >= 8 || table[slot]) return -1;
    session_t *s = malloc(sizeof *s);
    if (!s) return -1;
    strncpy(s->user, user, sizeof s->user - 1);
    s->user[sizeof s->user - 1] = '\0';
    s->admin = admin;
    table[slot] = s;
    return 0;
}

void logout(int slot) {
    if (slot < 0 || slot >= 8) return;
    free(table[slot]);
}

int is_admin(int slot) {
    if (slot < 0 || slot >= 8 || !table[slot]) return 0;
    return table[slot]->admin;
}
--- solution
#include <stdlib.h>
#include <string.h>

typedef struct { char user[16]; int admin; } session_t;
static session_t *table[8];

int login(int slot, const char *user, int admin) {
    if (slot < 0 || slot >= 8 || table[slot]) return -1;
    session_t *s = malloc(sizeof *s);
    if (!s) return -1;
    strncpy(s->user, user, sizeof s->user - 1);
    s->user[sizeof s->user - 1] = '\0';
    s->admin = admin;
    table[slot] = s;
    return 0;
}

void logout(int slot) {
    if (slot < 0 || slot >= 8) return;
    free(table[slot]);
    table[slot] = NULL;
}

int is_admin(int slot) {
    if (slot < 0 || slot >= 8 || !table[slot]) return 0;
    return table[slot]->admin;
}
--- tests
    CY_CHECK(login(0, "pat", 0) == 0, "Login works");
    CY_CHECK(is_admin(0) == 0, "Pat isn't an admin");
    logout(0);
    session_t *attacker = malloc(sizeof(session_t));
    CY_CHECK(attacker != NULL, "Allocation succeeded");
    attacker->admin = 1;
    CY_CHECK(is_admin(0) == 0, "After logout, slot 0 must not read the attacker's reused memory");
    logout(0);
    CY_CHECK(login(0, "sam", 1) == 0 && is_admin(0) == 1, "The slot can be reused properly");
    logout(0);
    free(attacker);
--- hint
After `free(table[slot])`, set `table[slot] = NULL`. `is_admin` already treats a NULL slot as "not logged in", and `free(NULL)` is a safe no-op.
:::

:::quiz
Q: Why are use-after-free bugs so exploitable?
+ Allocators quickly reuse freed memory, so an attacker can place controlled data where the dangling pointer still points
- Freed memory is always executable
- They disable ASLR
- They only happen in Rust
E: Predictable reuse turns a stale pointer into a controlled one.

Q: What does setting a pointer to NULL after freeing it achieve?
+ Later accesses fail safely (or are caught) instead of touching reused memory, though other copies of the pointer may still dangle
- It frees the memory twice
- It makes the program memory-safe
- Nothing
E: It removes this dangling reference; real fixes need clear ownership of every copy.

Q: How does ARM's Memory Tagging Extension catch use-after-free?
+ Memory and pointers carry tags; freeing and reallocating changes the memory's tag, so the stale pointer's tag no longer matches
- It encrypts the heap
- It doubles memory usage
- It removes free()
E: Tag mismatches are detected by hardware on access.
:::
