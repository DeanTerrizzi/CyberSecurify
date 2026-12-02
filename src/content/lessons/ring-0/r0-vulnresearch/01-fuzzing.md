---
id: fuzzing
title: Fuzzing
summary: Finding bugs by feeding programs generated inputs: mutation and grammar fuzzing, coverage guidance, sanitizers as oracles, writing harnesses, OSS-Fuzz and AI-written fuzz targets, with a coverage-guided fuzzer of your own.
minutes: 24
xp: 160
tags: fuzzing, vulnerability research, afl, libfuzzer, sanitizers, coverage
---

**Fuzzing** runs a program on huge numbers of generated inputs and watches for crashes and other misbehaviour. It's the most productive bug-finding technique of the past decade: unglamorous, automated, and relentless.

## Kinds of fuzzers

- **Dumb mutation**: randomly flip bits and bytes in sample files. Easy, but rarely gets past the first checksum or magic number.
- **Generation and grammar-based**: build inputs from a model of the format (a grammar for JavaScript, a schema for a protocol), so they're structurally valid enough to reach deep code.
- **Coverage-guided** (AFL in 2013, then libFuzzer, AFL++, honggfuzz): instrument the program to record which code each input reaches, and keep any input that reaches **new** code as a seed for further mutation. The fuzzer climbs through nested checks one step at a time, something random guessing would essentially never do.

## Oracles: knowing something went wrong

A crash is the obvious signal, but many memory bugs don't crash. Compile fuzz targets with **sanitizers**: AddressSanitizer (out-of-bounds and use-after-free), UndefinedBehaviorSanitizer, MemorySanitizer (uninitialised reads). Differential fuzzing compares two implementations (two JSON parsers, two crypto libraries) and flags any disagreement.

## Harnesses

A **fuzz target** is a small function that takes the fuzzer's bytes and feeds them to the code under test:

```c
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    parse_record(data, size);   // must not crash, leak or hang
    return 0;
}
```

Good harnesses are fast, deterministic, reset state between runs and avoid I/O. A **seed corpus** of real files and a **dictionary** of keywords and magic values speed things up enormously.

## At scale

Google's **OSS-Fuzz** has continuously fuzzed open-source projects since 2016 and has found more than 10,000 vulnerabilities across over a thousand projects. Since 2023, it has also used language models to **write new fuzz harnesses**, reaching code no human harness covered: one AI-generated target found an out-of-bounds bug in OpenSSL (CVE-2024-9143) that had been there for about two decades.

:::exercise
id: coverage-fuzzer
title: Build a coverage-guided fuzzer
--- prompt
Write `fuzz(target, seeds, rng, max_iters)`. `target(data, cov)` runs the code under test on `data` (bytes), adding the ids of the branches it reaches to the set `cov`, and raises an exception on a crash. Keep a **corpus** (starting with the seeds) and the set of all coverage seen. Each iteration: pick a corpus entry with `rng.choice`, apply one or two random mutations (overwrite, insert or delete a byte, using `rng`), run the target with a fresh coverage set, and **add the input to the corpus if it reached new coverage**. Return the first input that raises, or `None` after `max_iters` iterations.
--- starter
import random

def fuzz(target, seeds: list, rng: random.Random, max_iters: int):
    pass
--- solution
import random

def _mutate(data: bytes, rng: random.Random) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 2)):
        op = rng.random()
        if op < 0.7 and buf:
            buf[rng.randrange(len(buf))] = rng.randrange(256)
        elif op < 0.85 or not buf:
            buf.insert(rng.randrange(len(buf) + 1), rng.randrange(256))
        elif len(buf) > 1:
            del buf[rng.randrange(len(buf))]
    return bytes(buf)

def fuzz(target, seeds: list, rng: random.Random, max_iters: int):
    corpus = list(seeds)
    seen = set()
    for s in corpus:
        cov = set()
        try:
            target(s, cov)
        except Exception:
            return s
        seen |= cov
    for _ in range(max_iters):
        data = _mutate(rng.choice(corpus), rng)
        cov = set()
        try:
            target(data, cov)
        except Exception:
            return data
        if not cov <= seen:
            seen |= cov
            corpus.append(data)
    return None
--- tests
import random
def parser(data, cov):
    cov.add("entry")
    if len(data) >= 4:
        cov.add("len")
        if data[0] == ord("F"):
            cov.add("F")
            if data[1] == ord("U"):
                cov.add("U")
                if data[2] == ord("Z"):
                    cov.add("Z1")
                    if data[3] == ord("Z"):
                        raise MemoryError("heap overflow in chunk parser")
crash = fuzz(parser, [b"AAAA"], random.Random(1), 300000)
assert crash is not None and crash[:4] == b"FUZZ", "Coverage feedback climbs through the nested checks"
try:
    parser(crash, set())
    raise AssertionError("The returned input must really crash")
except MemoryError:
    pass
assert fuzz(lambda d, c: c.add(len(d) % 3), [b"x"], random.Random(2), 3000) is None, "No crash: return None after the budget"
--- hint
Run the seeds first to build the initial coverage. Then loop: mutate a random corpus entry, run it with a new `cov` set, return it if it raises, and append it to the corpus when `cov` contains anything not yet seen (`not cov <= seen`).
:::

:::quiz
Q: Why does coverage guidance beat purely random fuzzing on nested checks?
+ Inputs that pass one more check are kept and mutated further, so the fuzzer solves the checks one at a time instead of all at once
- It runs faster
- It uses bigger inputs
- It disables the checks
E: Four nested byte checks need about 2^32 random guesses together, but only a few thousand when solved one by one.

Q: Why compile fuzz targets with AddressSanitizer?
+ Many memory errors don't crash on their own; ASan turns them into immediate, precise reports
- It makes them run faster
- It's required by AFL
- It hides false positives
E: Sanitizers are the fuzzer's eyes.

Q: What's a key property of a good fuzz harness?
+ Fast and deterministic, with no state leaking between runs
- It writes every input to disk
- It sleeps between inputs
- It only accepts valid inputs
E: Throughput and reproducibility are everything in fuzzing.
:::
