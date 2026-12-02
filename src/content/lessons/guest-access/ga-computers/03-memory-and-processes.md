---
id: memory-and-processes
title: Memory, Processes and Privilege
summary: What a running program looks like inside a computer, the stack and the heap, and why kernel mode is "Ring 0".
minutes: 14
xp: 60
tags: memory, processes, kernel, privilege
---

To understand most attacks, you need a mental picture of what happens when a program runs. Malware hides in processes, exploits corrupt memory, and privilege escalation is all about moving from a less trusted part of the system to a more trusted one.

## Programs and processes

A **program** is a file on disk. A **process** is a running instance of it: the code, plus the memory it uses, plus the operating system's record of who started it and what it may do. One program can run as many processes; each process can contain several **threads** that run at the same time and share its memory.

Every process runs **as some user**, and inherits that user's permissions. That is why attackers care so much about *which* process they compromise: breaking into a web server running as `www-data` is a foothold; breaking into one running as `root` or `SYSTEM` is game over for that machine.

## Virtual memory

Each process gets its own **virtual address space**: it believes it has a huge private memory to itself. The CPU and the operating system translate those virtual addresses to real physical memory behind the scenes. This isolation is a security boundary: one process normally can't read another's memory. Debuggers and memory-dumping tools need special privileges to cross it, which is why reading the memory of the Windows credential process (LSASS) is such a strong signal of attack.

A process's memory has distinct regions:

| Region | What lives there |
|---|---|
| **Code (text)** | The program's machine instructions |
| **Data** | Global variables |
| **Heap** | Memory allocated while running (`malloc` in C, objects in most languages) |
| **Stack** | Function calls: local variables, and the **return address** that says where to continue when the function finishes |

That last detail is the root of decades of exploits. If a program copies more data into a local buffer than it holds, it can overwrite the return address, and when the function returns, the CPU jumps wherever the attacker chose. You'll do exactly that, safely, in the Ring 0 track.

## User mode, kernel mode and the rings

CPUs have privilege levels. x86 processors call them **rings**, numbered 0 to 3:

- **Ring 0 (kernel mode)**: the operating system kernel. It can touch any memory and any hardware.
- **Ring 3 (user mode)**: ordinary programs, including ones running as root or Administrator. To do anything sensitive (open a file, send a packet) they must ask the kernel through a **system call**.

That's where this app's advanced track gets its name: Ring 0 is the most privileged place on the machine. A vulnerable driver or kernel bug lets an attacker jump straight there, below the level where most security tools watch.

:::callout key Root is not the kernel
Root (Linux) and SYSTEM (Windows) are the most privileged *users*, but they still run in user mode. Getting code into the kernel is a further step, and modern systems guard it with driver signing and similar controls.
:::

## Why this matters day to day

- **SOC analysts** read process trees: a word processor spawning PowerShell is suspicious because documents don't normally run shells.
- **Incident responders** capture memory before shutting a machine down, because malware and encryption keys often live only in RAM.
- **Exploit developers** reason about the stack, the heap and which protections the operating system adds.

:::quiz
Q: What is the difference between a program and a process?
+ A program is a file on disk; a process is a running instance with its own memory and permissions
- They are the same thing
- A process is a program written in C
- A program runs in the kernel; a process runs in user mode
E: The same program can run as many separate processes, each with its own memory and user.

Q: Which memory region holds a function's return address?
- The heap
+ The stack
- The code section
- The data section
E: The stack records function calls, including where to return to, which is why stack overflows are so dangerous.

Q: A web server running as www-data is compromised. Why is that better than if it ran as root?
+ The attacker inherits only www-data's limited permissions
- www-data processes can't be compromised
- Root processes can't read files
- It makes no difference
E: Processes run with the permissions of their user. Least privilege limits the damage of a compromise.

Q: Code running as root on Linux runs in which CPU ring?
- Ring 0
+ Ring 3 (user mode)
- Ring 1
E: Root is the most privileged user, but still user-mode code. Only the kernel (and drivers) run in Ring 0.
:::
