# Debugging Tools Cheat Sheet

A debugger starts or attaches to a process, pauses it, and lets you inspect registers, memory, and control flow. This sheet covers GDB, LLDB, WinDbg, and x64dbg for authorized analysis and software debugging. For instruction-level reading, see [Assembly Basics](./assembly-basics.md).

> Debug only programs and systems you own or are authorized to inspect. Attach to production processes only with change approval, because a breakpoint can freeze a live service.

## Contents

- [Choosing a debugger](#choosing-a-debugger)
- [Core debugging loop](#core-debugging-loop)
- [GDB](#gdb)
- [LLDB](#lldb)
- [WinDbg](#windbg)
- [x64dbg](#x64dbg)
- [Breakpoints and watchpoints](#breakpoints-and-watchpoints)
- [Memory and registers](#memory-and-registers)
- [Crash dumps](#crash-dumps)
- [Useful companion tools](#useful-companion-tools)
- [Common mistakes](#common-mistakes)
- [Resources](#resources)

## Choosing a debugger

| Tool | Typical use |
|------|-------------|
| GDB | Linux and other Unix native binaries |
| LLDB | macOS, and a GDB alternative on Linux |
| WinDbg | Windows user mode, kernel mode, and crash dumps |
| x64dbg | Interactive Windows user-mode reversing |
| Visual Studio debugger | Source-level Windows application debugging |

Use a source debugger when you have symbols and source. Use a disassembly-oriented debugger when you only have a binary.

## Core debugging loop

1. Start the program under the debugger, or attach to a process you are allowed to pause.
2. Set a breakpoint at the entry point, an API, or a function of interest.
3. Run until the breakpoint hits.
4. Inspect registers, the stack, and nearby memory.
5. Step one instruction or one source line.
6. Continue, change breakpoints, and record findings.
7. Detach or quit, then restore the lab snapshot if the target was a malware sample.

Keep notes of addresses, thread IDs, and the question each breakpoint is meant to answer.

## GDB

```bash
gdb ./sample
gdb -q ./sample
gdb -p 1234
gdb ./sample core
```

| Command | Purpose |
|---------|---------|
| `start` | Run and stop at `main` |
| `run` / `r` | Start the program |
| `continue` / `c` | Resume execution |
| `break main` | Set a breakpoint |
| `info breakpoints` | List breakpoints |
| `delete 1` | Remove breakpoint 1 |
| `next` / `n` | Step over a source line |
| `step` / `s` | Step into a source line |
| `ni` | Step over one instruction |
| `si` | Step one instruction |
| `finish` | Run until the current function returns |
| `bt` | Show the call stack |
| `info registers` | Show registers |
| `x/16xb $rsp` | Examine 16 bytes at `rsp` |
| `print expr` | Evaluate an expression |
| `disassemble` | Disassemble the current function |
| `set disassembly-flavor intel` | Use Intel syntax |
| `info proc mappings` | Show memory mappings |
| `quit` | Exit GDB |

```gdb
set disassembly-flavor intel
break *0x401000
run
info registers
x/8gx $rsp
x/16i $rip
```

`layout asm` and `layout regs` open a text UI. `Ctrl-x a` toggles it.

GDB can attach to a running process with `gdb -p`. On many Linux systems this requires matching privileges and `ptrace` permission.

## LLDB

```bash
lldb ./sample
lldb -p 1234
```

| Command | Purpose |
|---------|---------|
| `breakpoint set --name main` | Break on a function |
| `run` | Start the program |
| `continue` | Resume |
| `thread step-over` | Step over |
| `thread step-in` | Step in |
| `thread step-inst` | Step one instruction |
| `register read` | Show registers |
| `memory read $rsp` | Examine memory |
| `disassemble` | Disassemble the current frame |
| `bt` | Show the backtrace |
| `quit` | Exit LLDB |

LLDB command names are longer than GDB names, but many GDB aliases such as `b`, `c`, and `n` also work.

## WinDbg

```cmd
windbg sample.exe
windbg -p 1234
windbg -z memory.dmp
```

| Command | Purpose |
|---------|---------|
| `g` | Go / continue |
| `p` | Step over |
| `t` | Step into |
| `pc` | Step to the next call |
| `bp kernel32!CreateFileW` | Break on an API, if symbols resolve |
| `bl` | List breakpoints |
| `bc 0` | Clear breakpoint 0 |
| `r` | Show registers |
| `k` | Show the stack |
| `u rip` | Disassemble at `rip` |
| `db rsp` | Dump bytes at `rsp` |
| `dps rsp` | Dump stack pointers and symbols |
| `lm` | List modules |
| `x kernel32!*CreateFile*` | Search symbols |
| `.reload` | Reload symbols |
| `!analyze -v` | Analyze a crash dump |
| `q` | Quit |

Configure a symbol path before expecting function names:

```text
.sympath srv*C:\Symbols*https://msdl.microsoft.com/download/symbols
.reload
```

WinDbg is the right tool for kernel debugging and Windows crash dumps. For interactive user-mode reversing, many analysts prefer x64dbg.

## x64dbg

x64dbg is a Windows user-mode debugger with a graphical listing, registers, dump, and stack view.

| Action | Typical shortcut or command |
|--------|-----------------------------|
| Open a file | File > Open |
| Attach | File > Attach |
| Run | `F9` |
| Step into | `F7` |
| Step over | `F8` |
| Run to return | `Ctrl+F9` |
| Toggle breakpoint | `F2` |
| Go to address | `Ctrl+G` |
| Follow in dump | Right-click a register or address |
| Command line | `bp 401000` |

A common analysis loop is: break on an API, inspect arguments on the stack or in registers, step over the call, then follow any output buffer in the dump view.

Save comments and labels in the x64dbg database so the next session starts from the same names.

## Breakpoints and watchpoints

| Type | Stops when |
|------|------------|
| Software breakpoint | Execution reaches an address |
| Hardware breakpoint | Execution, write, or read/write hits an address |
| Conditional breakpoint | The address is reached and an expression is true |
| Watchpoint | A memory location changes |

```gdb
break parse_config
break *0x4012a0 if $rdi != 0
watch config_ready
rwatch packet_len
```

```text
WinDbg: ba w4 00000000`0012fc00
```

Use hardware breakpoints when a software breakpoint would modify code you need to keep intact, or when you need to stop on a data access. Hardware breakpoints are a limited CPU resource.

Conditional breakpoints are slower than unconditional ones. Prefer a plain breakpoint first, then add a condition if the hit count is too high.

## Memory and registers

At a stop, collect the same facts every time:

- Current instruction and surrounding disassembly
- Argument registers or stack arguments
- Return address
- Buffers that may hold decoded strings or configuration
- Thread ID, if the process is multi-threaded

```gdb
info registers
x/16i $rip
x/32xb $rdi
bt
```

```text
WinDbg:
r
u rip
db rcx
k
```

When a value looks like a pointer, dump the memory it references. When it looks like a length, dump that many bytes. Confirm the encoding before treating bytes as ASCII or UTF-16.

## Crash dumps

A crash dump captures process or system state at failure time. It is often safer than reproducing a crash on a live host.

```bash
gdb ./sample core
ulimit -c unlimited
```

```cmd
windbg -z C:\Dumps\app.dmp
```

```text
WinDbg:
!analyze -v
k
.ecxr
r
```

On Linux, confirm that core dumps are enabled and that you know where the kernel writes them. On Windows, match the dump type to the question: a minidump may be enough for a stack, while heap analysis needs a fuller dump.

## Useful companion tools

Debuggers work best with a few nearby tools:

| Tool | Role |
|------|------|
| Ghidra, IDA, Binary Ninja | Static listing and decompilation |
| Process Monitor | File, registry, and process events on Windows |
| Process Explorer | Handles, DLLs, and process trees |
| `strace` / `ltrace` | Linux syscalls and library calls |
| Wireshark | Lab network traffic |
| Sysinternals strings or FLOSS | String extraction |

Trace tools do not replace a debugger. They tell you which APIs or syscalls happened; the debugger shows the arguments and code path at a chosen moment.

## Common mistakes

| Mistake | Better approach |
|---------|-----------------|
| Debugging a malware sample on the host OS | Use an isolated VM and a snapshot |
| Attaching to a production service without approval | Reproduce the issue in a lab or use a dump |
| Setting breakpoints everywhere | Break on the function that answers the current question |
| Ignoring calling conventions | Read arguments from the registers or stack the ABI uses |
| Trusting a decompiler at a crash site | Check the live registers and disassembly |
| Forgetting symbols in WinDbg | Set `.sympath` and `.reload` before searching names |
| Leaving a breakpoint in a shared process | Disable or delete breakpoints before detaching |
| Stepping into every library call | Step over known APIs and step into sample code |

## Resources

- [Debugging with GDB](https://sourceware.org/gdb/download/onlinedocs/gdb)
- [LLDB documentation](https://lldb.llvm.org/)
- [WinDbg documentation](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/)
- [x64dbg](https://x64dbg.com/)
- [x64dbg documentation](https://help.x64dbg.com/en/latest/)
- [Assembly Basics](./assembly-basics.md)
- [Reverse Engineering Malware Tips](./reverse-malware-tips.md)
