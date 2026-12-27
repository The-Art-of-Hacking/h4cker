# Assembly Basics Cheat Sheet

Assembly is the human-readable form of machine instructions. Reverse engineers use it to follow control flow, recover function behavior, and check what a compiler or malware sample actually does. This sheet focuses on reading x86 and x86-64 disassembly. For debugger commands, see [Debugging Tools](./debugging-tools.md).

> Use assembly knowledge to inspect programs you own or are authorized to analyze. Do not patch, run, or redistribute third-party binaries without permission.

## Contents

- [Architecture snapshot](#architecture-snapshot)
- [Intel and AT&T syntax](#intel-and-att-syntax)
- [Registers](#registers)
- [Flags](#flags)
- [Memory and addressing](#memory-and-addressing)
- [Common instructions](#common-instructions)
- [The stack](#the-stack)
- [Control flow](#control-flow)
- [Functions and calling conventions](#functions-and-calling-conventions)
- [Reading a short listing](#reading-a-short-listing)
- [x86 and x86-64 differences](#x86-and-x86-64-differences)
- [Common mistakes](#common-mistakes)
- [Resources](#resources)

## Architecture snapshot

| Concept | Meaning |
|---------|---------|
| Instruction | One CPU operation, such as move, add, or jump |
| Register | Fast storage inside the CPU |
| Memory | Bytes addressed by the program |
| Immediate | A constant encoded in the instruction |
| Endianness | x86 stores multi-byte values little-endian |
| Word sizes | Byte 8, word 16, dword 32, qword 64 bits |

Most desktop malware and native applications you will reverse are x86 or x86-64. ARM appears often on mobile and Apple silicon; the same ideas apply, but the register names and instructions differ.

## Intel and AT&T syntax

Disassemblers often default to Intel syntax. GCC and objdump historically default to AT&T.

```text
Intel:  mov rax, rbx        ; destination, source
AT&T:   mov %rbx, %rax      ; source, destination
```

| Feature | Intel | AT&T |
|---------|-------|------|
| Operand order | Destination first | Source first |
| Registers | `rax` | `%rax` |
| Immediates | `42` | `$42` |
| Memory | `[rbp-8]` | `-8(%rbp)` |
| Size suffix | `dword ptr` | `movl`, `movq` |

```bash
objdump -d -M intel sample
objdump -d sample
```

Pick one syntax and stay with it while reading a listing.

## Registers

x86-64 general-purpose registers:

| 64-bit | 32-bit | Common role |
|--------|--------|-------------|
| `rax` | `eax` | Return value, accumulator |
| `rbx` | `ebx` | Callee-saved general register |
| `rcx` | `ecx` | Counter, 4th Microsoft x64 argument |
| `rdx` | `edx` | Data, 3rd argument on both common x64 conventions |
| `rsi` | `esi` | Source index, 2nd System V argument |
| `rdi` | `edi` | Destination index, 1st System V argument |
| `rbp` | `ebp` | Frame pointer, when used |
| `rsp` | `esp` | Stack pointer |
| `r8`-`r15` | `r8d`-`r15d` | Extra x64 registers |
| `rip` | `eip` | Instruction pointer |

On x86-64, writing to a 32-bit register such as `eax` clears the upper 32 bits of `rax`. Writing to `ax`, `al`, or `ah` does not.

Segment registers and `rflags` still exist, but most application reversing centers on the general-purpose registers, `rip`, and the stack.

## Flags

Arithmetic and compare instructions update status flags. Conditional jumps read those flags.

| Flag | Set when |
|------|----------|
| `ZF` | Result is zero |
| `SF` | Result is negative |
| `CF` | Unsigned overflow or borrow |
| `OF` | Signed overflow |
| `PF` | Low byte has even parity |

```text
cmp eax, 5
je  equal_path
```

`cmp` subtracts without storing the result. `test eax, eax` is a common zero check because it sets `ZF` when `eax` is zero.

## Memory and addressing

```text
mov eax, [rbx]          ; load 4 bytes from the address in rbx
mov eax, [rbx+8]        ; load from rbx + 8
mov eax, [rbx+rcx*4]    ; array of dwords
lea rax, [rbx+rcx*4]    ; compute the address, do not load
```

| Form | Meaning |
|------|---------|
| `[reg]` | Address in a register |
| `[reg+disp]` | Register plus constant offset |
| `[base+index*scale]` | Array-style addressing |
| `[base+index*scale+disp]` | Structure or array with offset |

`lea` is also used for ordinary arithmetic, such as `lea eax, [rbx+1]`.

Little-endian example: the 32-bit value `0x12345678` is stored as `78 56 34 12`.

## Common instructions

| Instruction | Typical meaning |
|-------------|-----------------|
| `mov dst, src` | Copy a value |
| `movzx` / `movsx` | Move with zero or sign extension |
| `lea dst, [addr]` | Compute an address |
| `push` / `pop` | Save to or restore from the stack |
| `add` / `sub` | Integer add or subtract |
| `inc` / `dec` | Add or subtract 1 |
| `imul` / `idiv` | Signed multiply or divide |
| `and` / `or` / `xor` | Bitwise logic |
| `xor reg, reg` | Common way to zero a register |
| `shl` / `shr` / `sar` | Shifts |
| `cmp` / `test` | Compare and set flags |
| `jmp` | Unconditional jump |
| `je` / `jne` / `jg` / `jl` | Conditional jumps |
| `call` | Push return address and jump |
| `ret` | Pop return address and jump there |
| `nop` | No operation |
| `syscall` / `sysenter` | Enter the kernel on modern systems |

`xor eax, eax` is shorter than `mov eax, 0` and is a frequent compiler idiom.

## The stack

The stack grows toward lower addresses. `rsp` points at the current top.

```text
push rax    ; rsp -= 8; store rax
pop  rbx    ; load rbx; rsp += 8
call func   ; push return address; jump to func
ret         ; pop into rip
```

Local variables often live at negative offsets from `rbp`, or at positive offsets from `rsp` in frame-pointer-omitted code.

```text
push rbp
mov  rbp, rsp
sub  rsp, 0x20
; locals at [rbp-4], [rbp-8], ...
leave
ret
```

`leave` is equivalent to `mov rsp, rbp` followed by `pop rbp`.

## Control flow

Compilers turn `if`, loops, and `switch` statements into compares and jumps.

```text
cmp edi, 0
jne  not_zero
; zero path
jmp  done
not_zero:
; non-zero path
done:
```

A counted loop often looks like:

```text
xor ecx, ecx
loop_top:
cmp ecx, 10
jge loop_end
; body
inc ecx
jmp loop_top
loop_end:
```

When reading optimized code, expect missing frame pointers, reused registers, and jumps that do not match the original source layout.

## Functions and calling conventions

A function call saves a return address, passes arguments, runs the callee, and returns a value.

### System V AMD64, used by Linux and macOS

| Item | Location |
|------|----------|
| Integer / pointer arguments | `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9`, then stack |
| Return value | `rax` |
| Caller-saved | `rax`, `rcx`, `rdx`, `rsi`, `rdi`, `r8`-`r11` |
| Callee-saved | `rbx`, `rbp`, `r12`-`r15` |
| Stack alignment | 16 bytes before `call` |

### Microsoft x64

| Item | Location |
|------|----------|
| Integer / pointer arguments | `rcx`, `rdx`, `r8`, `r9`, then stack |
| Shadow space | Caller reserves 32 bytes of stack home space |
| Return value | `rax` |
| Callee-saved | `rbx`, `rbp`, `rdi`, `rsi`, `r12`-`r15` |

### 32-bit x86, common historical conventions

| Convention | Arguments | Cleanup |
|------------|-----------|---------|
| `cdecl` | Stack, right to left | Caller |
| `stdcall` | Stack, right to left | Callee |
| `fastcall` | First args in registers, rest on stack | Usually callee |

If a decompiler shows the wrong argument order, the calling convention is a likely cause.

## Reading a short listing

```text
0000000000001149 <add_one>:
    1149:  push   rbp
    114a:  mov    rbp, rsp
    114d:  mov    DWORD PTR [rbp-4], edi
    1150:  mov    eax, DWORD PTR [rbp-4]
    1153:  add    eax, 1
    1156:  pop    rbp
    1157:  ret
```

How to read it:

1. `1149` and `114a` build a stack frame.
2. `edi` holds the first System V argument. The function saves it at `[rbp-4]`.
3. The value is loaded into `eax` and incremented.
4. `eax` is the return value.
5. The frame is restored and `ret` returns to the caller.

The same function in optimized form may be only `lea eax, [rdi+1]` plus `ret`.

## x86 and x86-64 differences

| Topic | x86 | x86-64 |
|-------|-----|--------|
| Pointer size | 4 bytes | 8 bytes |
| Argument passing | Mostly stack | Mostly registers |
| Extra registers | `eax` through `edi` | Adds `r8`-`r15` |
| Instruction pointer | `eip` | `rip` |
| Default operand size | 32-bit | 32-bit unless a REX prefix or 64-bit register is used |

A 64-bit process can still contain 32-bit values. Check the register width and the `PTR` size on memory operands.

## Common mistakes

| Mistake | Better approach |
|---------|-----------------|
| Mixing Intel and AT&T operand order | Confirm the syntax before translating an instruction |
| Treating every `lea` as a memory load | `lea` computes an address and does not dereference it |
| Ignoring register width | `eax`, `ax`, and `al` are not interchangeable |
| Assuming `rbp` is always a frame pointer | Optimized code often uses `rsp`-relative locals |
| Using the wrong calling convention | Match the OS and binary: System V vs Microsoft x64 |
| Reading only the decompiler output | Check the disassembly when types or control flow look wrong |
| Forgetting little-endian layout | Multi-byte constants appear reversed in a hex dump |

## Resources

- [Intel 64 and IA-32 Software Developer Manuals](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html)
- [AMD64 Architecture Programmer's Manual](https://docs.amd.com/r/en-US/24593-AMD-64-Architecture-Programmers-Manual-Volume-1)
- [System V AMD64 ABI](https://gitlab.com/x86-psABIs/x86-64-ABI)
- [x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention)
- [Debugging Tools](./debugging-tools.md)
- [Reverse Engineering Malware Tips](./reverse-malware-tips.md)
