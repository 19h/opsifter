# Native execution model

## Scope

Native execution is compiled only for Linux/x86-64 and Linux/AArch64. Other
targets expose the portable decode, generation, record, and summary layers, but
executor construction returns `UnsupportedPlatform`. A scan also rejects an ISA
that differs from the build host.

Generated instructions execute with the scanner user's process credentials.
Candidate filters reduce known loss-of-control and persistent-state cases; they
are not an isolation boundary and cannot enumerate future ISA extensions or
kernel behavior.

## x86-64 backend

The x86-64 backend is process-exclusive because it installs process-global
signal dispositions. It allocates:

- three instruction pages, with executable/writable first page, configurable
  writable successor page, and inaccessible guard page;
- three dummy-stack pages, with only the middle page readable/writable;
- a 64 KiB alternate signal stack;
- an optional writable page mapped at virtual address zero.

Each test writes a trap-flag preamble and candidate near a page boundary,
clears general-purpose registers, switches to the dummy stack, and jumps to the
packet. `SIGILL`, `SIGSEGV`, `SIGFPE`, `SIGBUS`, and `SIGTRAP` handlers recover
the interrupted instruction pointer, signal metadata, and observed fall-through
length, then redirect execution to the restoration trampoline.

The trampoline restores callee-saved general registers, stack pointer, full
saved `RFLAGS` (including direction flag), and the 512-byte FXSAVE state. It
does not save every XSAVE-managed extension component. The filter excludes
known instructions that replace stack state, disable trap recovery, issue
system calls, change segment/thread-pointer state, or have unstable length
recovery. An unclassified state-changing extension instruction can still alter
the scanner process.

`--no-nx` preserves the upstream boundary strategy for hosts where a
non-executable successor page cannot be relied upon. `--allow-null` requests an
exact `MAP_FIXED` page at address zero and fails explicitly if Linux policy
denies it.

## AArch64 backend

The AArch64 backend confines each candidate to a persistent child process. The
parent creates a shared executable packet page, a guarded dummy stack, and a
command pipe, then forks. The child enters a distinct process group, ignores
scanner-control terminal signals, requests tracing with `PTRACE_TRACEME`, and
stops at a command-loop boundary.

For each candidate, the parent:

1. copies exactly four bytes to the shared packet and performs explicit data and
   instruction cache maintenance in the worker;
2. continues the worker to its ready stop;
3. captures baseline general registers and lazily snapshots available extension
   register sets;
4. zeros `x0..x30`, supplies the guarded stack pointer and packet PC;
5. executes one `PTRACE_SINGLESTEP`;
6. obtains `siginfo_t`, including fault address for `SIGSEGV`/`SIGBUS`;
7. restores baseline general registers and every captured extension register
   set before returning the worker to its command loop.

The queried extension set includes FP/SIMD, TLS, SVE, tagged-address control,
PAC enabled keys, streaming SVE, ZA, ZT, FPMR, permission overlay, and guarded
control stack notes when exposed by the running kernel. Unsupported regsets are
skipped only for kernel errors that indicate absence; malformed or oversized
regset results fail the executor. Each individual snapshot is bounded at
256 KiB.

The filter rejects `SVC`, system-register writes, PSTATE-immediate writes
including streaming-state aliases, and `WFE`/`WFI`. Branches and other
control-flow instructions are still single-stepped by the kernel; their
observation reports four bytes because AArch64 instruction width is fixed.

On shutdown or parent error, the traced worker is killed and reaped. Scanner
`SIGINT` sets a termination flag rather than being delivered as candidate
feedback. Ptrace stops caused by scanner-control interrupts are suppressed
while waiting for the semantic candidate stop.

## CPU affinity and process workers

`--core N` calls `sched_setaffinity(2)` before executor construction, so an
AArch64 child inherits the mask and an x86-64 in-process executor uses the same
thread affinity. With `--jobs`, each forked scanner applies its configured mask.
Specifying one identical core for multiple jobs serializes them at the scheduler
level; omitting the option leaves placement to Linux.

## Signal and terminal lifecycle

Single-process scans install a temporary `SIGINT` disposition and restore the
previous disposition on exit. Parallel parents install their own temporary
handler; workers inherit the stop flag behavior. All successful interrupts
finalize checkpoint/save state, flush a complete footer, and return a successful
scan result with `interrupted=true`.

The UI captures terminal attributes before any ANSI screen mutation, enters the
alternate screen, hides the cursor, and sets noncanonical no-echo input with
`VMIN=0` and `VTIME=0`. It does not set `O_NONBLOCK` on the shared terminal file
description. Drop restores the cursor, alternate screen, and exact prior
terminal attributes on normal return and Rust error paths. Fatal signals outside
the installed scan handling remain capable of bypassing destructor execution.

## Built-in filter boundaries

The x86-64 filter starts with the upstream high-risk families and adds explicit
thread-pointer protection. The AArch64 filter covers currently identified
unrestorable process/kernel transitions. User `--blacklist` entries match
opcode bytes after recognized x86 prefixes or from byte zero on AArch64.

These filters do not prove that accepted instructions are side-effect free.
Relevant residual cases include:

- x86-64 extension state outside FXSAVE and new instructions not represented by
  the static blacklist;
- cache, predictor, performance-monitoring, timing, and other microarchitectural
  effects on both ISAs;
- Linux kernel or hypervisor defects reached by architecturally unprivileged
  instructions;
- AArch64 register sets introduced after the compiled note inventory;
- persistent external effects not represented in architectural register state.

The x86-64 backend has the higher process-integrity impact because the candidate
runs in the scanner process. The AArch64 worker supplies process-state
containment, but it is not a namespace, seccomp, virtual-machine, or kernel
boundary.

## Verification probes

- Known `NOP`/arithmetic candidates must return normal single-step traps with
  architectural length.
- Architecturally illegal candidates must return `SIGILL` without terminating
  the scanner.
- Thousands of alternating valid/illegal candidates must preserve repeatable
  executor behavior.
- Constructing a second executor in one process must return `AlreadyActive`.
- A bounded parallel scan must report exactly the global execution limit and
  produce one merged header/footer with no residual part files.
- Sending terminal `SIGINT` to single and parallel scans must return success,
  set `interrupted=true`, and leave a parseable log/checkpoint.
- A pseudo-terminal `q` path must contain balanced alternate-screen enter/leave
  sequences and restore the original terminal state.
