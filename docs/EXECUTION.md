# Native execution model

## Scope

Native execution is compiled for Linux/x86-64, Linux/AArch64, and
macOS/AArch64. Other targets expose the portable decode, generation, record,
and summary layers, but executor construction returns `UnsupportedPlatform`. A
scan also rejects an ISA that differs from the build host.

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

## Linux/AArch64 backend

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

## macOS/AArch64 backend

The macOS backend also confines candidates to a persistent traced child, but
uses Darwin `PT_STEP` and Mach thread-state APIs. During `fork`, the parent
temporarily installs a private Mach receive right as the bootstrap special port.
The child transfers its task control port over that channel; the original
bootstrap port is then restored in both processes. This avoids `task_for_pid`
policy while transferring only the child-owned right.

The child allocates:

- one lazy, zero-filled `MAP_JIT` region of 256 MiB plus one host page, with the
  candidate page centered 128 MiB from its lower edge;
- a candidate page prefilled with `BRK #0` except for the current four-byte
  instruction;
- three stack pages, with only the middle page readable/writable;
- a 64 KiB alternate signal stack;
- an optional exact page at virtual address zero.

The 256 MiB virtual reservation covers the complete signed ±128 MiB reach of an
AArch64 immediate branch. Untouched pages remain demand-zero, so a stale
single-step that follows a direct branch reaches `UDF #0`; fall-through and
page-local branches reach `BRK #0`. Indirect branch registers and `x30` begin at
zero. The mapping is a virtual-address reservation; untouched pages do not
consume equivalent resident memory.

For each candidate, the parent:

1. sends four bytes to the child, which toggles per-thread JIT write protection,
   updates the packet, invalidates its instruction cache, zeros the dummy stack,
   and raises a distinct ready signal;
2. snapshots Mach `ARM_THREAD_STATE64` and `ARM_NEON_STATE64`;
3. zeros `x0..x30`, installs the guarded stack pointer and packet PC, and issues
   Darwin `PT_STEP`;
4. reads the stopped general and debug states, clears `MDSCR_EL1.SS`, and
   restores the baseline general and NEON states before signal delivery;
5. delivers the observed fault/trap to an alternate-stack handler, which reports
   `si_code` and any `SIGSEGV`/`SIGBUS` fault address through a pipe;
6. suppresses deferred tracer-control stops and leaves the worker at a distinct
   recovery boundary.

An assembly signal trampoline restores `TPIDR_EL0` before entering libc/Rust
handler code. This covers candidates that write the thread pointer even though
such encodings are normally rejected by the filter.

Darwin can expose an armed `MDSCR_EL1.SS` without reporting the expected
software-step stop. A stop at a PC other than the packet while that bit remains
armed is therefore classified as completion of the candidate, not as the
guard instruction's fault. A 50 ms tracer watchdog handles a self-branch or
other non-progressing target. All stop waits have a 250 ms observation deadline;
an unobservable ptrace phase causes Mach task termination, bounded reaping,
worker reinitialization, and one retry of the same candidate.

`MAP_JIT` is required. Hardened-runtime distributions require Apple's
[`com.apple.security.cs.allow-jit`](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.allow-jit)
entitlement. For local ad-hoc signing,
`scripts/macos-adhoc-sign-jit.sh <binary>` replaces any existing signature,
enables the hardened-runtime flag, embeds only that JIT entitlement, and
verifies the result. Exact address-zero mappings remain subject to macOS
virtual-memory policy and normally fail without a policy that explicitly
permits them.

## CPU affinity and process workers

On Linux, `--core N` calls `sched_setaffinity(2)` before executor construction,
so an AArch64 child inherits the mask and an x86-64 in-process executor uses the
same thread affinity. With `--jobs`, each forked Linux scanner applies its
configured mask. Specifying one identical core for multiple jobs serializes
them at the scheduler level. CPU affinity is rejected on macOS; `--jobs` itself
is supported on both Linux and macOS.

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
- kernel or hypervisor defects reached by architecturally unprivileged
  instructions;
- AArch64 register sets introduced after the compiled note inventory;
- macOS architectural state outside the exposed general and NEON Mach flavors;
- a 256 MiB virtual-address reservation per macOS executor worker;
- transient replacement of the macOS process bootstrap special port while the
  executor child is forked, which can overlap unrelated bootstrap/XPC activity
  from concurrent threads in the same scanner process;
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
